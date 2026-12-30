mod counting;
mod dns_cache;
pub mod mixed;
mod tcp_relay;
pub mod tproxy;
pub mod tun;
mod udp_pool;

pub use dns_cache::DirectDnsCache;
pub use tcp_relay::relay_tcp;
pub use udp_pool::{UdpRelayPool, UdpReply};

use crate::config::{RouterConfig, UpstreamConfig};
use crate::dns::SplitDnsService;
use crate::router::RuleEngine;
use crate::socks5::{normalize_ip, normalize_socket_addr, socks5_connect, TargetAddr};
use serde::Serialize;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[derive(Debug)]
pub struct TrafficStats {
    pub tx_bytes: AtomicU64,
    pub rx_bytes: AtomicU64,
    pub active_tcp: AtomicU64,
    pub active_udp: AtomicU64,
    pub total_tcp: AtomicU64,
    pub total_udp: AtomicU64,
    pub start_time: Instant,
}

impl Default for TrafficStats {
    fn default() -> Self {
        Self {
            tx_bytes: AtomicU64::new(0),
            rx_bytes: AtomicU64::new(0),
            active_tcp: AtomicU64::new(0),
            active_udp: AtomicU64::new(0),
            total_tcp: AtomicU64::new(0),
            total_udp: AtomicU64::new(0),
            start_time: Instant::now(),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct UpstreamStatus {
    pub active_role: String,
    pub active_socks: String,
    pub failover_enabled: bool,
    pub primary_socks: String,
    pub backup_socks: Option<String>,
}

pub struct UpstreamManager {
    cfg: UpstreamConfig,
    primary_addr: Option<SocketAddr>,
    backup_addr: Option<SocketAddr>,
    using_backup: AtomicBool,
}

impl UpstreamManager {
    pub fn new(cfg: UpstreamConfig) -> Arc<Self> {
        let primary_addr = cfg
            .primary_socks
            .trim()
            .parse::<SocketAddr>()
            .ok()
            .map(normalize_socket_addr);
        let backup_addr = cfg
            .backup_socks
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .and_then(|s| s.parse::<SocketAddr>().ok())
            .map(normalize_socket_addr);
        Arc::new(Self {
            cfg,
            primary_addr,
            backup_addr,
            using_backup: AtomicBool::new(false),
        })
    }

    pub fn active_socks(&self) -> String {
        if self.cfg.failover_enabled && self.using_backup.load(Ordering::Relaxed) {
            if let Some(ref b) = self.cfg.backup_socks {
                let trimmed = b.trim();
                if !trimmed.is_empty() {
                    return trimmed.to_string();
                }
            }
        }
        self.cfg.primary_socks.trim().to_string()
    }

    /// Return the pre-parsed `SocketAddr` for the active upstream SOCKS5 endpoint (if IP:port).
    pub fn active_socks_addr(&self) -> Option<SocketAddr> {
        if self.cfg.failover_enabled
            && self.using_backup.load(Ordering::Relaxed)
            && self
                .cfg
                .backup_socks
                .as_deref()
                .map(|s| !s.trim().is_empty())
                .unwrap_or(false)
        {
            return self.backup_addr;
        }
        self.primary_addr
    }

    pub fn status(&self) -> UpstreamStatus {
        let on_backup = self.cfg.failover_enabled
            && self.using_backup.load(Ordering::Relaxed)
            && self
                .cfg
                .backup_socks
                .as_deref()
                .map(|s| !s.trim().is_empty())
                .unwrap_or(false);
        UpstreamStatus {
            active_role: if on_backup { "backup" } else { "primary" }.to_string(),
            active_socks: self.active_socks(),
            failover_enabled: self.cfg.failover_enabled,
            primary_socks: self.cfg.primary_socks.clone(),
            backup_socks: self.cfg.backup_socks.clone(),
        }
    }

    /// Background health-probe loop: only runs when failover_enabled and distinct backup_socks are configured.
    pub fn spawn_failover_loop(self: &Arc<Self>) {
        if !self.cfg.failover_enabled {
            return;
        }
        let Some(ref backup) = self.cfg.backup_socks else {
            return;
        };
        if backup.trim().is_empty() || backup.trim() == self.cfg.primary_socks.trim() {
            return;
        }
        let mgr = self.clone();
        tokio::spawn(async move {
            let interval = Duration::from_secs(mgr.cfg.probe_interval_secs.max(10));
            let fail_threshold = mgr.cfg.fail_threshold.max(1);
            let recover_threshold = mgr.cfg.recover_threshold.max(1);
            let probe_host = mgr.cfg.probe_host.clone();
            let probe_port = mgr.cfg.probe_port;

            let mut consecutive_failures = 0u32;
            let mut consecutive_successes = 0u32;

            loop {
                tokio::time::sleep(interval).await;
                let ok = probe_upstream_alive(&mgr.cfg.primary_socks, &probe_host, probe_port).await;

                if ok {
                    consecutive_failures = 0;
                    if mgr.using_backup.load(Ordering::Relaxed) {
                        consecutive_successes += 1;
                        if consecutive_successes >= recover_threshold {
                            mgr.using_backup.store(false, Ordering::Relaxed);
                            consecutive_successes = 0;
                            eprintln!(
                                "[failover] primary upstream ({}) recovered, switched back from backup",
                                mgr.cfg.primary_socks
                            );
                        }
                    }
                } else {
                    consecutive_successes = 0;
                    if !mgr.using_backup.load(Ordering::Relaxed) {
                        consecutive_failures += 1;
                        if consecutive_failures >= fail_threshold {
                            mgr.using_backup.store(true, Ordering::Relaxed);
                            consecutive_failures = 0;
                            eprintln!(
                                "[failover] primary upstream ({}) failed {} times, switched to backup ({})",
                                mgr.cfg.primary_socks,
                                fail_threshold,
                                mgr.cfg.backup_socks.as_deref().unwrap_or("")
                            );
                        }
                    }
                }
            }
        });
    }
}

async fn probe_upstream_alive(socks: &str, host: &str, port: u16) -> bool {
    let trimmed = host.trim();
    let bare = trimmed.trim_start_matches('[').trim_end_matches(']');
    let (target, host_header) = if let Ok(ip) = bare.parse::<IpAddr>() {
        let norm = normalize_ip(ip);
        let hdr = match norm {
            IpAddr::V6(v6) => format!("[{v6}]"),
            IpAddr::V4(v4) => v4.to_string(),
        };
        (TargetAddr::Ip(SocketAddr::new(norm, port)), hdr)
    } else {
        (TargetAddr::Domain(trimmed.to_string(), port), trimmed.to_string())
    };
    let Ok(mut stream) = socks5_connect(socks, &target, Duration::from_secs(5)).await else {
        return false;
    };
    if port == 80 && !host_header.bytes().any(|b| b.is_ascii_control() || b.is_ascii_whitespace()) {
        let req = format!(
            "HEAD /generate_204 HTTP/1.1\r\nHost: {host_header}\r\nConnection: close\r\n\r\n"
        );
        if tokio::time::timeout(Duration::from_secs(4), stream.write_all(req.as_bytes()))
            .await
            .map(|r| r.is_err())
            .unwrap_or(true)
        {
            return false;
        }
        let mut prefix = [0u8; 5];
        matches!(
            tokio::time::timeout(Duration::from_secs(4), stream.read_exact(&mut prefix)).await,
            Ok(Ok(_)) if &prefix == b"HTTP/"
        )
    } else {
        true
    }
}

fn reload_lock() -> &'static Mutex<()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
}

pub struct RouterContext {
    pub cfg: RouterConfig,
    pub rules: Arc<RwLock<RuleEngine>>,
    pub dns: Arc<SplitDnsService>,
    pub direct_dns_cache: DirectDnsCache,
    pub upstream: Arc<UpstreamManager>,
    pub stats: Arc<TrafficStats>,
}

impl RouterContext {
    pub fn reload_rules(&self) -> crate::router::RuleStats {
        let _serial = reload_lock().lock().unwrap();
        let mut cfg = self.cfg.clone();
        cfg.routing_mode = self.rules.read().unwrap().mode;
        let new_engine = RuleEngine::build(&cfg);
        let stats = new_engine.stats();
        let old_engine = {
            let mut guard = self.rules.write().unwrap();
            std::mem::replace(&mut *guard, new_engine)
        };
        drop(old_engine);
        self.dns.clear_cache();
        self.direct_dns_cache.clear();
        crate::release_unused_memory_to_os();
        stats
    }

    /// Rebuild `RuleEngine` on-the-fly for a new routing mode so newly required rulesets are
    /// loaded and unused rulesets are immediately freed back to the OS.
    pub fn set_routing_mode(
        &self,
        mode: crate::config::RoutingMode,
    ) -> crate::router::RuleStats {
        let _serial = reload_lock().lock().unwrap();
        let mut cfg = self.cfg.clone();
        cfg.routing_mode = mode;
        let new_engine = RuleEngine::build(&cfg);
        let stats = new_engine.stats();
        let old_engine = {
            let mut guard = self.rules.write().unwrap();
            std::mem::replace(&mut *guard, new_engine)
        };
        drop(old_engine);
        self.dns.clear_cache();
        self.direct_dns_cache.clear();
        crate::release_unused_memory_to_os();
        stats
    }
}

#[cfg(test)]
fn make_test_ctx(mode: crate::config::RoutingMode, upstream_socks: String) -> Arc<RouterContext> {
    let mut cfg = RouterConfig {
        routing_mode: mode,
        so_mark: 0,
        ..RouterConfig::default()
    };
    cfg.upstream.primary_socks = upstream_socks;
    let rules = Arc::new(RwLock::new(RuleEngine::build(&cfg)));
    let upstream = UpstreamManager::new(cfg.upstream.clone());
    let up_dns = upstream.clone();
    let dns = SplitDnsService::new(
        cfg.dns.clone(),
        0,
        rules.clone(),
        Arc::new(move || up_dns.active_socks()),
    );
    Arc::new(RouterContext {
        cfg,
        rules,
        dns,
        direct_dns_cache: DirectDnsCache::new(),
        upstream,
        stats: Arc::new(TrafficStats::default()),
    })
}
