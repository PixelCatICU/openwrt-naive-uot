pub mod mixed;
pub mod tproxy;
pub mod tun;

use crate::config::{RouterConfig, UpstreamConfig};
use crate::dns::SplitDnsService;
use crate::router::ip_radix::is_private_or_reserved;
use crate::router::{Action, RuleEngine};
use crate::sniff::{sniff_tcp, SniffResult};
use crate::socks5::{
    bind_direct_udp, dial_direct_happy_eyeballs, normalize_ip, normalize_socket_addr,
    socks5_connect, socks5_connect_addr, TargetAddr,
};
use crate::uot::UotConn;
use serde::Serialize;
use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::mpsc;

const DIRECT_DNS_CACHE_TTL: Duration = Duration::from_secs(60);
const DIRECT_DNS_CACHE_MAX_ENTRIES: usize = 1024;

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

struct DirectDnsEntry {
    ips: Vec<IpAddr>,
    expires_at: Instant,
}

/// Lightweight bounded DNS cache for direct-outbound domain lookups (TTL 60s, max 1024 entries).
pub struct DirectDnsCache {
    entries: RwLock<HashMap<String, DirectDnsEntry>>,
}

impl Default for DirectDnsCache {
    fn default() -> Self {
        Self::new()
    }
}

impl DirectDnsCache {
    pub fn new() -> Self {
        Self {
            entries: RwLock::new(HashMap::new()),
        }
    }

    fn normalize_key(domain: &str) -> String {
        domain.trim().trim_end_matches('.').to_ascii_lowercase()
    }

    pub fn get(&self, domain: &str) -> Option<Vec<IpAddr>> {
        let key = Self::normalize_key(domain);
        let now = Instant::now();
        let guard = self.entries.read().unwrap();
        guard.get(&key).and_then(|e| {
            if e.expires_at > now {
                Some(e.ips.clone())
            } else {
                None
            }
        })
    }

    pub fn insert(&self, domain: &str, ips: Vec<IpAddr>) {
        if ips.is_empty() {
            return;
        }
        let key = Self::normalize_key(domain);
        let now = Instant::now();
        let mut guard = self.entries.write().unwrap();
        if guard.len() >= DIRECT_DNS_CACHE_MAX_ENTRIES && !guard.contains_key(&key) {
            guard.retain(|_, v| v.expires_at > now);
            if guard.len() >= DIRECT_DNS_CACHE_MAX_ENTRIES {
                if let Some(oldest) = guard
                    .iter()
                    .min_by_key(|(_, v)| v.expires_at)
                    .map(|(k, _)| k.clone())
                {
                    guard.remove(&oldest);
                }
            }
        }
        guard.insert(
            key,
            DirectDnsEntry {
                ips,
                expires_at: now + DIRECT_DNS_CACHE_TTL,
            },
        );
    }

    pub fn clear(&self) {
        self.entries.write().unwrap().clear();
    }

    pub fn len(&self) -> usize {
        self.entries.read().unwrap().len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.read().unwrap().is_empty()
    }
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
                if !b.is_empty() {
                    return b.clone();
                }
            }
        }
        self.cfg.primary_socks.clone()
    }

    /// Return the pre-parsed `SocketAddr` for the active upstream SOCKS5 endpoint (if IP:port).
    pub fn active_socks_addr(&self) -> Option<SocketAddr> {
        if self.cfg.failover_enabled
            && self.using_backup.load(Ordering::Relaxed)
            && self
                .cfg
                .backup_socks
                .as_deref()
                .map(|s| !s.is_empty())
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
                .map(|s| !s.is_empty())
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
    let target = TargetAddr::Domain(host.to_string(), port);
    let Ok(mut stream) = socks5_connect(socks, &target, Duration::from_secs(5)).await else {
        return false;
    };
    if port == 80 && !host.bytes().any(|b| b.is_ascii_control() || b.is_ascii_whitespace()) {
        let req = format!(
            "HEAD /generate_204 HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n"
        );
        if tokio::time::timeout(Duration::from_secs(4), stream.write_all(req.as_bytes()))
            .await
            .map(|r| r.is_err())
            .unwrap_or(true)
        {
            return false;
        }
        let mut resp = [0u8; 32];
        matches!(
            tokio::time::timeout(Duration::from_secs(4), stream.read(&mut resp)).await,
            Ok(Ok(n)) if n >= 5 && resp[..n].starts_with(b"HTTP/")
        )
    } else {
        true
    }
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

/// Unified TCP relay used by TUN, TProxy, and Mixed inbounds.
pub async fn relay_tcp<S>(
    ctx: Arc<RouterContext>,
    src_ip: Option<IpAddr>,
    initial_target: TargetAddr,
    mut client: S,
    initial_payload: Vec<u8>,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    ctx.stats.active_tcp.fetch_add(1, Ordering::Relaxed);
    ctx.stats.total_tcp.fetch_add(1, Ordering::Relaxed);
    let _guard = ActiveCounterGuard(&ctx.stats.active_tcp);

    let src_ip = src_ip.map(normalize_ip);
    let mut first_buf = initial_payload;
    let mut dst_domain: Option<String>;
    let mut dst_ip: Option<IpAddr> = None;
    let dst_port = initial_target.port();
    let mut is_fake_or_blocked_range = false;

    // Normalize domain targets that are actually IP literals (e.g. SOCKS5 ATYP=0x03 "198.18.0.5")
    let normalized_target = match initial_target {
        TargetAddr::Ip(sa) => TargetAddr::Ip(normalize_socket_addr(sa)),
        TargetAddr::Domain(d, port) => {
            if let Ok(ip) = d.trim().parse::<IpAddr>() {
                TargetAddr::Ip(SocketAddr::new(normalize_ip(ip), port))
            } else {
                TargetAddr::Domain(d, port)
            }
        }
    };

    match &normalized_target {
        TargetAddr::Domain(d, _) => {
            dst_domain = Some(d.clone());
        }
        TargetAddr::Ip(sa) => {
            if ctx.dns.is_blocked_fakeip_leak(sa.ip()) {
                is_fake_or_blocked_range = true;
                dst_domain = ctx.dns.lookup_domain(sa.ip());
            } else {
                dst_ip = Some(sa.ip());
                dst_domain = ctx.dns.lookup_domain(sa.ip());
            }
        }
    }

    // Sniff first packet(s) if domain is still unknown (direct IP or stale FakeIP).
    // Supports modern Chromium post-quantum TLS 1.3 ClientHellos (>1460B split across 2 segments).
    if dst_domain.is_none() {
        let peek_deadline = tokio::time::Instant::now() + Duration::from_millis(120);
        if first_buf.is_empty() {
            let mut peek = vec![0u8; 4096];
            match tokio::time::timeout_at(peek_deadline, client.read(&mut peek)).await {
                Ok(Ok(0)) => {
                    if is_fake_or_blocked_range {
                        return Ok(());
                    }
                }
                Ok(Ok(n)) => {
                    peek.truncate(n);
                    first_buf = peek;
                }
                Ok(Err(e)) => return Err(e),
                Err(_) => {
                    // Timeout: likely server-speaks-first protocol (SSH/SMTP/MySQL), proceed without sniffing
                }
            }
        }
        // If this looks like an incomplete TLS ClientHello record, try one more short read within budget
        if first_buf.len() >= 5 && first_buf[0] == 0x16 && first_buf[1] == 0x03 {
            let record_len = u16::from_be_bytes([first_buf[3], first_buf[4]]) as usize;
            let needed = (5 + record_len).min(4096);
            if first_buf.len() < needed {
                let mut extra = vec![0u8; needed - first_buf.len()];
                if let Ok(Ok(n)) =
                    tokio::time::timeout_at(peek_deadline, client.read(&mut extra)).await
                {
                    if n > 0 {
                        first_buf.extend_from_slice(&extra[..n]);
                    }
                }
            }
        }
        if !first_buf.is_empty() {
            if let Some(res) = sniff_tcp(&first_buf) {
                match res {
                    SniffResult::TlsSni(s) | SniffResult::HttpHost(s) => dst_domain = Some(s),
                    SniffResult::QuicInitial => {}
                }
            }
        }
    }

    // Safety guard: never forward unresolved FakeIP or RFC 2544 198.18.0.0/15 upstream or direct
    if is_fake_or_blocked_range && dst_domain.is_none() {
        return Ok(());
    }

    let action = {
        let engine = ctx.rules.read().unwrap();
        engine.decide(src_ip, dst_domain.as_deref(), dst_ip, false, dst_port)
    };

    match action {
        Action::Block => return Ok(()),
        Action::Direct => {
            let connect_addrs: Vec<SocketAddr> = match dst_ip {
                Some(ip) => {
                    if ctx.dns.is_blocked_fakeip_leak(ip) {
                        return Ok(());
                    }
                    vec![SocketAddr::new(ip, dst_port)]
                }
                None => {
                    let Some(ref dom) = dst_domain else {
                        return Ok(());
                    };
                    let ips = if let Some(cached) = ctx.direct_dns_cache.get(dom) {
                        cached
                    } else {
                        // Prefer direct CN UDP DNS (SO_MARK) so we don't loop through local FakeIP dnsmasq
                        let mut resolved = ctx.dns.resolve_direct_ips(dom, ctx.cfg.ipv6).await;
                        if resolved.is_empty() {
                            if let Ok(addrs) = tokio::net::lookup_host((dom.as_str(), dst_port)).await {
                                for sa in addrs.into_iter().map(normalize_socket_addr) {
                                    let ip = sa.ip();
                                    if !ctx.dns.is_blocked_fakeip_leak(ip) && !resolved.contains(&ip) {
                                        resolved.push(ip);
                                    }
                                }
                            }
                        }
                        if !resolved.is_empty() {
                            ctx.direct_dns_cache.insert(dom, resolved.clone());
                        }
                        resolved
                    };
                    let addrs: Vec<SocketAddr> = ips
                        .into_iter()
                        .filter(|ip| !ctx.dns.is_blocked_fakeip_leak(*ip))
                        .map(|ip| SocketAddr::new(ip, dst_port))
                        .collect();
                    if addrs.is_empty() {
                        return Ok(());
                    }
                    addrs
                }
            };
            let mut remote = dial_direct_happy_eyeballs(
                &connect_addrs,
                ctx.cfg.so_mark,
                Duration::from_secs(8),
            )
            .await?;
            if !first_buf.is_empty() {
                remote.write_all(&first_buf).await?;
                ctx.stats
                    .tx_bytes
                    .fetch_add(first_buf.len() as u64, Ordering::Relaxed);
            }
            let mut counted_client = CountingStream {
                inner: &mut client,
                tx_bytes: &ctx.stats.tx_bytes,
                rx_bytes: &ctx.stats.rx_bytes,
            };
            let _ = tokio::io::copy_bidirectional_with_sizes(
                &mut counted_client,
                &mut remote,
                65536,
                65536,
            )
            .await;
        }
        Action::Proxy => {
            let proxy_target = if let Some(dom) = dst_domain {
                TargetAddr::Domain(dom, dst_port)
            } else {
                normalized_target
            };
            // Final anti-SSRF guard: 198.18.0.0/15 / FakeIP must NEVER be dialed to upstream proxy
            if let TargetAddr::Ip(sa) = &proxy_target {
                if ctx.dns.is_blocked_fakeip_leak(sa.ip()) {
                    return Ok(());
                }
            }
            let mut remote = if let Some(sa) = ctx.upstream.active_socks_addr() {
                socks5_connect_addr(sa, &proxy_target, Duration::from_secs(10)).await?
            } else {
                let socks = ctx.upstream.active_socks();
                socks5_connect(&socks, &proxy_target, Duration::from_secs(10)).await?
            };
            if !first_buf.is_empty() {
                remote.write_all(&first_buf).await?;
                ctx.stats
                    .tx_bytes
                    .fetch_add(first_buf.len() as u64, Ordering::Relaxed);
            }
            let mut counted_client = CountingStream {
                inner: &mut client,
                tx_bytes: &ctx.stats.tx_bytes,
                rx_bytes: &ctx.stats.rx_bytes,
            };
            let _ = tokio::io::copy_bidirectional_with_sizes(
                &mut counted_client,
                &mut remote,
                65536,
                65536,
            )
            .await;
        }
    }

    Ok(())
}

/// Zero-copy stream wrapper around the client side of a TCP relay that updates
/// `tx_bytes` (read from client) and `rx_bytes` (written to client) in real time
/// on every I/O chunk, rather than waiting for `copy_bidirectional_with_sizes` to return.
struct CountingStream<'a, S> {
    inner: &'a mut S,
    tx_bytes: &'a AtomicU64,
    rx_bytes: &'a AtomicU64,
}

impl<S: AsyncRead + Unpin> AsyncRead for CountingStream<'_, S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let poll = Pin::new(&mut *self.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = &poll {
            let added = buf.filled().len().saturating_sub(before);
            if added > 0 {
                self.tx_bytes.fetch_add(added as u64, Ordering::Relaxed);
            }
        }
        poll
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for CountingStream<'_, S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let poll = Pin::new(&mut *self.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = &poll {
            if *n > 0 {
                self.rx_bytes.fetch_add(*n as u64, Ordering::Relaxed);
            }
        }
        poll
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.inner).poll_shutdown(cx)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let poll = Pin::new(&mut *self.inner).poll_write_vectored(cx, bufs);
        if let Poll::Ready(Ok(n)) = &poll {
            if *n > 0 {
                self.rx_bytes.fetch_add(*n as u64, Ordering::Relaxed);
            }
        }
        poll
    }
}

struct ActiveCounterGuard<'a>(&'a AtomicU64);
impl Drop for ActiveCounterGuard<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Reply packet pushed back from a direct UDP socket or UoT stream to TUN / TProxy.
#[derive(Debug, Clone)]
pub struct UdpReply {
    pub src: SocketAddr,
    pub dst: SocketAddr,
    pub payload: Vec<u8>,
}

#[derive(Hash, Eq, PartialEq, Clone, Debug)]
struct UdpSessionKey {
    client: SocketAddr,
    is_proxy: bool,
    is_v6: bool,
}

struct UdpSessionHandle {
    id: u64,
    tx: mpsc::Sender<(SocketAddr, TargetAddr, Vec<u8>)>,
    /// Elapsed milliseconds since `UdpRelayPool::epoch` (lock-free update on every packet).
    last_active_ms: Arc<AtomicU64>,
}

/// Manages NATed UDP sessions (Direct SO_MARK sockets + SagerNet UoT v2/v1 multiplexed tunnels).
pub struct UdpRelayPool {
    ctx: Arc<RouterContext>,
    reply_tx: mpsc::Sender<UdpReply>,
    sessions: Arc<RwLock<HashMap<UdpSessionKey, UdpSessionHandle>>>,
    next_session_id: AtomicU64,
    epoch: Instant,
}

impl UdpRelayPool {
    pub fn new(ctx: Arc<RouterContext>, reply_tx: mpsc::Sender<UdpReply>) -> Arc<Self> {
        let epoch = Instant::now();
        let sessions = Arc::new(RwLock::new(HashMap::<UdpSessionKey, UdpSessionHandle>::new()));
        let pool = Arc::new(Self {
            ctx,
            reply_tx,
            sessions: sessions.clone(),
            next_session_id: AtomicU64::new(1),
            epoch,
        });
        // Periodic reaper for idle UDP sessions; exits automatically when pool is dropped
        let weak_sessions = Arc::downgrade(&sessions);
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(30)).await;
                let Some(map_arc) = weak_sessions.upgrade() else {
                    break;
                };
                let now_ms = epoch.elapsed().as_millis() as u64;
                let mut map = map_arc.write().unwrap();
                map.retain(|_, handle| {
                    let last = handle.last_active_ms.load(Ordering::Relaxed);
                    now_ms.saturating_sub(last) < 100_000 && !handle.tx.is_closed()
                });
            }
        });
        pool
    }

    fn now_ms(&self) -> u64 {
        self.epoch.elapsed().as_millis() as u64
    }

    pub async fn handle_packet(&self, client: SocketAddr, orig_dst: SocketAddr, payload: Vec<u8>) {
        if payload.is_empty() {
            return;
        }
        let client = normalize_socket_addr(client);
        let orig_dst = normalize_socket_addr(orig_dst);

        let is_fake_or_blocked = self.ctx.dns.is_blocked_fakeip_leak(orig_dst.ip());
        let domain = self.ctx.dns.lookup_domain(orig_dst.ip());
        let dst_ip_for_rule = if is_fake_or_blocked {
            None
        } else {
            Some(orig_dst.ip())
        };

        // Never forward unresolved 198.18.0.0/15 or FakeIP UDP packets anywhere
        if is_fake_or_blocked && domain.is_none() {
            return;
        }

        let action = {
            let engine = self.ctx.rules.read().unwrap();
            engine.decide(
                Some(client.ip()),
                domain.as_deref(),
                dst_ip_for_rule,
                true,
                orig_dst.port(),
            )
        };

        match action {
            Action::Block => (),
            Action::Proxy => {
                if !self.ctx.cfg.udp_enabled || self.ctx.cfg.uot_version == 0 {
                    return;
                }
                // Resolve FakeIP before sending over UoT so 198.18.0.0/15 NEVER hits PixelCatICU/forwardproxy SSRF ACL
                let target = if is_fake_or_blocked {
                    let Some(ref dom) = domain else {
                        return;
                    };
                    if let Some(real_ip) = self
                        .ctx
                        .dns
                        .resolve_remote_ip(dom, orig_dst.is_ipv6())
                        .await
                    {
                        if is_private_or_reserved(real_ip)
                            || self.ctx.dns.is_blocked_fakeip_leak(real_ip)
                        {
                            return;
                        }
                        TargetAddr::Ip(SocketAddr::new(real_ip, orig_dst.port()))
                    } else {
                        TargetAddr::Domain(dom.clone(), orig_dst.port())
                    }
                } else {
                    if self.ctx.dns.is_blocked_fakeip_leak(orig_dst.ip()) {
                        return;
                    }
                    TargetAddr::Ip(orig_dst)
                };

                self.dispatch(client, orig_dst, target, payload, true).await;
            }
            Action::Direct => {
                if is_fake_or_blocked {
                    return;
                }
                self.dispatch(client, orig_dst, TargetAddr::Ip(orig_dst), payload, false)
                    .await;
            }
        }
    }

    async fn dispatch(
        &self,
        client: SocketAddr,
        orig_dst: SocketAddr,
        target: TargetAddr,
        payload: Vec<u8>,
        is_proxy: bool,
    ) {
        let key = UdpSessionKey {
            client,
            is_proxy,
            is_v6: orig_dst.is_ipv6(),
        };
        let now_ms = self.now_ms();

        // Fast path: reuse existing live session under read lock
        let existing = {
            let map = self.sessions.read().unwrap();
            map.get(&key)
                .map(|h| (h.tx.clone(), h.last_active_ms.clone()))
        };

        let mut packet = (orig_dst, target, payload);
        if let Some((tx, last)) = existing {
            last.store(now_ms, Ordering::Relaxed);
            match tx.try_send(packet) {
                Ok(()) => return,
                Err(mpsc::error::TrySendError::Full(_)) => {
                    // Standard UDP tail-drop under burst congestion; NEVER tear down active NAT/UoT session!
                    return;
                }
                Err(mpsc::error::TrySendError::Closed(p)) => {
                    packet = p;
                }
            }
        }

        // Slow path: acquire write lock, re-check for concurrent creation, then spawn exactly one session
        let (session_id, rx, last_active_ms) = {
            let mut map = self.sessions.write().unwrap();
            if let Some(existing) = map.get(&key) {
                if !existing.tx.is_closed() {
                    existing.last_active_ms.store(now_ms, Ordering::Relaxed);
                    let _ = existing.tx.try_send(packet);
                    return;
                }
            }

            let session_id = self.next_session_id.fetch_add(1, Ordering::Relaxed);
            let (tx, rx) = mpsc::channel::<(SocketAddr, TargetAddr, Vec<u8>)>(128);
            let last_active_ms = Arc::new(AtomicU64::new(now_ms));
            let _ = tx.try_send(packet);
            map.insert(
                key.clone(),
                UdpSessionHandle {
                    id: session_id,
                    tx,
                    last_active_ms: last_active_ms.clone(),
                },
            );
            (session_id, rx, last_active_ms)
        };

        let ctx = self.ctx.clone();
        let reply_tx = self.reply_tx.clone();
        let sessions = self.sessions.clone();
        let epoch = self.epoch;

        tokio::spawn(async move {
            ctx.stats.active_udp.fetch_add(1, Ordering::Relaxed);
            ctx.stats.total_udp.fetch_add(1, Ordering::Relaxed);
            let _guard = ActiveCounterGuard(&ctx.stats.active_udp);

            if is_proxy {
                run_uot_session(ctx.clone(), client, rx, reply_tx, last_active_ms, epoch).await;
            } else {
                run_direct_udp_session(
                    ctx.clone(),
                    client,
                    orig_dst.is_ipv6(),
                    rx,
                    reply_tx,
                    last_active_ms,
                    epoch,
                )
                .await;
            }

            // Only remove our own session entry (never delete a newer replacement session!)
            let mut map = sessions.write().unwrap();
            if let Some(cur) = map.get(&key) {
                if cur.id == session_id {
                    map.remove(&key);
                }
            }
        });
    }
}

async fn run_uot_session(
    ctx: Arc<RouterContext>,
    client: SocketAddr,
    mut rx: mpsc::Receiver<(SocketAddr, TargetAddr, Vec<u8>)>,
    reply_tx: mpsc::Sender<UdpReply>,
    last_active_ms: Arc<AtomicU64>,
    epoch: Instant,
) {
    let socks = ctx.upstream.active_socks();
    let conn =
        match UotConn::dial_multiplexed(&socks, ctx.cfg.uot_version, Duration::from_secs(8)).await {
            Ok(c) => c,
            Err(_) => return,
        };
    let (mut reader, mut writer) = conn.into_split();

    // Map real remote IP back to original FakeIP if client originally sent to FakeIP (bounded at 512 entries)
    let fake_reverse = Arc::new(RwLock::new(HashMap::<SocketAddr, SocketAddr>::new()));
    let fake_rev_r = fake_reverse.clone();
    let stats_r = ctx.stats.clone();
    let last_r = last_active_ms.clone();

    let mut read_task = tokio::spawn(async move {
        while let Ok(Ok((src_target, data))) =
            tokio::time::timeout(Duration::from_secs(110), reader.recv_packet()).await
        {
            last_r.store(epoch.elapsed().as_millis() as u64, Ordering::Relaxed);
            stats_r.rx_bytes.fetch_add(data.len() as u64, Ordering::Relaxed);
            let src_sa = match src_target {
                TargetAddr::Ip(sa) => {
                    let norm = normalize_socket_addr(sa);
                    let map = fake_rev_r.read().unwrap();
                    map.get(&norm).copied().unwrap_or(norm)
                }
                TargetAddr::Domain(_, _) => continue,
            };
            if reply_tx
                .send(UdpReply {
                    src: src_sa,
                    dst: client,
                    payload: data,
                })
                .await
                .is_err()
            {
                break;
            }
        }
    });

    loop {
        tokio::select! {
            _ = &mut read_task => {
                // Upstream UoT closed or timed out; exit immediately rather than hanging
                break;
            }
            maybe_pkt = rx.recv() => {
                let Some((orig_dst, target, data)) = maybe_pkt else {
                    break;
                };
                last_active_ms.store(epoch.elapsed().as_millis() as u64, Ordering::Relaxed);
                if let TargetAddr::Ip(real_sa) = target {
                    let norm_real = normalize_socket_addr(real_sa);
                    if norm_real != orig_dst {
                        let mut map = fake_reverse.write().unwrap();
                        if map.len() >= 512 {
                            map.clear();
                        }
                        map.insert(norm_real, orig_dst);
                    }
                }
                ctx.stats.tx_bytes.fetch_add(data.len() as u64, Ordering::Relaxed);
                if writer.send_packet(&target, &data).await.is_err() {
                    break;
                }
            }
        }
    }

    let _ = writer.shutdown().await;
    read_task.abort();
}

async fn run_direct_udp_session(
    ctx: Arc<RouterContext>,
    client: SocketAddr,
    is_v6: bool,
    mut rx: mpsc::Receiver<(SocketAddr, TargetAddr, Vec<u8>)>,
    reply_tx: mpsc::Sender<UdpReply>,
    last_active_ms: Arc<AtomicU64>,
    epoch: Instant,
) {
    let Ok(sock) = bind_direct_udp(is_v6, ctx.cfg.so_mark) else {
        return;
    };
    let sock = Arc::new(sock);
    let sock_r = sock.clone();
    let stats_r = ctx.stats.clone();
    let last_r = last_active_ms.clone();

    let mut read_task = tokio::spawn(async move {
        let mut buf = vec![0u8; 65535];
        while let Ok(Ok((n, peer))) =
            tokio::time::timeout(Duration::from_secs(90), sock_r.recv_from(&mut buf)).await
        {
            last_r.store(epoch.elapsed().as_millis() as u64, Ordering::Relaxed);
            stats_r.rx_bytes.fetch_add(n as u64, Ordering::Relaxed);
            if reply_tx
                .send(UdpReply {
                    src: normalize_socket_addr(peer),
                    dst: client,
                    payload: buf[..n].to_vec(),
                })
                .await
                .is_err()
            {
                break;
            }
        }
    });

    loop {
        tokio::select! {
            _ = &mut read_task => break,
            maybe_pkt = rx.recv() => {
                let Some((_, target, data)) = maybe_pkt else {
                    break;
                };
                last_active_ms.store(epoch.elapsed().as_millis() as u64, Ordering::Relaxed);
                if let TargetAddr::Ip(sa) = target {
                    ctx.stats.tx_bytes.fetch_add(data.len() as u64, Ordering::Relaxed);
                    if sock.send_to(&data, normalize_socket_addr(sa)).await.is_err() {
                        break;
                    }
                }
            }
        }
    }

    read_task.abort();
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::RoutingMode;
    use std::net::Ipv4Addr;
    use tokio::net::TcpListener;
    use tokio::sync::oneshot;

    fn make_test_ctx(mode: RoutingMode, upstream_socks: String) -> Arc<RouterContext> {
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

    #[tokio::test]
    async fn relay_tcp_direct_updates_stats_in_real_time_before_close() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_addr = listener.local_addr().unwrap();
        let (hold_tx, hold_rx) = oneshot::channel::<()>();

        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            // Round 1: initial_payload (16B) + streamed upload (4096B), reply with 8192B download
            let mut r1 = vec![0u8; 16 + 4096];
            sock.read_exact(&mut r1).await.unwrap();
            sock.write_all(&vec![0xABu8; 8192]).await.unwrap();

            // Round 2 while still open: upload 2048B, reply with 4096B
            let mut r2 = vec![0u8; 2048];
            sock.read_exact(&mut r2).await.unwrap();
            sock.write_all(&vec![0xCDu8; 4096]).await.unwrap();

            // Keep connection alive until test releases it
            let _ = hold_rx.await;
        });

        let ctx = make_test_ctx(RoutingMode::BypassCn, "127.0.0.1:1".to_string());
        let (mut app_side, relay_side) = tokio::io::duplex(64 * 1024);

        let relay_ctx = ctx.clone();
        let relay_task = tokio::spawn(async move {
            relay_tcp(
                relay_ctx,
                None,
                TargetAddr::Ip(target_addr),
                relay_side,
                vec![0x11u8; 16],
            )
            .await
        });

        // Round 1 streaming while TCP connection remains open
        app_side.write_all(&vec![0x22u8; 4096]).await.unwrap();
        let mut down1 = vec![0u8; 8192];
        app_side.read_exact(&mut down1).await.unwrap();

        assert_eq!(ctx.stats.active_tcp.load(Ordering::Relaxed), 1);
        assert_eq!(ctx.stats.tx_bytes.load(Ordering::Relaxed), 16 + 4096);
        assert_eq!(ctx.stats.rx_bytes.load(Ordering::Relaxed), 8192);

        // Round 2 streaming on the exact same open TCP connection
        app_side.write_all(&vec![0x33u8; 2048]).await.unwrap();
        let mut down2 = vec![0u8; 4096];
        app_side.read_exact(&mut down2).await.unwrap();

        assert_eq!(ctx.stats.active_tcp.load(Ordering::Relaxed), 1);
        assert_eq!(ctx.stats.tx_bytes.load(Ordering::Relaxed), 16 + 4096 + 2048);
        assert_eq!(ctx.stats.rx_bytes.load(Ordering::Relaxed), 8192 + 4096);

        // Close cleanly and verify zero double-counting on teardown
        drop(app_side);
        let _ = hold_tx.send(());
        relay_task.await.unwrap().unwrap();
        server.await.unwrap();

        assert_eq!(ctx.stats.active_tcp.load(Ordering::Relaxed), 0);
        assert_eq!(ctx.stats.tx_bytes.load(Ordering::Relaxed), 16 + 4096 + 2048);
        assert_eq!(ctx.stats.rx_bytes.load(Ordering::Relaxed), 8192 + 4096);
    }

    #[tokio::test]
    async fn relay_tcp_proxy_updates_stats_in_real_time_before_close() {
        let socks_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let socks_addr = socks_listener.local_addr().unwrap();
        let (hold_tx, hold_rx) = oneshot::channel::<()>();

        let socks_server = tokio::spawn(async move {
            let (mut sock, _) = socks_listener.accept().await.unwrap();
            let mut greet = [0u8; 3];
            sock.read_exact(&mut greet).await.unwrap();
            assert_eq!(greet[0], 0x05);
            sock.write_all(&[0x05, 0x00]).await.unwrap();

            let mut hdr = [0u8; 4];
            sock.read_exact(&mut hdr).await.unwrap();
            assert_eq!(hdr, [0x05, 0x01, 0x00, 0x03]);
            let mut dlen = [0u8; 1];
            sock.read_exact(&mut dlen).await.unwrap();
            let mut rest = vec![0u8; dlen[0] as usize + 2];
            sock.read_exact(&mut rest).await.unwrap();

            sock.write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await
                .unwrap();

            let mut up = vec![0u8; 24 + 3000];
            sock.read_exact(&mut up).await.unwrap();
            sock.write_all(&vec![0x55u8; 10_000]).await.unwrap();

            let _ = hold_rx.await;
        });

        let ctx = make_test_ctx(RoutingMode::Global, socks_addr.to_string());
        let (mut app_side, relay_side) = tokio::io::duplex(64 * 1024);

        let relay_ctx = ctx.clone();
        let relay_task = tokio::spawn(async move {
            relay_tcp(
                relay_ctx,
                None,
                TargetAddr::Domain("stream.example.com".to_string(), 443),
                relay_side,
                vec![0x77u8; 24],
            )
            .await
        });

        app_side.write_all(&vec![0x88u8; 3000]).await.unwrap();
        let mut down = vec![0u8; 10_000];
        app_side.read_exact(&mut down).await.unwrap();

        // Live stats must update BEFORE tunnel closes
        assert_eq!(ctx.stats.active_tcp.load(Ordering::Relaxed), 1);
        assert_eq!(ctx.stats.tx_bytes.load(Ordering::Relaxed), 24 + 3000);
        assert_eq!(ctx.stats.rx_bytes.load(Ordering::Relaxed), 10_000);

        drop(app_side);
        let _ = hold_tx.send(());
        relay_task.await.unwrap().unwrap();
        socks_server.await.unwrap();

        assert_eq!(ctx.stats.active_tcp.load(Ordering::Relaxed), 0);
        assert_eq!(ctx.stats.tx_bytes.load(Ordering::Relaxed), 24 + 3000);
        assert_eq!(ctx.stats.rx_bytes.load(Ordering::Relaxed), 10_000);
    }

    #[test]
    fn direct_dns_cache_bounds_and_clears_on_reload_and_mode_switch() {
        let ctx = make_test_ctx(RoutingMode::BypassCn, "127.0.0.1:1080".to_string());
        assert_eq!(
            ctx.upstream.active_socks_addr(),
            Some("127.0.0.1:1080".parse().unwrap())
        );

        let ip = IpAddr::V4(Ipv4Addr::new(223, 5, 5, 5));
        ctx.direct_dns_cache.insert("Example.COM.", vec![ip]);
        assert_eq!(ctx.direct_dns_cache.get("example.com"), Some(vec![ip]));

        // Verify 1024-entry bound
        for i in 0..1100u32 {
            ctx.direct_dns_cache.insert(
                &format!("host-{i}.example.cn"),
                vec![IpAddr::V4(Ipv4Addr::from(0x0A00_0000 + i))],
            );
        }
        assert!(ctx.direct_dns_cache.len() <= DIRECT_DNS_CACHE_MAX_ENTRIES);

        // Cleared on reload_rules()
        ctx.reload_rules();
        assert!(ctx.direct_dns_cache.is_empty());

        // Cleared on set_routing_mode()
        ctx.direct_dns_cache.insert("baidu.com", vec![ip]);
        assert!(!ctx.direct_dns_cache.is_empty());
        ctx.set_routing_mode(RoutingMode::Direct);
        assert!(ctx.direct_dns_cache.is_empty());
    }
}
