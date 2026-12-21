pub mod mixed;
pub mod tproxy;
pub mod tun;

use crate::config::{RouterConfig, UpstreamConfig};
use crate::dns::SplitDnsService;
use crate::router::{Action, RuleEngine};
use crate::sniff::{sniff_tcp, SniffResult};
use crate::socks5::{bind_direct_udp, dial_direct_tcp, socks5_connect, TargetAddr};
use crate::uot::UotConn;
use serde::Serialize;
use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::mpsc;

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
    using_backup: AtomicBool,
}

impl UpstreamManager {
    pub fn new(cfg: UpstreamConfig) -> Arc<Self> {
        Arc::new(Self {
            cfg,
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

    pub fn status(&self) -> UpstreamStatus {
        let on_backup = self.cfg.failover_enabled
            && self.using_backup.load(Ordering::Relaxed)
            && self.cfg.backup_socks.as_deref().map(|s| !s.is_empty()).unwrap_or(false);
        UpstreamStatus {
            active_role: if on_backup { "backup" } else { "primary" }.to_string(),
            active_socks: self.active_socks(),
            failover_enabled: self.cfg.failover_enabled,
            primary_socks: self.cfg.primary_socks.clone(),
            backup_socks: self.cfg.backup_socks.clone(),
        }
    }

    /// Background health-probe loop: only runs when failover_enabled and backup_socks are configured.
    pub fn spawn_failover_loop(self: &Arc<Self>) {
        if !self.cfg.failover_enabled {
            return;
        }
        let Some(ref backup) = self.cfg.backup_socks else {
            return;
        };
        if backup.trim().is_empty() {
            return;
        }
        let mgr = self.clone();
        tokio::spawn(async move {
            let interval = Duration::from_secs(mgr.cfg.probe_interval_secs.max(10));
            let fail_threshold = mgr.cfg.fail_threshold.max(1);
            let recover_threshold = mgr.cfg.recover_threshold.max(1);
            let probe_target = TargetAddr::Domain(mgr.cfg.probe_host.clone(), mgr.cfg.probe_port);

            let mut consecutive_failures = 0u32;
            let mut consecutive_successes = 0u32;

            loop {
                tokio::time::sleep(interval).await;
                let ok = socks5_connect(&mgr.cfg.primary_socks, &probe_target, Duration::from_secs(5))
                    .await
                    .is_ok();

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

pub struct RouterContext {
    pub cfg: RouterConfig,
    pub rules: Arc<RwLock<RuleEngine>>,
    pub dns: Arc<SplitDnsService>,
    pub upstream: Arc<UpstreamManager>,
    pub stats: Arc<TrafficStats>,
}

impl RouterContext {
    pub fn reload_rules(&self) -> crate::router::RuleStats {
        let new_engine = RuleEngine::build(&self.cfg);
        let stats = new_engine.stats();
        let mut guard = self.rules.write().unwrap();
        *guard = new_engine;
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

    let mut first_buf = initial_payload;
    let mut dst_domain: Option<String>;
    let mut dst_ip: Option<IpAddr> = None;
    let dst_port = initial_target.port();
    let mut is_fake_ip = false;

    match &initial_target {
        TargetAddr::Domain(d, _) => {
            dst_domain = Some(d.clone());
        }
        TargetAddr::Ip(sa) => {
            if ctx.dns.is_fake_ip(sa.ip()) {
                is_fake_ip = true;
                dst_domain = ctx.dns.lookup_domain(sa.ip());
                if dst_domain.is_none() {
                    // FakeIP not found in map (e.g., stale client cache after restart): try sniffing!
                }
            } else {
                dst_ip = Some(sa.ip());
                dst_domain = ctx.dns.lookup_domain(sa.ip());
            }
        }
    }

    // Sniff first packet if domain is still unknown (e.g. direct IP connection or stale FakeIP)
    if dst_domain.is_none() && first_buf.is_empty() {
        let mut peek = vec![0u8; 2048];
        if let Ok(Ok(n)) = tokio::time::timeout(Duration::from_millis(120), client.read(&mut peek)).await {
            if n > 0 {
                peek.truncate(n);
                first_buf = peek;
            }
        }
    }
    if dst_domain.is_none() && !first_buf.is_empty() {
        if let Some(res) = sniff_tcp(&first_buf) {
            match res {
                SniffResult::TlsSni(s) | SniffResult::HttpHost(s) => dst_domain = Some(s),
                SniffResult::QuicInitial => {}
            }
        }
    }

    // Safety guard: never forward unresolved FakeIP (198.18.0.0/15) upstream
    if is_fake_ip && dst_domain.is_none() {
        return Ok(());
    }

    let action = {
        let engine = ctx.rules.read().unwrap();
        engine.decide(src_ip, dst_domain.as_deref(), dst_ip, false, dst_port)
    };

    match action {
        Action::Block => return Ok(()),
        Action::Direct => {
            let connect_addr = match dst_ip {
                Some(ip) => SocketAddr::new(ip, dst_port),
                None => {
                    let Some(ref dom) = dst_domain else {
                        return Ok(());
                    };
                    let addrs = tokio::net::lookup_host((dom.as_str(), dst_port)).await?;
                    let Some(sa) = addrs.into_iter().next() else {
                        return Ok(());
                    };
                    sa
                }
            };
            let mut remote = dial_direct_tcp(connect_addr, ctx.cfg.so_mark, Duration::from_secs(8)).await?;
            if !first_buf.is_empty() {
                remote.write_all(&first_buf).await?;
                ctx.stats.tx_bytes.fetch_add(first_buf.len() as u64, Ordering::Relaxed);
            }
            copy_bidirectional_counted(&mut client, &mut remote, &ctx.stats).await?;
        }
        Action::Proxy => {
            let proxy_target = if let Some(dom) = dst_domain {
                TargetAddr::Domain(dom, dst_port)
            } else {
                initial_target
            };
            let socks = ctx.upstream.active_socks();
            let mut remote = socks5_connect(&socks, &proxy_target, Duration::from_secs(10)).await?;
            if !first_buf.is_empty() {
                remote.write_all(&first_buf).await?;
                ctx.stats.tx_bytes.fetch_add(first_buf.len() as u64, Ordering::Relaxed);
            }
            copy_bidirectional_counted(&mut client, &mut remote, &ctx.stats).await?;
        }
    }

    Ok(())
}

async fn copy_bidirectional_counted<A, B>(
    client: &mut A,
    remote: &mut B,
    stats: &TrafficStats,
) -> io::Result<()>
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    match tokio::io::copy_bidirectional(client, remote).await {
        Ok((tx, rx)) => {
            stats.tx_bytes.fetch_add(tx, Ordering::Relaxed);
            stats.rx_bytes.fetch_add(rx, Ordering::Relaxed);
            Ok(())
        }
        Err(e) => {
            // Normal peer reset/EOF is expected in transparent proxy flows
            let _ = e;
            Ok(())
        }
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
    tx: mpsc::Sender<(SocketAddr, TargetAddr, Vec<u8>)>,
    last_active: Arc<RwLock<Instant>>,
}

/// Manages NATed UDP sessions (Direct SO_MARK sockets + SagerNet UoT v2/v1 multiplexed tunnels).
pub struct UdpRelayPool {
    ctx: Arc<RouterContext>,
    reply_tx: mpsc::Sender<UdpReply>,
    sessions: Arc<RwLock<HashMap<UdpSessionKey, UdpSessionHandle>>>,
}

impl UdpRelayPool {
    pub fn new(ctx: Arc<RouterContext>, reply_tx: mpsc::Sender<UdpReply>) -> Arc<Self> {
        let pool = Arc::new(Self {
            ctx,
            reply_tx,
            sessions: Arc::new(RwLock::new(HashMap::new())),
        });
        // Periodic reaper for idle UDP sessions
        let reaper = pool.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(30)).await;
                let now = Instant::now();
                let mut map = reaper.sessions.write().unwrap();
                map.retain(|_, handle| {
                    let last = *handle.last_active.read().unwrap();
                    now.duration_since(last) < Duration::from_secs(100)
                });
            }
        });
        pool
    }

    pub async fn handle_packet(&self, client: SocketAddr, orig_dst: SocketAddr, payload: Vec<u8>) {
        if payload.is_empty() {
            return;
        }
        let is_fake = self.ctx.dns.is_fake_ip(orig_dst.ip());
        let domain = self.ctx.dns.lookup_domain(orig_dst.ip());
        let dst_ip_for_rule = if is_fake { None } else { Some(orig_dst.ip()) };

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
            Action::Block => return,
            Action::Proxy => {
                if !self.ctx.cfg.udp_enabled || self.ctx.cfg.uot_version == 0 {
                    return;
                }
                // Resolve FakeIP before sending over UoT so 198.18.0.0/15 NEVER hits PixelCatICU/forwardproxy SSRF ACL
                let target = if is_fake {
                    let Some(ref dom) = domain else {
                        return;
                    };
                    if let Some(real_ip) = self
                        .ctx
                        .dns
                        .resolve_remote_ip(dom, orig_dst.is_ipv6())
                        .await
                    {
                        TargetAddr::Ip(SocketAddr::new(real_ip, orig_dst.port()))
                    } else {
                        TargetAddr::Domain(dom.clone(), orig_dst.port())
                    }
                } else {
                    TargetAddr::Ip(orig_dst)
                };

                self.dispatch(client, orig_dst, target, payload, true).await;
            }
            Action::Direct => {
                if is_fake {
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

        let existing = {
            let map = self.sessions.read().unwrap();
            map.get(&key).map(|h| (h.tx.clone(), h.last_active.clone()))
        };

        let mut packet = (orig_dst, target, payload);
        if let Some((tx, last)) = existing {
            *last.write().unwrap() = Instant::now();
            match tx.try_send(packet) {
                Ok(()) => return,
                Err(mpsc::error::TrySendError::Full(p)) | Err(mpsc::error::TrySendError::Closed(p)) => {
                    packet = p;
                }
            }
            // Channel closed/full -> recreate below
            self.sessions.write().unwrap().remove(&key);
        }

        let (tx, rx) = mpsc::channel::<(SocketAddr, TargetAddr, Vec<u8>)>(64);
        let last_active = Arc::new(RwLock::new(Instant::now()));
        {
            let mut map = self.sessions.write().unwrap();
            map.insert(
                key.clone(),
                UdpSessionHandle {
                    tx: tx.clone(),
                    last_active: last_active.clone(),
                },
            );
        }

        let _ = tx.try_send(packet);

        let ctx = self.ctx.clone();
        let reply_tx = self.reply_tx.clone();
        let sessions = self.sessions.clone();

        tokio::spawn(async move {
            ctx.stats.active_udp.fetch_add(1, Ordering::Relaxed);
            ctx.stats.total_udp.fetch_add(1, Ordering::Relaxed);
            if is_proxy {
                run_uot_session(ctx.clone(), client, rx, reply_tx, last_active).await;
            } else {
                run_direct_udp_session(ctx.clone(), client, orig_dst.is_ipv6(), rx, reply_tx, last_active)
                    .await;
            }
            ctx.stats.active_udp.fetch_sub(1, Ordering::Relaxed);
            sessions.write().unwrap().remove(&key);
        });
    }
}

async fn run_uot_session(
    ctx: Arc<RouterContext>,
    client: SocketAddr,
    mut rx: mpsc::Receiver<(SocketAddr, TargetAddr, Vec<u8>)>,
    reply_tx: mpsc::Sender<UdpReply>,
    last_active: Arc<RwLock<Instant>>,
) {
    let socks = ctx.upstream.active_socks();
    let conn = match UotConn::dial_multiplexed(&socks, ctx.cfg.uot_version, Duration::from_secs(8)).await {
        Ok(c) => c,
        Err(_) => return,
    };
    let (mut reader, mut writer) = conn.into_split();

    // Map real remote IP back to original FakeIP if client originally sent to FakeIP
    let fake_reverse = Arc::new(RwLock::new(HashMap::<SocketAddr, SocketAddr>::new()));
    let fake_rev_r = fake_reverse.clone();
    let stats_r = ctx.stats.clone();
    let last_r = last_active.clone();

    let read_task = tokio::spawn(async move {
        loop {
            match tokio::time::timeout(Duration::from_secs(110), reader.recv_packet()).await {
                Ok(Ok((src_target, data))) => {
                    *last_r.write().unwrap() = Instant::now();
                    stats_r.rx_bytes.fetch_add(data.len() as u64, Ordering::Relaxed);
                    let src_sa = match src_target {
                        TargetAddr::Ip(sa) => {
                            let map = fake_rev_r.read().unwrap();
                            map.get(&sa).copied().unwrap_or(sa)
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
                _ => break,
            }
        }
    });

    while let Some((orig_dst, target, data)) = rx.recv().await {
        *last_active.write().unwrap() = Instant::now();
        if let TargetAddr::Ip(real_sa) = target {
            if real_sa != orig_dst {
                fake_reverse.write().unwrap().insert(real_sa, orig_dst);
            }
        }
        ctx.stats.tx_bytes.fetch_add(data.len() as u64, Ordering::Relaxed);
        if writer.send_packet(&target, &data).await.is_err() {
            break;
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
    last_active: Arc<RwLock<Instant>>,
) {
    let Ok(sock) = bind_direct_udp(is_v6, ctx.cfg.so_mark) else {
        return;
    };
    let sock = Arc::new(sock);
    let sock_r = sock.clone();
    let stats_r = ctx.stats.clone();
    let last_r = last_active.clone();

    let read_task = tokio::spawn(async move {
        let mut buf = vec![0u8; 65535];
        loop {
            match tokio::time::timeout(Duration::from_secs(90), sock_r.recv_from(&mut buf)).await {
                Ok(Ok((n, peer))) => {
                    *last_r.write().unwrap() = Instant::now();
                    stats_r.rx_bytes.fetch_add(n as u64, Ordering::Relaxed);
                    if reply_tx
                        .send(UdpReply {
                            src: peer,
                            dst: client,
                            payload: buf[..n].to_vec(),
                        })
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
                _ => break,
            }
        }
    });

    while let Some((_, target, data)) = rx.recv().await {
        *last_active.write().unwrap() = Instant::now();
        if let TargetAddr::Ip(sa) = target {
            ctx.stats.tx_bytes.fetch_add(data.len() as u64, Ordering::Relaxed);
            if sock.send_to(&data, sa).await.is_err() {
                break;
            }
        }
    }

    read_task.abort();
}
