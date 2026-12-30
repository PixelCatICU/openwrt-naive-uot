use super::counting::ActiveCounterGuard;
use super::RouterContext;
use crate::router::ip_radix::is_private_or_reserved;
use crate::router::Action;
use crate::socks5::{bind_direct_udp, normalize_socket_addr, TargetAddr};
use crate::uot::UotConn;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};
use tokio::sync::mpsc;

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
                let target = if is_fake_or_blocked {
                    let Some(ref dom) = domain else {
                        return;
                    };
                    let want_v6 = orig_dst.is_ipv6();
                    let ips = if let Some(cached) = self.ctx.direct_dns_cache.get(dom) {
                        cached
                    } else {
                        let resolved = self
                            .ctx
                            .dns
                            .resolve_direct_ips(dom, self.ctx.cfg.ipv6 || want_v6)
                            .await;
                        if !resolved.is_empty() {
                            self.ctx.direct_dns_cache.insert(dom, resolved.clone());
                        }
                        resolved
                    };
                    let Some(real_ip) = ips
                        .into_iter()
                        .find(|ip| ip.is_ipv6() == want_v6 && !self.ctx.dns.is_blocked_fakeip_leak(*ip))
                    else {
                        return;
                    };
                    TargetAddr::Ip(SocketAddr::new(real_ip, orig_dst.port()))
                } else {
                    TargetAddr::Ip(orig_dst)
                };
                self.dispatch(client, orig_dst, target, payload, false)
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

            let max_sessions = if self.ctx.cfg.low_mem_mode { 512 } else { 2048 };
            if map.len() >= max_sessions {
                map.retain(|_, handle| {
                    let last = handle.last_active_ms.load(Ordering::Relaxed);
                    now_ms.saturating_sub(last) < 100_000 && !handle.tx.is_closed()
                });
                if map.len() >= max_sessions {
                    if let Some(oldest_key) = map
                        .iter()
                        .min_by_key(|(_, h)| h.last_active_ms.load(Ordering::Relaxed))
                        .map(|(k, _)| k.clone())
                    {
                        map.remove(&oldest_key);
                    }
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
                match tokio::time::timeout(
                    Duration::from_secs(10),
                    writer.send_packet(&target, &data),
                )
                .await
                {
                    Ok(Ok(())) => {}
                    _ => break,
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
    let fake_reverse = Arc::new(RwLock::new(HashMap::<SocketAddr, SocketAddr>::new()));
    let fake_rev_r = fake_reverse.clone();

    let mut read_task = tokio::spawn(async move {
        let mut buf = vec![0u8; 65535];
        while let Ok(Ok((n, peer))) =
            tokio::time::timeout(Duration::from_secs(90), sock_r.recv_from(&mut buf)).await
        {
            last_r.store(epoch.elapsed().as_millis() as u64, Ordering::Relaxed);
            stats_r.rx_bytes.fetch_add(n as u64, Ordering::Relaxed);
            let norm_peer = normalize_socket_addr(peer);
            let src = {
                let map = fake_rev_r.read().unwrap();
                map.get(&norm_peer).copied().unwrap_or(norm_peer)
            };
            if reply_tx
                .send(UdpReply {
                    src,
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
                let Some((orig_dst, target, data)) = maybe_pkt else {
                    break;
                };
                last_active_ms.store(epoch.elapsed().as_millis() as u64, Ordering::Relaxed);
                if let TargetAddr::Ip(sa) = target {
                    let norm_sa = normalize_socket_addr(sa);
                    if norm_sa != orig_dst {
                        let mut map = fake_reverse.write().unwrap();
                        if map.len() >= 512 {
                            map.clear();
                        }
                        map.insert(norm_sa, orig_dst);
                    }
                    ctx.stats.tx_bytes.fetch_add(data.len() as u64, Ordering::Relaxed);
                    match tokio::time::timeout(
                        Duration::from_secs(10),
                        sock.send_to(&data, norm_sa),
                    )
                    .await
                    {
                        Ok(Ok(_)) => {}
                        _ => break,
                    }
                }
            }
        }
    }

    read_task.abort();
}
