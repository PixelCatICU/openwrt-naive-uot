use super::counting::{ActiveCounterGuard, CountingStream};
use super::RouterContext;
use crate::router::Action;
use crate::sniff::{sniff_tcp, SniffResult};
use crate::socks5::{
    dial_direct_happy_eyeballs, normalize_ip, normalize_socket_addr, socks5_connect,
    socks5_connect_addr, TargetAddr,
};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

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

    // Normalize domain targets that are actually IP literals (including `[...]` or trailing `.`,
    // e.g. SOCKS5 ATYP=0x03 "198.18.0.5." or "[::ffff:198.18.0.5]")
    let normalized_target = match initial_target {
        TargetAddr::Ip(sa) => TargetAddr::Ip(normalize_socket_addr(sa)),
        TargetAddr::Domain(d, port) => {
            let trimmed = d
                .trim()
                .trim_start_matches('[')
                .trim_end_matches(']')
                .trim_end_matches('.');
            if let Ok(ip) = trimmed.parse::<IpAddr>() {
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
        // If this looks like an incomplete TLS ClientHello record (e.g. PQ X25519MLKEM768 split
        // across 2-4 TCP segments on 1280/1492 MTU), read remaining chunks within the 120ms budget.
        if first_buf.len() >= 5 && first_buf[0] == 0x16 && first_buf[1] == 0x03 {
            let record_len = u16::from_be_bytes([first_buf[3], first_buf[4]]) as usize;
            let needed = (5 + record_len).min(4096);
            for _ in 0..4 {
                if first_buf.len() >= needed {
                    break;
                }
                let mut extra = vec![0u8; needed - first_buf.len()];
                match tokio::time::timeout_at(peek_deadline, client.read(&mut extra)).await {
                    Ok(Ok(n)) if n > 0 => first_buf.extend_from_slice(&extra[..n]),
                    _ => break,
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
                            if let Ok(Ok(addrs)) = tokio::time::timeout(
                                Duration::from_secs(3),
                                tokio::net::lookup_host((dom.as_str(), dst_port)),
                            )
                            .await
                            {
                                for sa in addrs.into_iter().map(normalize_socket_addr) {
                                    let ip = sa.ip();
                                    if (ctx.cfg.ipv6 || ip.is_ipv4())
                                        && !ctx.dns.is_blocked_fakeip_leak(ip)
                                        && !resolved.contains(&ip)
                                    {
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::RoutingMode;
    use tokio::net::TcpListener;
    use tokio::sync::oneshot;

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

        let ctx = super::super::make_test_ctx(RoutingMode::BypassCn, "127.0.0.1:1".to_string());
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

        let ctx = super::super::make_test_ctx(RoutingMode::Global, socks_addr.to_string());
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
}
