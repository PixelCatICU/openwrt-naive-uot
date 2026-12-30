//! Local loopback HTTP/JSON control & telemetry API (`127.0.0.1:19090`) for LuCI rpcd.

use crate::dns::wire::{build_query, QTYPE_A};
use crate::inbound::RouterContext;
use crate::socks5::{dial_direct_tcp, normalize_ip, normalize_socket_addr, socks5_connect, TargetAddr};
use crate::uot::UotConn;
use serde::Serialize;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const MAX_API_REQ_BYTES: usize = 4096;

#[derive(Serialize)]
struct StatusResponse {
    version: &'static str,
    uptime_secs: u64,
    proxy_mode: crate::config::ProxyMode,
    routing_mode: crate::config::RoutingMode,
    dns_mode: crate::config::DnsMode,
    ipv6: bool,
    udp_enabled: bool,
    uot_version: u8,
    block_quic_udp443: bool,
    tx_bytes: u64,
    rx_bytes: u64,
    active_tcp: u64,
    active_udp: u64,
    total_tcp: u64,
    total_udp: u64,
    upstream: crate::inbound::UpstreamStatus,
    rules: crate::router::RuleStats,
}

#[derive(Serialize)]
struct ProbeItem {
    ok: bool,
    latency_ms: u64,
    detail: String,
}

#[derive(Serialize)]
struct ProbeResponse {
    direct_cn: ProbeItem,
    proxy_tcp: ProbeItem,
    proxy_uot: ProbeItem,
}

pub async fn serve_api(ctx: Arc<RouterContext>) -> io::Result<()> {
    let listen = ctx.cfg.api.listen.trim();
    if listen.is_empty() {
        return Ok(());
    }
    let listener = TcpListener::bind(listen).await?;
    eprintln!("[api] listening on http://{listen}");
    loop {
        match listener.accept().await {
            Ok((stream, _)) => {
                let c = ctx.clone();
                tokio::spawn(async move {
                    let _ = handle_http_api(c, stream).await;
                });
            }
            Err(_) => {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }
    }
}

/// Handle a single local HTTP API request (exposed for integration testing).
pub async fn handle_http_api(ctx: Arc<RouterContext>, mut stream: TcpStream) -> io::Result<()> {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    let mut buf = Vec::with_capacity(512);
    let mut tmp = [0u8; 1024];

    loop {
        if buf.windows(4).any(|w| w == b"\r\n\r\n") || buf.len() >= MAX_API_REQ_BYTES {
            break;
        }
        let rem = (MAX_API_REQ_BYTES - buf.len()).min(tmp.len());
        let n = tokio::time::timeout_at(deadline, stream.read(&mut tmp[..rem]))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "api read timeout"))??;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
    }
    if buf.is_empty() {
        return Ok(());
    }

    let req = String::from_utf8_lossy(&buf);
    let first_line = req.lines().next().unwrap_or("");
    let mut parts = first_line.split_whitespace();
    let Some(method) = parts.next() else {
        return write_json_response(&mut stream, "400 Bad Request", r#"{"error":"bad request"}"#)
            .await;
    };
    let Some(path_and_query) = parts.next() else {
        return write_json_response(&mut stream, "400 Bad Request", r#"{"error":"bad request"}"#)
            .await;
    };
    let (path, query) = path_and_query
        .split_once('?')
        .unwrap_or((path_and_query, ""));

    let (status_line, body) = match (method, path) {
        ("GET", "/status") => {
            let (routing_mode, rules_stats) = {
                let engine = ctx.rules.read().unwrap();
                (engine.mode, engine.stats())
            };
            let resp = StatusResponse {
                version: env!("CARGO_PKG_VERSION"),
                uptime_secs: ctx.stats.start_time.elapsed().as_secs(),
                proxy_mode: ctx.cfg.proxy_mode,
                routing_mode,
                dns_mode: ctx.cfg.dns.mode,
                ipv6: ctx.cfg.ipv6,
                udp_enabled: ctx.cfg.udp_enabled,
                uot_version: ctx.cfg.uot_version,
                block_quic_udp443: ctx.cfg.block_quic_udp443,
                tx_bytes: ctx.stats.tx_bytes.load(Ordering::Relaxed),
                rx_bytes: ctx.stats.rx_bytes.load(Ordering::Relaxed),
                active_tcp: ctx.stats.active_tcp.load(Ordering::Relaxed),
                active_udp: ctx.stats.active_udp.load(Ordering::Relaxed),
                total_tcp: ctx.stats.total_tcp.load(Ordering::Relaxed),
                total_udp: ctx.stats.total_udp.load(Ordering::Relaxed),
                upstream: ctx.upstream.status(),
                rules: rules_stats,
            };
            ("200 OK", serde_json::to_string(&resp).unwrap_or_default())
        }
        ("POST", "/reload") | ("GET", "/reload") => {
            let c = ctx.clone();
            match tokio::task::spawn_blocking(move || c.reload_rules()).await {
                Ok(stats) => (
                    "200 OK",
                    serde_json::json!({ "ok": true, "rules": stats }).to_string(),
                ),
                Err(_) => (
                    "500 Internal Server Error",
                    serde_json::json!({ "ok": false, "error": "reload task failed" }).to_string(),
                ),
            }
        }
        ("POST", "/mode") | ("GET", "/mode") => {
            let raw_mode = query_param(query, "routing_mode")
                .or_else(|| query_param(query, "mode"))
                .unwrap_or_default();
            match parse_routing_mode(&raw_mode) {
                Some(mode) => {
                    let c = ctx.clone();
                    match tokio::task::spawn_blocking(move || c.set_routing_mode(mode)).await {
                        Ok(stats) => (
                            "200 OK",
                            serde_json::json!({
                                "ok": true,
                                "routing_mode": mode,
                                "rules": stats
                            })
                            .to_string(),
                        ),
                        Err(_) => (
                            "500 Internal Server Error",
                            serde_json::json!({ "ok": false, "error": "mode switch task failed" })
                                .to_string(),
                        ),
                    }
                }
                None => (
                    "400 Bad Request",
                    serde_json::json!({ "ok": false, "error": "invalid routing_mode" }).to_string(),
                ),
            }
        }
        ("GET", "/probe") => {
            let resp = run_probes(&ctx).await;
            ("200 OK", serde_json::to_string(&resp).unwrap_or_default())
        }
        ("GET", "/test-socks") => {
            let raw_addr = query_param(query, "addr")
                .unwrap_or_else(|| ctx.upstream.active_socks());
            match validate_loopback_socks_addr(&raw_addr) {
                Ok(sa) => {
                    let item = probe_socks_tcp(
                        &sa.to_string(),
                        &ctx.cfg.upstream.probe_host,
                        ctx.cfg.upstream.probe_port,
                    )
                    .await;
                    ("200 OK", serde_json::to_string(&item).unwrap_or_default())
                }
                Err(msg) => {
                    let item = ProbeItem {
                        ok: false,
                        latency_ms: 0,
                        detail: msg,
                    };
                    (
                        "400 Bad Request",
                        serde_json::to_string(&item).unwrap_or_default(),
                    )
                }
            }
        }
        _ => (
            "404 Not Found",
            serde_json::json!({ "error": "not found" }).to_string(),
        ),
    };

    write_json_response(&mut stream, status_line, &body).await
}

async fn write_json_response(
    stream: &mut TcpStream,
    status_line: &str,
    body: &str,
) -> io::Result<()> {
    let response = format!(
        "HTTP/1.1 {status_line}\r\n\
         Content-Type: application/json\r\n\
         Cache-Control: no-store\r\n\
         X-Content-Type-Options: nosniff\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n\
         {body}",
        body.len()
    );
    stream.write_all(response.as_bytes()).await?;
    let _ = stream.flush().await;
    Ok(())
}

fn validate_loopback_socks_addr(raw: &str) -> Result<SocketAddr, String> {
    let sa: SocketAddr = raw
        .trim()
        .parse()
        .map_err(|_| "addr must be a valid loopback ip:port".to_string())?;
    let sa = normalize_socket_addr(sa);
    if !sa.ip().is_loopback() || sa.port() == 0 {
        return Err("addr must be a loopback address with non-zero port".to_string());
    }
    Ok(sa)
}

async fn run_probes(ctx: &Arc<RouterContext>) -> ProbeResponse {
    let socks = ctx.upstream.active_socks();
    let so_mark = ctx.cfg.so_mark;
    let uot_ver = ctx.cfg.uot_version;
    let probe_host = ctx.cfg.upstream.probe_host.clone();
    let probe_port = ctx.cfg.upstream.probe_port;

    let (direct_cn, proxy_tcp, proxy_uot) = tokio::join!(
        probe_direct_cn(so_mark),
        probe_socks_tcp(&socks, &probe_host, probe_port),
        probe_proxy_uot(&socks, uot_ver)
    );
    ProbeResponse {
        direct_cn,
        proxy_tcp,
        proxy_uot,
    }
}

async fn probe_direct_cn(so_mark: u32) -> ProbeItem {
    let t0 = Instant::now();
    let target = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(223, 5, 5, 5)), 443);
    match dial_direct_tcp(target, so_mark, Duration::from_secs(4)).await {
        Ok(_) => ProbeItem {
            ok: true,
            latency_ms: t0.elapsed().as_millis() as u64,
            detail: "223.5.5.5:443".to_string(),
        },
        Err(e) => ProbeItem {
            ok: false,
            latency_ms: 0,
            detail: e.to_string(),
        },
    }
}

async fn probe_socks_tcp(socks: &str, host: &str, port: u16) -> ProbeItem {
    let trimmed = host.trim();
    if trimmed.is_empty()
        || trimmed
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return ProbeItem {
            ok: false,
            latency_ms: 0,
            detail: "invalid probe_host".to_string(),
        };
    }
    let t0 = Instant::now();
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
    match socks5_connect(socks, &target, Duration::from_secs(6)).await {
        Ok(mut stream) => {
            if port == 80 {
                let req = format!(
                    "HEAD /generate_204 HTTP/1.1\r\nHost: {host_header}\r\nConnection: close\r\n\r\n"
                );
                if let Err(e) = tokio::time::timeout(
                    Duration::from_secs(4),
                    stream.write_all(req.as_bytes()),
                )
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "probe write timeout"))
                .and_then(|r| r)
                {
                    return ProbeItem {
                        ok: false,
                        latency_ms: 0,
                        detail: e.to_string(),
                    };
                }
                let mut prefix = [0u8; 5];
                match tokio::time::timeout(Duration::from_secs(4), stream.read_exact(&mut prefix))
                    .await
                {
                    Ok(Ok(_)) if &prefix == b"HTTP/" => ProbeItem {
                        ok: true,
                        latency_ms: t0.elapsed().as_millis() as u64,
                        detail: format!("{trimmed}:{port} via {socks}"),
                    },
                    Ok(Ok(_)) => ProbeItem {
                        ok: false,
                        latency_ms: 0,
                        detail: "unexpected HTTP probe reply".to_string(),
                    },
                    Ok(Err(e)) => ProbeItem {
                        ok: false,
                        latency_ms: 0,
                        detail: e.to_string(),
                    },
                    Err(_) => ProbeItem {
                        ok: false,
                        latency_ms: 0,
                        detail: "HTTP probe read timeout".to_string(),
                    },
                }
            } else {
                ProbeItem {
                    ok: true,
                    latency_ms: t0.elapsed().as_millis() as u64,
                    detail: format!("{trimmed}:{port} via {socks}"),
                }
            }
        }
        Err(e) => ProbeItem {
            ok: false,
            latency_ms: 0,
            detail: e.to_string(),
        },
    }
}

async fn probe_proxy_uot(socks: &str, uot_version: u8) -> ProbeItem {
    if uot_version == 0 {
        return ProbeItem {
            ok: false,
            latency_ms: 0,
            detail: "UoT disabled".to_string(),
        };
    }
    let t0 = Instant::now();
    let dns_dst = TargetAddr::Ip(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53));
    let mut conn = match UotConn::dial_connected(
        socks,
        uot_version,
        dns_dst.clone(),
        Duration::from_secs(6),
    )
    .await
    {
        Ok(c) => c,
        Err(e) => {
            return ProbeItem {
                ok: false,
                latency_ms: 0,
                detail: e.to_string(),
            }
        }
    };
    let query = build_query(0x1337, "cloudflare.com", QTYPE_A);
    if let Err(e) = tokio::time::timeout(
        Duration::from_secs(4),
        conn.send_packet(&dns_dst, &query),
    )
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "UoT probe write timeout"))
    .and_then(|r| r)
    {
        return ProbeItem {
            ok: false,
            latency_ms: 0,
            detail: e.to_string(),
        };
    }
    match tokio::time::timeout(Duration::from_secs(5), conn.recv_packet()).await {
        Ok(Ok((_, resp)))
            if resp.len() >= 12 && (resp[2] & 0x80) != 0 && resp[0] == 0x13 && resp[1] == 0x37 =>
        {
            ProbeItem {
                ok: true,
                latency_ms: t0.elapsed().as_millis() as u64,
                detail: format!("UoT v{uot_version} DNS 1.1.1.1:53 OK"),
            }
        }
        Ok(Ok(_)) => ProbeItem {
            ok: false,
            latency_ms: 0,
            detail: "unexpected DNS reply".to_string(),
        },
        Ok(Err(e)) => ProbeItem {
            ok: false,
            latency_ms: 0,
            detail: e.to_string(),
        },
        Err(_) => ProbeItem {
            ok: false,
            latency_ms: 0,
            detail: "UoT probe timeout".to_string(),
        },
    }
}

fn parse_routing_mode(raw: &str) -> Option<crate::config::RoutingMode> {
    use crate::config::RoutingMode;
    match raw.trim() {
        "bypass-cn" => Some(RoutingMode::BypassCn),
        "proxy-foreign" => Some(RoutingMode::ProxyForeign),
        "global" => Some(RoutingMode::Global),
        "bypass-cn-ip" => Some(RoutingMode::BypassCnIp),
        "custom" => Some(RoutingMode::Custom),
        "direct" => Some(RoutingMode::Direct),
        _ => None,
    }
}

fn query_param(query: &str, key: &str) -> Option<String> {
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k == key {
                return Some(crate::uri::percent_decode(v));
            }
        }
    }
    None
}
