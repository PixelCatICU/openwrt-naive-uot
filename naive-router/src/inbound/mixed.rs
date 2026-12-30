//! Mixed local SOCKS5 + HTTP CONNECT / plain HTTP proxy inbound for LAN clients & direct-mode usage.

use crate::inbound::{relay_tcp, RouterContext};
use crate::socks5::{normalize_ip, TargetAddr};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_HTTP_HEADER_BYTES: usize = 8192;

pub async fn serve_mixed(ctx: Arc<RouterContext>) -> io::Result<()> {
    let listener = TcpListener::bind(&ctx.cfg.mixed.listen).await?;
    eprintln!("[mixed] listening on {}", ctx.cfg.mixed.listen);
    loop {
        match listener.accept().await {
            Ok((stream, peer)) => {
                let _ = stream.set_nodelay(true);
                let c = ctx.clone();
                let peer_ip = normalize_ip(peer.ip());
                tokio::spawn(async move {
                    let _ = handle_mixed_client(c, stream, peer_ip).await;
                });
            }
            Err(_) => {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }
    }
}

/// Handle a single connected mixed SOCKS5/HTTP client stream (exposed for integration testing).
/// Performs a single-read first-packet peek to avoid an extra 1-byte read syscall per connection.
pub async fn handle_mixed_client(
    ctx: Arc<RouterContext>,
    mut stream: TcpStream,
    src_ip: IpAddr,
) -> io::Result<()> {
    let mut initial = [0u8; 2048];
    let n = tokio::time::timeout(HANDSHAKE_TIMEOUT, stream.read(&mut initial))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "mixed inbound read timeout"))??;
    if n == 0 {
        return Ok(());
    }
    if initial[0] == 0x05 {
        handle_socks5_inbound(ctx, stream, src_ip, &initial[..n]).await
    } else {
        handle_http_inbound(ctx, stream, src_ip, &initial[..n]).await
    }
}

async fn read_exact_buffered(
    stream: &mut TcpStream,
    pre: &[u8],
    cursor: &mut usize,
    out: &mut [u8],
    deadline: tokio::time::Instant,
    timeout_msg: &'static str,
) -> io::Result<()> {
    let mut filled = 0;
    if *cursor < pre.len() {
        let take = (pre.len() - *cursor).min(out.len());
        out[..take].copy_from_slice(&pre[*cursor..*cursor + take]);
        *cursor += take;
        filled = take;
    }
    if filled < out.len() {
        tokio::time::timeout_at(deadline, stream.read_exact(&mut out[filled..]))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, timeout_msg))??;
    }
    Ok(())
}

async fn handle_socks5_inbound(
    ctx: Arc<RouterContext>,
    mut stream: TcpStream,
    src_ip: IpAddr,
    initial: &[u8],
) -> io::Result<()> {
    let deadline = tokio::time::Instant::now() + HANDSHAKE_TIMEOUT;
    let mut cursor = 1usize; // initial[0] == 0x05 already inspected

    let mut nmethods = [0u8; 1];
    read_exact_buffered(
        &mut stream,
        initial,
        &mut cursor,
        &mut nmethods,
        deadline,
        "SOCKS5 greeting timeout",
    )
    .await?;
    if nmethods[0] == 0 {
        let _ = stream.write_all(&[0x05, 0xff]).await;
        return Ok(());
    }
    let mut methods_buf = [0u8; 255];
    let methods = &mut methods_buf[..nmethods[0] as usize];
    read_exact_buffered(
        &mut stream,
        initial,
        &mut cursor,
        methods,
        deadline,
        "SOCKS5 methods timeout",
    )
    .await?;

    // RFC 1928: only accept NO AUTHENTICATION REQUIRED (0x00)
    if !methods.contains(&0x00) {
        let _ = stream.write_all(&[0x05, 0xff]).await;
        return Ok(());
    }
    tokio::time::timeout_at(deadline, stream.write_all(&[0x05, 0x00]))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "SOCKS5 greeting write timeout"))??;

    let mut hdr = [0u8; 4];
    read_exact_buffered(
        &mut stream,
        initial,
        &mut cursor,
        &mut hdr,
        deadline,
        "SOCKS5 request timeout",
    )
    .await?;
    if hdr[0] != 0x05 {
        return Ok(());
    }
    if hdr[1] != 0x01 {
        let _ = stream
            .write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await;
        return Ok(());
    }

    let target = match hdr[3] {
        0x01 => {
            let mut b = [0u8; 6];
            read_exact_buffered(
                &mut stream,
                initial,
                &mut cursor,
                &mut b,
                deadline,
                "SOCKS5 addr timeout",
            )
            .await?;
            TargetAddr::Ip(SocketAddr::new(
                IpAddr::V4(Ipv4Addr::new(b[0], b[1], b[2], b[3])),
                u16::from_be_bytes([b[4], b[5]]),
            ))
        }
        0x04 => {
            let mut b = [0u8; 18];
            read_exact_buffered(
                &mut stream,
                initial,
                &mut cursor,
                &mut b,
                deadline,
                "SOCKS5 addr timeout",
            )
            .await?;
            let mut oct = [0u8; 16];
            oct.copy_from_slice(&b[..16]);
            TargetAddr::Ip(SocketAddr::new(
                normalize_ip(IpAddr::V6(Ipv6Addr::from(oct))),
                u16::from_be_bytes([b[16], b[17]]),
            ))
        }
        0x03 => {
            let mut len = [0u8; 1];
            read_exact_buffered(
                &mut stream,
                initial,
                &mut cursor,
                &mut len,
                deadline,
                "SOCKS5 domain timeout",
            )
            .await?;
            if len[0] == 0 {
                let _ = stream
                    .write_all(&[0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                    .await;
                return Ok(());
            }
            let mut dom_buf = [0u8; 255];
            let dom = &mut dom_buf[..len[0] as usize];
            read_exact_buffered(
                &mut stream,
                initial,
                &mut cursor,
                dom,
                deadline,
                "SOCKS5 domain timeout",
            )
            .await?;
            let mut p = [0u8; 2];
            read_exact_buffered(
                &mut stream,
                initial,
                &mut cursor,
                &mut p,
                deadline,
                "SOCKS5 port timeout",
            )
            .await?;
            TargetAddr::Domain(
                String::from_utf8_lossy(dom).into_owned(),
                u16::from_be_bytes(p),
            )
        }
        _ => {
            let _ = stream
                .write_all(&[0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await;
            return Ok(());
        }
    };

    if target.port() == 0 {
        let _ = stream
            .write_all(&[0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await;
        return Ok(());
    }

    // Success reply
    tokio::time::timeout_at(
        deadline,
        stream.write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0]),
    )
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "SOCKS5 reply write timeout"))??;
    let leftover = if cursor < initial.len() {
        initial[cursor..].to_vec()
    } else {
        Vec::new()
    };
    relay_tcp(ctx, Some(src_ip), target, stream, leftover).await
}

async fn handle_http_inbound(
    ctx: Arc<RouterContext>,
    mut stream: TcpStream,
    src_ip: IpAddr,
    initial: &[u8],
) -> io::Result<()> {
    let deadline = tokio::time::Instant::now() + HANDSHAKE_TIMEOUT;
    let mut buf = Vec::with_capacity(initial.len().max(256));
    buf.extend_from_slice(initial);
    let mut tmp = [0u8; 2048];
    let mut hdr_end_pos = None;

    while hdr_end_pos.is_none() {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            hdr_end_pos = Some(pos + 4);
            break;
        }
        if buf.len() >= MAX_HTTP_HEADER_BYTES {
            let _ = stream
                .write_all(b"HTTP/1.1 431 Request Header Fields Too Large\r\nConnection: close\r\n\r\n")
                .await;
            return Ok(());
        }
        let max_read = (MAX_HTTP_HEADER_BYTES - buf.len()).min(tmp.len());
        let n = tokio::time::timeout_at(deadline, stream.read(&mut tmp[..max_read]))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "HTTP header read timeout"))??;
        if n == 0 {
            return Ok(());
        }
        buf.extend_from_slice(&tmp[..n]);
    }

    let hdr_end = hdr_end_pos.unwrap();
    let header_bytes = &buf[..hdr_end];
    let body_tail = &buf[hdr_end..];

    let header_text = String::from_utf8_lossy(header_bytes);
    let mut lines = header_text.split("\r\n");
    let first_line = lines.next().unwrap_or("");
    let mut parts = first_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let uri = parts.next().unwrap_or("");
    let version = parts.next().unwrap_or("HTTP/1.1");

    if method.is_empty() || uri.is_empty() {
        let _ = stream
            .write_all(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
            .await;
        return Ok(());
    }

    if method.eq_ignore_ascii_case("CONNECT") {
        let Ok((host, port)) = parse_host_port(uri, 443) else {
            let _ = tokio::time::timeout_at(
                deadline,
                stream.write_all(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n"),
            )
            .await;
            return Ok(());
        };
        tokio::time::timeout_at(
            deadline,
            stream.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n"),
        )
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "HTTP CONNECT write timeout"))??;
        let target = make_target(host, port);
        return relay_tcp(ctx, Some(src_ip), target, stream, body_tail.to_vec()).await;
    }

    // Plain HTTP proxy request: handle both absolute-form (`GET http://host[:port]/path HTTP/1.1`)
    // and origin-form (`GET /path HTTP/1.1` with `Host:` header).
    let (target_authority, origin_uri) = if let Some(rest) = strip_http_scheme(uri) {
        let without_frag = rest.split('#').next().unwrap_or(rest);
        let (authority, path) = match without_frag.find(['/', '?']) {
            Some(idx) => {
                let (a, p) = without_frag.split_at(idx);
                if p.starts_with('?') {
                    (a, format!("/{p}"))
                } else {
                    (a, p.to_string())
                }
            }
            None => (without_frag, "/".to_string()),
        };
        (Some(authority.to_string()), path)
    } else {
        (None, uri.to_string())
    };

    let mut host_hdr: Option<String> = None;
    let mut kept_headers = Vec::new();
    for line in lines {
        if line.is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            let kt = k.trim();
            if kt.eq_ignore_ascii_case("proxy-connection")
                || kt.eq_ignore_ascii_case("proxy-authorization")
            {
                continue;
            }
            if kt.eq_ignore_ascii_case("host") {
                host_hdr = Some(v.trim().to_string());
                if target_authority.is_some() {
                    // Rewrite Host header below so it always matches the absolute-URI authority (RFC 9110 §7.2)
                    continue;
                }
            }
            kept_headers.push(line);
        }
    }

    let raw_host = match target_authority.as_deref().or(host_hdr.as_deref()) {
        Some(h) if !h.is_empty() => h,
        _ => {
            let _ = tokio::time::timeout_at(
                deadline,
                stream.write_all(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n"),
            )
            .await;
            return Ok(());
        }
    };

    let Ok((host, port)) = parse_host_port(raw_host, 80) else {
        let _ = tokio::time::timeout_at(
            deadline,
            stream.write_all(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n"),
        )
        .await;
        return Ok(());
    };

    // Rebuild origin-form HTTP request header while preserving binary body bytes untouched
    let mut rewritten = Vec::with_capacity(buf.len());
    rewritten.extend_from_slice(format!("{method} {origin_uri} {version}\r\n").as_bytes());
    if target_authority.is_some() || host_hdr.is_none() {
        let host_fmt = if host.contains(':') {
            format!("[{host}]")
        } else {
            host.clone()
        };
        if port == 80 {
            rewritten.extend_from_slice(format!("Host: {host_fmt}\r\n").as_bytes());
        } else {
            rewritten.extend_from_slice(format!("Host: {host_fmt}:{port}\r\n").as_bytes());
        }
    }
    for hdr in kept_headers {
        rewritten.extend_from_slice(hdr.as_bytes());
        rewritten.extend_from_slice(b"\r\n");
    }
    rewritten.extend_from_slice(b"\r\n");
    rewritten.extend_from_slice(body_tail);

    let target = make_target(host, port);
    relay_tcp(ctx, Some(src_ip), target, stream, rewritten).await
}

fn strip_http_scheme(uri: &str) -> Option<&str> {
    if uri.len() >= 7 && uri[..7].eq_ignore_ascii_case("http://") {
        Some(&uri[7..])
    } else {
        None
    }
}

fn make_target(host: String, port: u16) -> TargetAddr {
    if let Ok(ip) = host.parse::<IpAddr>() {
        TargetAddr::Ip(SocketAddr::new(normalize_ip(ip), port))
    } else {
        TargetAddr::Domain(host, port)
    }
}

fn is_valid_host_chars(host: &str) -> bool {
    !host.is_empty()
        && !host.bytes().any(|b| {
            b.is_ascii_control()
                || b.is_ascii_whitespace()
                || matches!(b, b'/' | b'\\' | b'@' | b'?' | b'#')
        })
}

fn parse_host_port(raw: &str, default_port: u16) -> io::Result<(String, u16)> {
    let raw = raw.trim();
    if raw.is_empty() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "empty host"));
    }
    if let Some(rest) = raw.strip_prefix('[') {
        let Some((h, after)) = rest.split_once(']') else {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "unclosed IPv6 bracket"));
        };
        if !is_valid_host_chars(h) {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid IPv6 host"));
        }
        let port = if after.is_empty() {
            default_port
        } else if let Some(p) = after.strip_prefix(':') {
            let parsed = p
                .parse::<u16>()
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid port"))?;
            if parsed == 0 {
                return Err(io::Error::new(io::ErrorKind::InvalidInput, "port 0"));
            }
            parsed
        } else {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "trailing IPv6 host data"));
        };
        return Ok((h.to_string(), port));
    }
    if let Some((h, p)) = raw.rsplit_once(':') {
        if !is_valid_host_chars(h) || h.contains(':') {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid host:port"));
        }
        let port = p
            .parse::<u16>()
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid port"))?;
        if port == 0 {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "port 0"));
        }
        return Ok((h.to_string(), port));
    }
    if !is_valid_host_chars(raw) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid host"));
    }
    Ok((raw.to_string(), default_port))
}
