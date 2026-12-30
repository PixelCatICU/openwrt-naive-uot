use socket2::{Domain, Protocol, Socket, Type};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::task::JoinSet;

/// RFC 8305 Happy Eyeballs Connection Attempt Delay between staggered address candidates.
const HAPPY_EYEBALLS_DELAY: Duration = Duration::from_millis(150);
const MAX_HAPPY_EYEBALLS_CANDIDATES: usize = 8;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TargetAddr {
    Ip(SocketAddr),
    Domain(String, u16),
}

impl TargetAddr {
    pub fn port(&self) -> u16 {
        match self {
            TargetAddr::Ip(sa) => sa.port(),
            TargetAddr::Domain(_, p) => *p,
        }
    }
}

impl std::fmt::Display for TargetAddr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TargetAddr::Ip(sa) => write!(f, "{sa}"),
            TargetAddr::Domain(d, p) => write!(f, "{d}:{p}"),
        }
    }
}

/// Unmap IPv4-mapped IPv6 (`::ffff:a.b.c.d`) to plain IPv4 so routing, ACL, and TUN/TProxy stay consistent.
pub fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        IpAddr::V4(v4) => IpAddr::V4(v4),
    }
}

pub fn normalize_socket_addr(sa: SocketAddr) -> SocketAddr {
    SocketAddr::new(normalize_ip(sa.ip()), sa.port())
}

#[cfg(target_os = "linux")]
pub fn set_socket_mark(socket: &Socket, mark: u32) -> io::Result<()> {
    if mark == 0 {
        return Ok(());
    }
    socket.set_mark(mark)
}

#[cfg(not(target_os = "linux"))]
pub fn set_socket_mark(_socket: &Socket, _mark: u32) -> io::Result<()> {
    Ok(())
}

/// Dial a direct TCP connection with SO_MARK applied to prevent TUN/TProxy routing loops.
pub async fn dial_direct_tcp(
    addr: SocketAddr,
    so_mark: u32,
    timeout: Duration,
) -> io::Result<TcpStream> {
    let addr = normalize_socket_addr(addr);
    let domain = match addr {
        SocketAddr::V4(_) => Domain::IPV4,
        SocketAddr::V6(_) => Domain::IPV6,
    };
    let sock = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
    sock.set_nonblocking(true)?;
    let _ = sock.set_nodelay(true);
    set_socket_mark(&sock, so_mark)?;

    match sock.connect(&addr.into()) {
        Ok(()) => {}
        Err(e) if e.raw_os_error() == Some(libc::EINPROGRESS) || e.kind() == io::ErrorKind::WouldBlock => {}
        Err(e) => return Err(e),
    }

    let std_stream: std::net::TcpStream = sock.into();
    let stream = TcpStream::from_std(std_stream)?;
    tokio::time::timeout(timeout, stream.writable())
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "direct TCP connect timeout"))??;
    if let Some(err) = stream.take_error()? {
        return Err(err);
    }
    Ok(stream)
}

/// Interleave IPv4 and IPv6 candidates per RFC 8305 Section 4 while preserving relative order
/// and deduplicating normalized addresses (capped at `MAX_HAPPY_EYEBALLS_CANDIDATES`).
fn interleave_happy_eyeballs(addrs: &[SocketAddr]) -> Vec<SocketAddr> {
    let mut v4 = Vec::new();
    let mut v6 = Vec::new();
    let mut first_is_v6 = None;

    for &raw in addrs {
        let sa = normalize_socket_addr(raw);
        if first_is_v6.is_none() {
            first_is_v6 = Some(sa.is_ipv6());
        }
        match sa {
            SocketAddr::V4(_) => {
                if !v4.contains(&sa) {
                    v4.push(sa);
                }
            }
            SocketAddr::V6(_) => {
                if !v6.contains(&sa) {
                    v6.push(sa);
                }
            }
        }
    }

    let mut out = Vec::with_capacity((v4.len() + v6.len()).min(MAX_HAPPY_EYEBALLS_CANDIDATES));
    let mut i4 = 0;
    let mut i6 = 0;
    let mut pick_v6 = first_is_v6.unwrap_or(false);

    while out.len() < MAX_HAPPY_EYEBALLS_CANDIDATES && (i4 < v4.len() || i6 < v6.len()) {
        if pick_v6 {
            if i6 < v6.len() {
                out.push(v6[i6]);
                i6 += 1;
            } else if i4 < v4.len() {
                out.push(v4[i4]);
                i4 += 1;
            }
        } else if i4 < v4.len() {
            out.push(v4[i4]);
            i4 += 1;
        } else if i6 < v6.len() {
            out.push(v6[i6]);
            i6 += 1;
        }
        pick_v6 = !pick_v6;
    }
    out
}

/// Dial a direct TCP connection using RFC 8305 Happy Eyeballs (150ms staggered IPv4/IPv6 race)
/// with `SO_MARK` applied on every socket.
pub async fn dial_direct_happy_eyeballs(
    addrs: &[SocketAddr],
    so_mark: u32,
    timeout: Duration,
) -> io::Result<TcpStream> {
    dial_happy_eyeballs_with(addrs, timeout, move |addr, rem| {
        dial_direct_tcp(addr, so_mark, rem)
    })
    .await
}

async fn dial_happy_eyeballs_with<F, Fut>(
    addrs: &[SocketAddr],
    timeout: Duration,
    dial: F,
) -> io::Result<TcpStream>
where
    F: Fn(SocketAddr, Duration) -> Fut + Copy + Send + 'static,
    Fut: std::future::Future<Output = io::Result<TcpStream>> + Send + 'static,
{
    let candidates = interleave_happy_eyeballs(addrs);
    if candidates.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "no target addresses to dial",
        ));
    }
    if candidates.len() == 1 {
        return dial(candidates[0], timeout).await;
    }

    let deadline = tokio::time::Instant::now() + timeout;
    let mut set: JoinSet<io::Result<TcpStream>> = JoinSet::new();
    let mut next_idx = 0usize;
    let mut last_err: Option<io::Error> = None;

    // Launch first candidate immediately
    let first_addr = candidates[next_idx];
    next_idx += 1;
    set.spawn(async move { dial(first_addr, timeout).await });

    while next_idx < candidates.len() || !set.is_empty() {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            set.abort_all();
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "direct TCP Happy Eyeballs connect timeout",
            ));
        }

        if next_idx < candidates.len() {
            if set.is_empty() {
                let addr = candidates[next_idx];
                next_idx += 1;
                set.spawn(async move { dial(addr, remaining).await });
                continue;
            }
            let stagger = HAPPY_EYEBALLS_DELAY.min(remaining);
            match tokio::time::timeout(stagger, set.join_next()).await {
                Ok(Some(Ok(Ok(stream)))) => {
                    set.abort_all();
                    return Ok(stream);
                }
                Ok(Some(Ok(Err(e)))) => {
                    last_err = Some(e);
                    // Start next candidate immediately on fast failure (RFC 8305 Section 5)
                    let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
                    if !rem.is_zero() && next_idx < candidates.len() {
                        let addr = candidates[next_idx];
                        next_idx += 1;
                        set.spawn(async move { dial(addr, rem).await });
                    }
                }
                Ok(Some(Err(join_err))) => {
                    last_err = Some(io::Error::other(join_err.to_string()));
                }
                Ok(None) => {}
                Err(_) => {
                    // 150ms Connection Attempt Delay elapsed -> race next candidate in parallel
                    let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
                    if !rem.is_zero() && next_idx < candidates.len() {
                        let addr = candidates[next_idx];
                        next_idx += 1;
                        set.spawn(async move { dial(addr, rem).await });
                    }
                }
            }
        } else {
            match tokio::time::timeout_at(deadline, set.join_next()).await {
                Ok(Some(Ok(Ok(stream)))) => {
                    set.abort_all();
                    return Ok(stream);
                }
                Ok(Some(Ok(Err(e)))) => {
                    last_err = Some(e);
                }
                Ok(Some(Err(join_err))) => {
                    last_err = Some(io::Error::other(join_err.to_string()));
                }
                Ok(None) => break,
                Err(_) => {
                    set.abort_all();
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "direct TCP Happy Eyeballs connect timeout",
                    ));
                }
            }
        }
    }

    set.abort_all();
    Err(last_err.unwrap_or_else(|| {
        io::Error::new(
            io::ErrorKind::TimedOut,
            "direct TCP Happy Eyeballs connect timeout",
        )
    }))
}

/// Create a direct outbound UDP socket with SO_MARK applied to bypass TUN/TProxy rules.
pub fn bind_direct_udp(is_v6: bool, so_mark: u32) -> io::Result<UdpSocket> {
    let (domain, bind_addr) = if is_v6 {
        (Domain::IPV6, SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0))
    } else {
        (Domain::IPV4, SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0))
    };
    let sock = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    if is_v6 {
        let _ = sock.set_only_v6(true);
    }
    sock.set_nonblocking(true)?;
    set_socket_mark(&sock, so_mark)?;
    sock.bind(&bind_addr.into())?;
    let std_udp: std::net::UdpSocket = sock.into();
    UdpSocket::from_std(std_udp)
}

/// Dial `target` through a local SOCKS5 proxy using a pre-parsed `SocketAddr` (zero DNS/parse overhead).
pub async fn socks5_connect_addr(
    proxy_addr: SocketAddr,
    target: &TargetAddr,
    timeout: Duration,
) -> io::Result<TcpStream> {
    let deadline = tokio::time::Instant::now() + timeout;
    let mut stream = tokio::time::timeout_at(deadline, TcpStream::connect(proxy_addr))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "SOCKS5 proxy connect timeout"))??;
    let _ = stream.set_nodelay(true);

    tokio::time::timeout_at(deadline, socks5_handshake(&mut stream, target))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "SOCKS5 handshake timeout"))??;

    Ok(stream)
}

/// Dial `target` through a local SOCKS5 proxy (such as klzgrad/naiveproxy on 127.0.0.1:1080).
pub async fn socks5_connect(
    proxy_addr: &str,
    target: &TargetAddr,
    timeout: Duration,
) -> io::Result<TcpStream> {
    let proxy_addr = proxy_addr.trim();
    if let Ok(sa) = proxy_addr.parse::<SocketAddr>() {
        return socks5_connect_addr(normalize_socket_addr(sa), target, timeout).await;
    }
    let deadline = tokio::time::Instant::now() + timeout;
    let mut stream = tokio::time::timeout_at(deadline, TcpStream::connect(proxy_addr))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "SOCKS5 proxy connect timeout"))??;
    let _ = stream.set_nodelay(true);

    tokio::time::timeout_at(deadline, socks5_handshake(&mut stream, target))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "SOCKS5 handshake timeout"))??;

    Ok(stream)
}

async fn socks5_handshake(stream: &mut TcpStream, target: &TargetAddr) -> io::Result<()> {
    // 1. Greeting: VER=5, NMETHODS=1, METHOD=0x00 (No Auth)
    stream.write_all(&[0x05, 0x01, 0x00]).await?;
    let mut greet_resp = [0u8; 2];
    stream.read_exact(&mut greet_resp).await?;
    if greet_resp[0] != 0x05 || greet_resp[1] != 0x00 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("SOCKS5 greeting rejected: {:02x} {:02x}", greet_resp[0], greet_resp[1]),
        ));
    }

    // 2. CONNECT Request (stack-allocated [u8; 270], zero heap allocation; max RFC 1928 size = 262B)
    let mut req = [0u8; 270];
    req[0] = 0x05; // VER=5
    req[1] = 0x01; // CMD=CONNECT
    req[2] = 0x00; // RSV=0
    let req_len = match target {
        TargetAddr::Ip(SocketAddr::V4(v4)) => {
            req[3] = 0x01;
            req[4..8].copy_from_slice(&v4.ip().octets());
            req[8..10].copy_from_slice(&v4.port().to_be_bytes());
            10
        }
        TargetAddr::Ip(SocketAddr::V6(v6)) => {
            if let Some(v4) = v6.ip().to_ipv4_mapped() {
                req[3] = 0x01;
                req[4..8].copy_from_slice(&v4.octets());
                req[8..10].copy_from_slice(&v6.port().to_be_bytes());
                10
            } else {
                req[3] = 0x04;
                req[4..20].copy_from_slice(&v6.ip().octets());
                req[20..22].copy_from_slice(&v6.port().to_be_bytes());
                22
            }
        }
        TargetAddr::Domain(host, port) => {
            let hb = host.as_bytes();
            if hb.is_empty() || hb.len() > 255 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("invalid domain length for SOCKS5: {}", hb.len()),
                ));
            }
            req[3] = 0x03;
            req[4] = hb.len() as u8;
            req[5..5 + hb.len()].copy_from_slice(hb);
            req[5 + hb.len()..7 + hb.len()].copy_from_slice(&port.to_be_bytes());
            7 + hb.len()
        }
    };
    stream.write_all(&req[..req_len]).await?;

    // 3. Read CONNECT Reply
    let mut hdr = [0u8; 4];
    stream.read_exact(&mut hdr).await?;
    if hdr[0] != 0x05 || hdr[1] != 0x00 {
        return Err(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            format!("SOCKS5 CONNECT failed with reply code 0x{:02x}", hdr[1]),
        ));
    }
    match hdr[3] {
        0x01 => {
            let mut skip = [0u8; 6];
            stream.read_exact(&mut skip).await?;
        }
        0x04 => {
            let mut skip = [0u8; 18];
            stream.read_exact(&mut skip).await?;
        }
        0x03 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await?;
            let mut skip = [0u8; 257];
            stream.read_exact(&mut skip[..len[0] as usize + 2]).await?;
        }
        other => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unknown SOCKS5 ATYP in reply: 0x{other:02x}"),
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;
    use tokio::net::TcpListener;

    #[test]
    fn interleave_happy_eyeballs_alternates_families_and_deduplicates() {
        let v6_a: SocketAddr = "[2001:db8::1]:443".parse().unwrap();
        let v6_b: SocketAddr = "[2001:db8::2]:443".parse().unwrap();
        let v4_a: SocketAddr = "1.1.1.1:443".parse().unwrap();
        let v4_b: SocketAddr = "1.0.0.1:443".parse().unwrap();
        let v4_mapped: SocketAddr = "[::ffff:1.1.1.1]:443".parse().unwrap();

        let ordered = interleave_happy_eyeballs(&[v6_a, v6_b, v4_a, v4_mapped, v4_b]);
        assert_eq!(ordered, vec![v6_a, v4_a, v6_b, v4_b]);

        // Cap at MAX_HAPPY_EYEBALLS_CANDIDATES
        let many: Vec<SocketAddr> = (1..=16)
            .map(|i| SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, i)), 443))
            .collect();
        assert_eq!(
            interleave_happy_eyeballs(&many).len(),
            MAX_HAPPY_EYEBALLS_CANDIDATES
        );
    }

    #[tokio::test]
    async fn happy_eyeballs_falls_back_to_reachable_candidate() {
        // Reserve a closed port for immediate refusal
        let dead_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dead_addr = dead_listener.local_addr().unwrap();
        drop(dead_listener);

        // Bind a live listener
        let good_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let good_addr = good_listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut sock, _) = good_listener.accept().await.unwrap();
            sock.write_all(b"pong").await.unwrap();
        });

        let mut stream = dial_direct_happy_eyeballs(
            &[dead_addr, good_addr],
            0,
            Duration::from_secs(3),
        )
        .await
        .expect("happy eyeballs should fall back to live candidate");

        let mut buf = [0u8; 4];
        stream.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"pong");
        server.await.unwrap();
    }

    #[tokio::test]
    async fn happy_eyeballs_races_past_unroutable_candidate() {
        let good_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let good_addr = good_listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut sock, _) = good_listener.accept().await.unwrap();
            sock.write_all(b"ok").await.unwrap();
        });

        // Distinct candidate 0 that stalls forever (simulates a blackholed remote IP deterministically
        // without relying on host routing tables or being intercepted by an active host TUN).
        let stalled_addr = SocketAddr::new(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            good_addr.port().wrapping_add(1).max(1),
        );
        let t0 = Instant::now();
        let mut stream = dial_happy_eyeballs_with(
            &[stalled_addr, good_addr],
            Duration::from_secs(3),
            move |addr, rem| async move {
                if addr == stalled_addr {
                    std::future::pending::<io::Result<TcpStream>>().await
                } else {
                    dial_direct_tcp(addr, 0, rem).await
                }
            },
        )
        .await
        .expect("happy eyeballs should race past stalled candidate to live candidate");
        let elapsed = t0.elapsed();
        assert_eq!(stream.peer_addr().unwrap(), good_addr);
        assert!(
            elapsed >= Duration::from_millis(120) && elapsed < Duration::from_secs(1),
            "Happy Eyeballs fallback elapsed ({elapsed:?}) should reflect ~150ms stagger"
        );

        let mut buf = [0u8; 2];
        stream.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ok");
        server.await.unwrap();
    }

    #[tokio::test]
    async fn happy_eyeballs_rejects_empty_candidates() {
        let err = dial_direct_happy_eyeballs(&[], 0, Duration::from_secs(1))
            .await
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    }

    #[tokio::test]
    async fn socks5_connect_addr_stack_buffer_domain_handshake() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut greet = [0u8; 3];
            sock.read_exact(&mut greet).await.unwrap();
            assert_eq!(greet, [0x05, 0x01, 0x00]);
            sock.write_all(&[0x05, 0x00]).await.unwrap();

            let mut hdr = [0u8; 5];
            sock.read_exact(&mut hdr).await.unwrap();
            assert_eq!(&hdr[..4], &[0x05, 0x01, 0x00, 0x03]);
            let dlen = hdr[4] as usize;
            let mut body = vec![0u8; dlen + 2];
            sock.read_exact(&mut body).await.unwrap();
            assert_eq!(&body[..dlen], b"example.com");
            assert_eq!(u16::from_be_bytes([body[dlen], body[dlen + 1]]), 443);

            sock.write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await
                .unwrap();
            sock.write_all(b"hi").await.unwrap();
        });

        let target = TargetAddr::Domain("example.com".to_string(), 443);
        let mut s = socks5_connect_addr(proxy_addr, &target, Duration::from_secs(3))
            .await
            .unwrap();
        let mut buf = [0u8; 2];
        s.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"hi");
        server.await.unwrap();
    }
}
