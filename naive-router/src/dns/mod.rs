pub mod fakeip;
pub mod wire;

use crate::config::{DnsConfig, DnsMode};
use crate::router::ip_radix::is_private_or_reserved;
use crate::router::{Action, RuleEngine};
use crate::socks5::{bind_direct_udp, normalize_socket_addr, socks5_connect, TargetAddr};
use fakeip::{is_rfc2544_benchmark, FakeIpPool, RealIpCache};
use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::task::JoinSet;
use wire::{
    build_empty_noerror, build_ip_response, build_nxdomain, build_query, extract_answer_ips,
    extract_min_ttl, parse_question, QCLASS_IN, QTYPE_A, QTYPE_AAAA, QTYPE_HTTPS, QTYPE_SVCB,
};

struct CachedReply {
    payload: Vec<u8>,
    expires_at: Instant,
}

type CacheKey = (String, u16, u16);

pub struct SplitDnsService {
    cfg: DnsConfig,
    so_mark: u32,
    rules: Arc<RwLock<RuleEngine>>,
    upstream_socks: Arc<dyn Fn() -> String + Send + Sync>,
    pub fakeip: Arc<FakeIpPool>,
    pub realip_cache: Arc<RealIpCache>,
    resp_cache: RwLock<HashMap<CacheKey, CachedReply>>,
    next_txid: AtomicU16,
}

impl SplitDnsService {
    pub fn new(
        cfg: DnsConfig,
        so_mark: u32,
        rules: Arc<RwLock<RuleEngine>>,
        upstream_socks: Arc<dyn Fn() -> String + Send + Sync>,
    ) -> Arc<Self> {
        let fakeip = Arc::new(FakeIpPool::new(&cfg.fakeip_v4, &cfg.fakeip_v6));
        let realip_cache = Arc::new(RealIpCache::new(cfg.cache_size, Duration::from_secs(600)));
        Arc::new(Self {
            cfg,
            so_mark,
            rules,
            upstream_socks,
            fakeip,
            realip_cache,
            resp_cache: RwLock::new(HashMap::new()),
            next_txid: AtomicU16::new(0x4200),
        })
    }

    pub fn is_fake_ip(&self, ip: IpAddr) -> bool {
        self.cfg.mode == DnsMode::Fakeip && self.fakeip.is_fake_ip(ip)
    }

    /// Returns true if `ip` belongs to the FakeIP pool OR RFC 2544 `198.18.0.0/15`,
    /// regardless of current DNS mode. Must NEVER be forwarded raw to upstream `naive` / UoT.
    pub fn is_blocked_fakeip_leak(&self, ip: IpAddr) -> bool {
        is_rfc2544_benchmark(ip) || (self.cfg.mode == DnsMode::Fakeip && self.fakeip.is_fake_ip(ip))
    }

    pub fn clear_cache(&self) {
        self.resp_cache.write().unwrap().clear();
    }

    /// Reverse lookup an IP to a domain name (FakeIP pool first, then RealIP cache).
    pub fn lookup_domain(&self, ip: IpAddr) -> Option<String> {
        if self.cfg.mode == DnsMode::Fakeip && self.fakeip.is_fake_ip(ip) {
            return self.fakeip.lookup(ip);
        }
        self.realip_cache.lookup(ip)
    }

    fn alloc_txid(&self) -> u16 {
        self.next_txid.fetch_add(1, Ordering::Relaxed).wrapping_add(1)
    }

    /// Resolve a domain remotely via `naive` TCP DNS (used to prevent leaking FakeIP into UoT UDP).
    /// Consults and populates `resp_cache` so repeated UDP packets to the same FakeIP never trigger
    /// a remote TCP SOCKS5 dial per datagram.
    pub async fn resolve_remote_ip(&self, domain: &str, prefer_v6: bool) -> Option<IpAddr> {
        let norm = domain.trim().trim_end_matches('.').to_ascii_lowercase();
        if norm.is_empty() {
            return None;
        }
        let qtype = if prefer_v6 { QTYPE_AAAA } else { QTYPE_A };
        if let Some(ip) = self.resolve_remote_ip_qtype(&norm, qtype).await {
            return Some(ip);
        }
        if prefer_v6 {
            return self.resolve_remote_ip_qtype(&norm, QTYPE_A).await;
        }
        None
    }

    async fn resolve_remote_ip_qtype(&self, norm_domain: &str, qtype: u16) -> Option<IpAddr> {
        let cache_key = (norm_domain.to_string(), qtype, QCLASS_IN);
        if let Some(cached) = self.get_cached(&cache_key) {
            for ip in extract_answer_ips(&cached) {
                let ip = crate::socks5::normalize_ip(ip);
                if !is_private_or_reserved(ip) && !self.is_blocked_fakeip_leak(ip) {
                    self.realip_cache.insert(ip, norm_domain);
                    return Some(ip);
                }
            }
            return None;
        }

        let req = build_query(self.alloc_txid(), norm_domain, qtype);
        let resp = self.query_remote_tcp(&req).await.ok()?;
        self.cache_if_cacheable(cache_key, &resp);
        for ip in extract_answer_ips(&resp) {
            let ip = crate::socks5::normalize_ip(ip);
            if !is_private_or_reserved(ip) && !self.is_blocked_fakeip_leak(ip) {
                self.realip_cache.insert(ip, norm_domain);
                return Some(ip);
            }
        }
        None
    }

    /// Resolve all direct IP addresses (IPv4 and optionally IPv6) via CN UDP DNS (`SO_MARK`)
    /// so Happy Eyeballs can race IPv4/IPv6 without looping through local FakeIP DNS.
    pub async fn resolve_direct_ips(&self, domain: &str, include_v6: bool) -> Vec<IpAddr> {
        let req4 = build_query(self.alloc_txid(), domain, QTYPE_A);
        let (res4, res6) = if include_v6 {
            let req6 = build_query(self.alloc_txid(), domain, QTYPE_AAAA);
            let mut f4 = Box::pin(self.query_cn_udp(&req4));
            let mut f6 = Box::pin(self.query_cn_udp(&req6));
            tokio::select! {
                r4 = &mut f4 => {
                    match r4 {
                        Ok(resp4) if !extract_answer_ips(&resp4).is_empty() => {
                            let r6 = tokio::time::timeout(Duration::from_millis(50), f6)
                                .await
                                .ok()
                                .and_then(Result::ok);
                            (Some(resp4), r6)
                        }
                        other => (other.ok(), f6.await.ok()),
                    }
                }
                r6 = &mut f6 => {
                    match r6 {
                        Ok(resp6) if !extract_answer_ips(&resp6).is_empty() => {
                            let r4 = tokio::time::timeout(Duration::from_millis(100), f4)
                                .await
                                .ok()
                                .and_then(Result::ok);
                            (r4, Some(resp6))
                        }
                        other => (f4.await.ok(), other.ok()),
                    }
                }
            }
        } else {
            (self.query_cn_udp(&req4).await.ok(), None)
        };

        let mut ips = Vec::new();
        for resp in [res4, res6].into_iter().flatten() {
            for ip in extract_answer_ips(&resp) {
                let ip = crate::socks5::normalize_ip(ip);
                if !self.is_blocked_fakeip_leak(ip) && !ips.contains(&ip) {
                    self.realip_cache.insert(ip, domain);
                    ips.push(ip);
                }
            }
        }
        ips
    }

    /// Resolve a domain directly via CN UDP DNS (with `SO_MARK`) to avoid looping through local FakeIP DNS.
    pub async fn resolve_direct_ip(&self, domain: &str, prefer_v6: bool) -> Option<IpAddr> {
        let qtype = if prefer_v6 { QTYPE_AAAA } else { QTYPE_A };
        let req = build_query(self.alloc_txid(), domain, qtype);
        if let Ok(resp) = self.query_cn_udp(&req).await {
            for ip in extract_answer_ips(&resp) {
                if !self.is_blocked_fakeip_leak(ip) {
                    self.realip_cache.insert(ip, domain);
                    return Some(ip);
                }
            }
        }
        if prefer_v6 {
            let req4 = build_query(self.alloc_txid(), domain, QTYPE_A);
            if let Ok(resp4) = self.query_cn_udp(&req4).await {
                for ip in extract_answer_ips(&resp4) {
                    if !self.is_blocked_fakeip_leak(ip) {
                        self.realip_cache.insert(ip, domain);
                        return Some(ip);
                    }
                }
            }
        }
        None
    }

    /// Handle a single raw DNS query packet and produce a raw DNS response packet.
    pub async fn handle_query(&self, req: &[u8]) -> io::Result<Vec<u8>> {
        let Some(q) = parse_question(req) else {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "malformed DNS query"));
        };

        let action = {
            let engine = self.rules.read().unwrap();
            engine.decide_dns_with_block(&q.name, self.cfg.adblock_enabled)
        };

        // 1. AdBlock / Blocklist -> NXDOMAIN
        if action == Action::Block {
            return Ok(build_nxdomain(req, &q));
        }

        // 2. Filter AAAA for proxied domains if user enabled anti-IPv6-blackhole
        if action == Action::Proxy
            && self.cfg.filter_proxy_aaaa
            && q.qclass == QCLASS_IN
            && q.qtype == QTYPE_AAAA
        {
            return Ok(build_empty_noerror(req, &q));
        }

        // 3. FakeIP mode for proxied A / AAAA queries (and suppress SVCB/HTTPS real-IP hints)
        if action == Action::Proxy
            && self.cfg.mode == DnsMode::Fakeip
            && q.qclass == QCLASS_IN
            && !q.name.is_empty()
        {
            if q.qtype == QTYPE_A {
                let ip = self.fakeip.allocate_v4(&q.name);
                return Ok(build_ip_response(req, &q, IpAddr::V4(ip), 1));
            }
            if q.qtype == QTYPE_AAAA {
                let ip = self.fakeip.allocate_v6(&q.name);
                return Ok(build_ip_response(req, &q, IpAddr::V6(ip), 1));
            }
            if q.qtype == QTYPE_HTTPS || q.qtype == QTYPE_SVCB {
                return Ok(build_empty_noerror(req, &q));
            }
        }

        // 4. Response cache check
        let cache_key = (q.name.clone(), q.qtype, q.qclass);
        if let Some(mut cached) = self.get_cached(&cache_key) {
            if cached.len() >= 2 {
                for ip in extract_answer_ips(&cached) {
                    if !self.is_blocked_fakeip_leak(ip) {
                        self.realip_cache.insert(ip, &q.name);
                    }
                }
                cached[0] = req[0];
                cached[1] = req[1];
                return Ok(cached);
            }
        }

        // 5. Upstream resolution
        let resp = match action {
            Action::Direct => self.query_cn_udp(req).await?,
            Action::Proxy => self.query_remote_tcp(req).await?,
            Action::Block => return Ok(build_nxdomain(req, &q)),
        };

        // Record resolved real IPs into reverse lookup cache
        for ip in extract_answer_ips(&resp) {
            if !self.is_blocked_fakeip_leak(ip) {
                self.realip_cache.insert(ip, &q.name);
            }
        }

        self.cache_if_cacheable(cache_key, &resp);
        Ok(resp)
    }

    fn cache_if_cacheable(&self, cache_key: CacheKey, resp: &[u8]) {
        // Only cache non-truncated NOERROR (0) and NXDOMAIN (3) responses — never cache SERVFAIL/REFUSED
        if resp.len() >= 12 && (resp[2] & 0x80) != 0 && (resp[2] & 0x02) == 0 {
            let rcode = resp[3] & 0x0f;
            if rcode == 0 {
                let ttl = extract_min_ttl(resp).unwrap_or(120).clamp(10, 300) as u64;
                self.put_cached(cache_key, resp.to_vec(), Duration::from_secs(ttl));
            } else if rcode == 3 {
                self.put_cached(cache_key, resp.to_vec(), Duration::from_secs(30));
            }
        }
    }

    fn get_cached(&self, key: &CacheKey) -> Option<Vec<u8>> {
        let now = Instant::now();
        let cache = self.resp_cache.read().unwrap();
        cache.get(key).and_then(|entry| {
            if entry.expires_at > now {
                Some(entry.payload.clone())
            } else {
                None
            }
        })
    }

    fn put_cached(&self, key: CacheKey, payload: Vec<u8>, ttl: Duration) {
        if self.cfg.cache_size == 0 {
            return;
        }
        let now = Instant::now();
        let mut cache = self.resp_cache.write().unwrap();
        if cache.len() >= self.cfg.cache_size {
            cache.retain(|_, v| v.expires_at > now);
            if cache.len() >= self.cfg.cache_size {
                cache.clear();
            }
        }
        cache.insert(
            key,
            CachedReply {
                payload,
                expires_at: now + ttl,
            },
        );
    }

    /// Concurrently race all configured CN DNS servers over direct `SO_MARK` UDP sockets,
    /// returning the first valid TXID-matched response and cancelling remaining queries.
    async fn query_cn_udp(&self, req: &[u8]) -> io::Result<Vec<u8>> {
        if req.len() < 12 {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "DNS query too short"));
        }
        let addrs: Vec<SocketAddr> = self
            .cfg
            .cn_servers
            .iter()
            .filter_map(|s| normalize_dns_addr(s).ok())
            .collect();
        if addrs.is_empty() {
            return Err(io::Error::other("no CN DNS server configured"));
        }

        if addrs.len() == 1 {
            return query_single_udp_dns(addrs[0], req, self.so_mark).await;
        }

        let mut set = JoinSet::new();
        for addr in addrs {
            let payload = req.to_vec();
            let mark = self.so_mark;
            set.spawn(async move { query_single_udp_dns(addr, &payload, mark).await });
        }

        let mut last_err = io::Error::other("all CN DNS queries failed");
        let mut fallback_resp: Option<Vec<u8>> = None;
        while let Some(res) = set.join_next().await {
            match res {
                Ok(Ok(resp)) => {
                    let rcode = resp.get(3).map(|b| b & 0x0f).unwrap_or(2);
                    if rcode == 0 || rcode == 3 {
                        set.abort_all();
                        return Ok(resp);
                    }
                    // Keep SERVFAIL/REFUSED only as a fallback if all healthy servers fail
                    if fallback_resp.is_none() {
                        fallback_resp = Some(resp);
                    }
                }
                Ok(Err(e)) => last_err = e,
                Err(e) => last_err = io::Error::other(e.to_string()),
            }
        }
        if let Some(resp) = fallback_resp {
            return Ok(resp);
        }
        Err(last_err)
    }

    async fn query_remote_tcp(&self, req: &[u8]) -> io::Result<Vec<u8>> {
        if req.len() < 12 {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "DNS query too short"));
        }
        let proxy_addr = (self.upstream_socks)();
        let mut last_err = io::Error::other("no remote DNS server configured");
        let mut fallback_resp: Option<Vec<u8>> = None;
        for srv in &self.cfg.remote_servers {
            let Ok(addr) = normalize_dns_addr(srv) else {
                continue;
            };
            let target = TargetAddr::Ip(addr);
            match query_dns_over_socks5_tcp(&proxy_addr, &target, req).await {
                Ok(resp) => {
                    let rcode = resp.get(3).map(|b| b & 0x0f).unwrap_or(2);
                    if rcode == 0 || rcode == 3 {
                        return Ok(resp);
                    }
                    if fallback_resp.is_none() {
                        fallback_resp = Some(resp);
                    }
                }
                Err(e) => last_err = e,
            }
        }
        if let Some(resp) = fallback_resp {
            return Ok(resp);
        }
        Err(last_err)
    }

    /// Run UDP + TCP DNS listeners until shutdown.
    pub async fn serve(self: Arc<Self>) -> io::Result<()> {
        let udp = Arc::new(UdpSocket::bind(&self.cfg.listen).await?);
        let tcp = TcpListener::bind(&self.cfg.listen).await?;
        eprintln!("[dns] listening on {} (mode={:?})", self.cfg.listen, self.cfg.mode);

        let self_tcp = self.clone();
        tokio::spawn(async move {
            loop {
                match tcp.accept().await {
                    Ok((stream, _)) => {
                        let svc = self_tcp.clone();
                        tokio::spawn(async move {
                            let _ = handle_tcp_dns_client(svc, stream).await;
                        });
                    }
                    Err(_) => {
                        tokio::time::sleep(Duration::from_millis(50)).await;
                    }
                }
            }
        });

        let mut buf = vec![0u8; 4096];
        loop {
            match udp.recv_from(&mut buf).await {
                Ok((n, peer)) => {
                    let req = buf[..n].to_vec();
                    let svc = self.clone();
                    let sock = udp.clone();
                    tokio::spawn(async move {
                        if let Ok(resp) = svc.handle_query(&req).await {
                            let _ = sock.send_to(&resp, peer).await;
                        }
                    });
                }
                Err(_) => {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            }
        }
    }
}

async fn query_single_udp_dns(addr: SocketAddr, req: &[u8], so_mark: u32) -> io::Result<Vec<u8>> {
    let addr = normalize_socket_addr(addr);
    let sock = bind_direct_udp(addr.is_ipv6(), so_mark)?;
    sock.send_to(req, addr).await?;

    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    let mut buf = vec![0u8; 4096];
    loop {
        let (n, from) = tokio::time::timeout_at(deadline, sock.recv_from(&mut buf))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "CN DNS timeout"))??;
        let from = normalize_socket_addr(from);
        if from != addr {
            continue;
        }
        // Validate RFC 1035 header, QR=1 response bit, and TXID match
        if n < 12 || (buf[2] & 0x80) == 0 || buf[0] != req[0] || buf[1] != req[1] {
            continue;
        }
        buf.truncate(n);
        return Ok(buf);
    }
}

async fn handle_tcp_dns_client(svc: Arc<SplitDnsService>, mut stream: TcpStream) -> io::Result<()> {
    // Support up to 16 sequential RFC 7766 DNS queries per TCP connection with 5s idle timeout
    for _ in 0..16 {
        let mut len_b = [0u8; 2];
        match tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut len_b)).await {
            Ok(Ok(_)) => {}
            Ok(Err(e)) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(()),
            Ok(Err(e)) => return Err(e),
            Err(_) => return Ok(()),
        }
        let len = u16::from_be_bytes(len_b) as usize;
        if !(12..=4096).contains(&len) {
            return Ok(());
        }
        let mut req = vec![0u8; len];
        tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut req))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "TCP DNS read timeout"))??;
        let resp = svc.handle_query(&req).await?;
        if resp.len() > u16::MAX as usize {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "DNS response too large"));
        }
        let mut framed = Vec::with_capacity(2 + resp.len());
        framed.extend_from_slice(&(resp.len() as u16).to_be_bytes());
        framed.extend_from_slice(&resp);
        tokio::time::timeout(Duration::from_secs(5), stream.write_all(&framed))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "TCP DNS write timeout"))??;
    }
    Ok(())
}

async fn query_dns_over_socks5_tcp(
    proxy_addr: &str,
    dns_target: &TargetAddr,
    req: &[u8],
) -> io::Result<Vec<u8>> {
    if req.len() > u16::MAX as usize {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "DNS query too large"));
    }
    let mut stream = socks5_connect(proxy_addr, dns_target, Duration::from_secs(4)).await?;
    let mut framed = Vec::with_capacity(2 + req.len());
    framed.extend_from_slice(&(req.len() as u16).to_be_bytes());
    framed.extend_from_slice(req);
    tokio::time::timeout(Duration::from_secs(4), stream.write_all(&framed))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "remote DNS TCP write timeout"))??;

    let mut len_b = [0u8; 2];
    tokio::time::timeout(Duration::from_secs(4), stream.read_exact(&mut len_b))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "remote DNS TCP timeout"))??;
    let resp_len = u16::from_be_bytes(len_b) as usize;
    if !(12..=16384).contains(&resp_len) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid remote DNS TCP length: {resp_len}"),
        ));
    }
    let mut resp = vec![0u8; resp_len];
    tokio::time::timeout(Duration::from_secs(4), stream.read_exact(&mut resp))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "remote DNS TCP read timeout"))??;
    if (resp[2] & 0x80) == 0 || resp[0] != req[0] || resp[1] != req[1] {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "remote DNS TCP TXID or QR mismatch",
        ));
    }
    Ok(resp)
}

fn normalize_dns_addr(raw: &str) -> Result<SocketAddr, String> {
    if let Ok(sa) = raw.parse::<SocketAddr>() {
        return Ok(normalize_socket_addr(sa));
    }
    if let Ok(ip) = raw.parse::<IpAddr>() {
        return Ok(normalize_socket_addr(SocketAddr::new(ip, 53)));
    }
    Err(format!("invalid DNS address: {raw}"))
}
