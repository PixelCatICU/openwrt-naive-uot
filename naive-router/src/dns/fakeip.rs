//! FakeIP pool (198.18.0.0/15 & fc00::/18) + Real-IP reverse domain cache.
//! Ensures FakeIPs are ALWAYS reverse-mapped back to real domains before dialing `naive` or UoT,
//! preventing `198.18.0.0/15` from ever hitting PixelCatICU/forwardproxy's UDP SSRF ACL.

use crate::socks5::normalize_ip;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::RwLock;
use std::time::{Duration, Instant};

/// Returns true if `ip` is in RFC 2544 benchmark range `198.18.0.0/15` (including IPv4-mapped IPv6).
/// This range is never publicly routable and triggers PixelCatICU/forwardproxy's SSRF ACL if leaked.
pub fn is_rfc2544_benchmark(ip: IpAddr) -> bool {
    match normalize_ip(ip) {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            o[0] == 198 && (o[1] & 0xfe) == 18
        }
        IpAddr::V6(_) => false,
    }
}

pub struct FakeIpPool {
    v4_net: u32,
    v4_mask: u32,
    /// Inclusive upper bound on allocated host offset (starts at 2, excludes .0/.1 and broadcast).
    v4_max_offset: u32,
    v6_net: u128,
    v6_mask: u128,
    /// Inclusive upper bound on allocated IPv6 host offset (starts at 2).
    v6_max_offset: u32,
    state: RwLock<FakeIpState>,
}

struct FakeIpState {
    next_v4: u32,
    next_v6: u32,
    domain_to_v4: HashMap<String, Ipv4Addr>,
    v4_to_domain: HashMap<Ipv4Addr, String>,
    domain_to_v6: HashMap<String, Ipv6Addr>,
    v6_to_domain: HashMap<Ipv6Addr, String>,
}

impl FakeIpPool {
    pub fn new(v4_cidr: &str, v6_cidr: &str) -> Self {
        let (v4_net, v4_pfx) = parse_v4_cidr(v4_cidr)
            .filter(|&(_, pfx)| (8..=29).contains(&pfx))
            .unwrap_or((u32::from(Ipv4Addr::new(198, 18, 0, 0)), 15));
        let v4_mask = !0u32 << (32 - v4_pfx);
        let v4_host_bits = (32 - v4_pfx).min(20);
        // Reserve network (0), gateway (1), and broadcast ((1<<bits)-1)
        let v4_max_offset = (1u32 << v4_host_bits).saturating_sub(2).max(2);

        let (v6_net, v6_pfx) = parse_v6_cidr(v6_cidr)
            .filter(|&(_, pfx)| (8..=124).contains(&pfx))
            .unwrap_or((
                u128::from(Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0)),
                18,
            ));
        let v6_mask = !0u128 << (128 - v6_pfx);
        let v6_host_bits = (128 - v6_pfx).min(16);
        let v6_max_offset = (1u32 << v6_host_bits).saturating_sub(2).max(2);

        Self {
            v4_net: v4_net & v4_mask,
            v4_mask,
            v4_max_offset,
            v6_net: v6_net & v6_mask,
            v6_mask,
            v6_max_offset,
            state: RwLock::new(FakeIpState {
                next_v4: 2,
                next_v6: 2,
                domain_to_v4: HashMap::new(),
                v4_to_domain: HashMap::new(),
                domain_to_v6: HashMap::new(),
                v6_to_domain: HashMap::new(),
            }),
        }
    }

    pub fn is_fake_ip(&self, ip: IpAddr) -> bool {
        match normalize_ip(ip) {
            IpAddr::V4(v4) => (u32::from(v4) & self.v4_mask) == self.v4_net,
            IpAddr::V6(v6) => (u128::from(v6) & self.v6_mask) == self.v6_net,
        }
    }

    pub fn allocate_v4(&self, domain: &str) -> Ipv4Addr {
        let key = domain.trim().trim_end_matches('.').to_ascii_lowercase();
        let mut st = self.state.write().unwrap();
        if let Some(&ip) = st.domain_to_v4.get(&key) {
            return ip;
        }
        let offset = st.next_v4;
        st.next_v4 = if offset >= self.v4_max_offset {
            2
        } else {
            offset + 1
        };
        let ip = Ipv4Addr::from(self.v4_net | offset);
        if let Some(old_dom) = st.v4_to_domain.insert(ip, key.clone()) {
            st.domain_to_v4.remove(&old_dom);
        }
        st.domain_to_v4.insert(key, ip);
        ip
    }

    pub fn allocate_v6(&self, domain: &str) -> Ipv6Addr {
        let key = domain.trim().trim_end_matches('.').to_ascii_lowercase();
        let mut st = self.state.write().unwrap();
        if let Some(&ip) = st.domain_to_v6.get(&key) {
            return ip;
        }
        let offset = st.next_v6;
        st.next_v6 = if offset >= self.v6_max_offset {
            2
        } else {
            offset + 1
        };
        let ip = Ipv6Addr::from(self.v6_net | (offset as u128));
        if let Some(old_dom) = st.v6_to_domain.insert(ip, key.clone()) {
            st.domain_to_v6.remove(&old_dom);
        }
        st.domain_to_v6.insert(key, ip);
        ip
    }

    pub fn lookup(&self, ip: IpAddr) -> Option<String> {
        let st = self.state.read().unwrap();
        match normalize_ip(ip) {
            IpAddr::V4(v4) => st.v4_to_domain.get(&v4).cloned(),
            IpAddr::V6(v6) => st.v6_to_domain.get(&v6).cloned(),
        }
    }

    pub fn v4_capacity(&self) -> usize {
        (self.v4_max_offset - 2 + 1) as usize
    }

    pub fn v6_capacity(&self) -> usize {
        (self.v6_max_offset - 2 + 1) as usize
    }
}

/// Maps resolved real IPs back to their queried domain names (used in Real-IP mode for accurate routing).
pub struct RealIpCache {
    max_entries: usize,
    ttl: Duration,
    map: RwLock<HashMap<IpAddr, (String, Instant)>>,
}

impl RealIpCache {
    pub fn new(max_entries: usize, ttl: Duration) -> Self {
        Self {
            max_entries: max_entries.max(256),
            ttl,
            map: RwLock::new(HashMap::new()),
        }
    }

    pub fn insert(&self, ip: IpAddr, domain: &str) {
        let ip = normalize_ip(ip);
        let dom = domain.trim().trim_end_matches('.').to_ascii_lowercase();
        if dom.is_empty() {
            return;
        }
        let now = Instant::now();
        let mut map = self.map.write().unwrap();
        if map.len() >= self.max_entries {
            map.retain(|_, (_, exp)| *exp > now);
            if map.len() >= self.max_entries {
                map.clear();
            }
        }
        map.insert(ip, (dom, now + self.ttl));
    }

    pub fn lookup(&self, ip: IpAddr) -> Option<String> {
        let ip = normalize_ip(ip);
        let now = Instant::now();
        let map = self.map.read().unwrap();
        map.get(&ip).and_then(|(dom, exp)| {
            if *exp > now {
                Some(dom.clone())
            } else {
                None
            }
        })
    }
}

fn parse_v4_cidr(cidr: &str) -> Option<(u32, u8)> {
    let (ip_s, pfx_s) = cidr.split_once('/')?;
    let ip: Ipv4Addr = ip_s.trim().parse().ok()?;
    let pfx: u8 = pfx_s.trim().parse().ok()?;
    if pfx > 32 {
        return None;
    }
    Some((u32::from(ip), pfx))
}

fn parse_v6_cidr(cidr: &str) -> Option<(u128, u8)> {
    let (ip_s, pfx_s) = cidr.split_once('/')?;
    let ip: Ipv6Addr = ip_s.trim().parse().ok()?;
    let pfx: u8 = pfx_s.trim().parse().ok()?;
    if pfx > 128 {
        return None;
    }
    Some((u128::from(ip), pfx))
}
