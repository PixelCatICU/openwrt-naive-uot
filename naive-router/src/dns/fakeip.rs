//! FakeIP pool (198.18.0.0/15 & fc00::/18) + Real-IP reverse domain cache.
//! Ensures FakeIPs are ALWAYS reverse-mapped back to real domains before dialing `naive` or UoT,
//! preventing `198.18.0.0/15` from ever hitting PixelCatICU/forwardproxy's UDP SSRF ACL.

use crate::socks5::normalize_ip;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

/// Maximum active FakeIP entries retained per IP family (IPv4 / IPv6).
/// Caps heap usage even on wide CIDRs (e.g. `198.18.0.0/15`, `fc00::/18`) while `is_fake_ip()`
/// still validates the full configured subnet mask.
pub const MAX_POOL_ENTRIES: usize = 8192;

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

fn normalize_domain_into<'a>(
    domain: &str,
    stack: &'a mut [u8; 256],
    heap: &'a mut String,
) -> &'a str {
    let trimmed = domain.trim().trim_end_matches('.');
    if trimmed.is_ascii() && trimmed.len() <= stack.len() {
        for (dst, &b) in stack.iter_mut().zip(trimmed.as_bytes()) {
            *dst = b.to_ascii_lowercase();
        }
        std::str::from_utf8(&stack[..trimmed.len()]).unwrap()
    } else {
        heap.clear();
        heap.push_str(&trimmed.to_ascii_lowercase());
        heap.as_str()
    }
}

pub struct FakeIpPool {
    v4_net: u32,
    v4_mask: u32,
    /// Inclusive upper bound on allocated host offset (starts at 2, excludes .0/.1 and broadcast,
    /// capped at `MAX_POOL_ENTRIES` usable slots).
    v4_max_offset: u32,
    v6_net: u128,
    v6_mask: u128,
    /// Inclusive upper bound on allocated IPv6 host offset (starts at 2, capped at `MAX_POOL_ENTRIES`).
    v6_max_offset: u32,
    state: RwLock<FakeIpState>,
}

struct FakeIpState {
    next_v4: u32,
    next_v6: u32,
    domain_to_v4: HashMap<Arc<str>, Ipv4Addr>,
    v4_to_domain: HashMap<Ipv4Addr, Arc<str>>,
    domain_to_v6: HashMap<Arc<str>, Ipv6Addr>,
    v6_to_domain: HashMap<Ipv6Addr, Arc<str>>,
}

impl FakeIpPool {
    pub fn new(v4_cidr: &str, v6_cidr: &str) -> Self {
        let max_offset_cap = 2u32 + (MAX_POOL_ENTRIES as u32) - 1;

        let (v4_net, v4_pfx) = parse_v4_cidr(v4_cidr)
            .filter(|&(_, pfx)| (8..=29).contains(&pfx))
            .unwrap_or((u32::from(Ipv4Addr::new(198, 18, 0, 0)), 15));
        let v4_mask = !0u32 << (32 - v4_pfx);
        let v4_host_bits = (32 - v4_pfx).min(20);
        // Reserve network (0), gateway (1), and broadcast ((1<<bits)-1), capped to MAX_POOL_ENTRIES
        let v4_max_offset = (1u32 << v4_host_bits)
            .saturating_sub(2)
            .min(max_offset_cap)
            .max(2);

        let (v6_net, v6_pfx) = parse_v6_cidr(v6_cidr)
            .filter(|&(_, pfx)| (8..=124).contains(&pfx))
            .unwrap_or((
                u128::from(Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0)),
                18,
            ));
        let v6_mask = !0u128 << (128 - v6_pfx);
        let v6_host_bits = (128 - v6_pfx).min(16);
        let v6_max_offset = (1u32 << v6_host_bits)
            .saturating_sub(2)
            .min(max_offset_cap)
            .max(2);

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
        let mut stack = [0u8; 256];
        let mut heap = String::new();
        let key = normalize_domain_into(domain, &mut stack, &mut heap);
        {
            let st = self.state.read().unwrap();
            if let Some(&ip) = st.domain_to_v4.get(key) {
                return ip;
            }
        }
        let mut st = self.state.write().unwrap();
        if let Some(&ip) = st.domain_to_v4.get(key) {
            return ip;
        }
        let offset = st.next_v4;
        st.next_v4 = if offset >= self.v4_max_offset {
            2
        } else {
            offset + 1
        };
        let ip = Ipv4Addr::from(self.v4_net | offset);
        let shared: Arc<str> = Arc::from(key);
        if let Some(old_dom) = st.v4_to_domain.insert(ip, Arc::clone(&shared)) {
            st.domain_to_v4.remove(&old_dom);
        }
        st.domain_to_v4.insert(shared, ip);
        ip
    }

    pub fn allocate_v6(&self, domain: &str) -> Ipv6Addr {
        let mut stack = [0u8; 256];
        let mut heap = String::new();
        let key = normalize_domain_into(domain, &mut stack, &mut heap);
        {
            let st = self.state.read().unwrap();
            if let Some(&ip) = st.domain_to_v6.get(key) {
                return ip;
            }
        }
        let mut st = self.state.write().unwrap();
        if let Some(&ip) = st.domain_to_v6.get(key) {
            return ip;
        }
        let offset = st.next_v6;
        st.next_v6 = if offset >= self.v6_max_offset {
            2
        } else {
            offset + 1
        };
        let ip = Ipv6Addr::from(self.v6_net | (offset as u128));
        let shared: Arc<str> = Arc::from(key);
        if let Some(old_dom) = st.v6_to_domain.insert(ip, Arc::clone(&shared)) {
            st.domain_to_v6.remove(&old_dom);
        }
        st.domain_to_v6.insert(shared, ip);
        ip
    }

    pub fn lookup(&self, ip: IpAddr) -> Option<String> {
        let st = self.state.read().unwrap();
        match normalize_ip(ip) {
            IpAddr::V4(v4) => st.v4_to_domain.get(&v4).map(|s| s.to_string()),
            IpAddr::V6(v6) => st.v6_to_domain.get(&v6).map(|s| s.to_string()),
        }
    }

    pub fn v4_capacity(&self) -> usize {
        (self.v4_max_offset - 2 + 1) as usize
    }

    pub fn v6_capacity(&self) -> usize {
        (self.v6_max_offset - 2 + 1) as usize
    }

    pub fn v4_len(&self) -> usize {
        self.state.read().unwrap().v4_to_domain.len()
    }

    pub fn v6_len(&self) -> usize {
        self.state.read().unwrap().v6_to_domain.len()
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_fakeip_pool_cap_8192_eviction_and_shared_arc_str() {
        let pool = FakeIpPool::new("198.18.0.0/15", "fc00::/18");
        assert_eq!(pool.v4_capacity(), MAX_POOL_ENTRIES);
        assert_eq!(pool.v6_capacity(), MAX_POOL_ENTRIES);

        // Full configured CIDR is still recognized by `is_fake_ip()`, even beyond the 8192 ring
        assert!(pool.is_fake_ip(IpAddr::V4(Ipv4Addr::new(198, 19, 255, 254))));
        assert!(pool.is_fake_ip(IpAddr::V6("fc00:3fff::1234".parse().unwrap())));
        assert!(!pool.is_fake_ip(IpAddr::V4(Ipv4Addr::new(198, 20, 0, 1))));

        // Allocate 10,500 distinct domains in both families
        let total = 10_500usize;
        let first_v4 = pool.allocate_v4("host-0.example.com");
        let first_v6 = pool.allocate_v6("host-0.example.com");
        // Cache hit returns identical IP (case-insensitive & trailing dot normalized)
        assert_eq!(pool.allocate_v4("HOST-0.EXAMPLE.COM."), first_v4);
        assert_eq!(pool.allocate_v6("HOST-0.EXAMPLE.COM."), first_v6);

        for i in 1..total {
            let dom = format!("host-{i}.example.com");
            let ip4 = pool.allocate_v4(&dom);
            let ip6 = pool.allocate_v6(&dom);
            assert!(pool.is_fake_ip(IpAddr::V4(ip4)));
            assert!(pool.is_fake_ip(IpAddr::V6(ip6)));
            assert_eq!(pool.lookup(IpAddr::V4(ip4)).as_deref(), Some(dom.as_str()));
            assert_eq!(pool.lookup(IpAddr::V6(ip6)).as_deref(), Some(dom.as_str()));
        }

        // Strict <= 8192 cap across both forward and reverse maps
        {
            let st = pool.state.read().unwrap();
            assert_eq!(st.domain_to_v4.len(), MAX_POOL_ENTRIES);
            assert_eq!(st.v4_to_domain.len(), MAX_POOL_ENTRIES);
            assert_eq!(st.domain_to_v6.len(), MAX_POOL_ENTRIES);
            assert_eq!(st.v6_to_domain.len(), MAX_POOL_ENTRIES);

            // Evicted earliest entry must no longer be in forward map
            assert!(!st.domain_to_v4.contains_key("host-0.example.com"));
            assert!(!st.domain_to_v6.contains_key("host-0.example.com"));

            // Most recent entry is present and shares a single Arc<str> (strong_count == 2)
            let last_dom = format!("host-{}.example.com", total - 1);
            let (&ip4, arc_v4) = st
                .v4_to_domain
                .iter()
                .find(|(_, d)| d.as_ref() == last_dom.as_str())
                .expect("latest v4 domain must exist");
            assert_eq!(Arc::strong_count(arc_v4), 2);
            assert_eq!(st.domain_to_v4.get(last_dom.as_str()), Some(&ip4));

            let (&ip6, arc_v6) = st
                .v6_to_domain
                .iter()
                .find(|(_, d)| d.as_ref() == last_dom.as_str())
                .expect("latest v6 domain must exist");
            assert_eq!(Arc::strong_count(arc_v6), 2);
            assert_eq!(st.domain_to_v6.get(last_dom.as_str()), Some(&ip6));
        }

        // First slot IP was recycled and now points to host-8192
        assert_eq!(
            pool.lookup(IpAddr::V4(first_v4)).as_deref(),
            Some("host-8192.example.com")
        );
        assert_eq!(
            pool.lookup(IpAddr::V6(first_v6)).as_deref(),
            Some("host-8192.example.com")
        );
    }
}
