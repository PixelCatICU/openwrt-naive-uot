use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::RwLock;
use std::time::{Duration, Instant};

const DIRECT_DNS_CACHE_TTL: Duration = Duration::from_secs(60);
const DIRECT_DNS_CACHE_MAX_ENTRIES: usize = 1024;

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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::RoutingMode;
    use std::net::Ipv4Addr;

    #[test]
    fn direct_dns_cache_bounds_and_clears_on_reload_and_mode_switch() {
        let ctx = super::super::make_test_ctx(RoutingMode::BypassCn, "127.0.0.1:1080".to_string());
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
