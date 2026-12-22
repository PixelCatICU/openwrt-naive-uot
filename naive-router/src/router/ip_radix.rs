//! Compact sorted merged inclusive interval table for IPv4 (32-bit) and IPv6 (128-bit) CIDRs
//! with O(log N) binary search and minimal heap footprint.

use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;

#[derive(Debug)]
pub struct IpRadixSet {
    v4_ranges: Vec<(u32, u32)>,
    v6_ranges: Vec<(u128, u128)>,
    v4_compacted: bool,
    v6_compacted: bool,
}

impl Default for IpRadixSet {
    fn default() -> Self {
        Self::new()
    }
}

#[inline]
fn cidr_v4_range(ip: Ipv4Addr, prefix: u8) -> (u32, u32) {
    let prefix = prefix.min(32);
    if prefix == 0 {
        return (0, u32::MAX);
    }
    let mask = u32::MAX << (32 - prefix);
    let start = u32::from(ip) & mask;
    let end = start | !mask;
    (start, end)
}

#[inline]
fn cidr_v6_range(ip: Ipv6Addr, prefix: u8) -> (u128, u128) {
    let prefix = prefix.min(128);
    if prefix == 0 {
        return (0, u128::MAX);
    }
    let mask = u128::MAX << (128 - prefix);
    let start = u128::from(ip) & mask;
    let end = start | !mask;
    (start, end)
}

fn compact_ranges_u32(ranges: &mut Vec<(u32, u32)>) {
    if ranges.len() > 1 {
        ranges.sort_unstable();
        let mut write = 0usize;
        for read in 1..ranges.len() {
            let (next_start, next_end) = ranges[read];
            let cur_end = ranges[write].1;
            if next_start <= cur_end.saturating_add(1) {
                if next_end > cur_end {
                    ranges[write].1 = next_end;
                }
            } else {
                write += 1;
                ranges[write] = (next_start, next_end);
            }
        }
        ranges.truncate(write + 1);
    }
    ranges.shrink_to_fit();
}

fn compact_ranges_u128(ranges: &mut Vec<(u128, u128)>) {
    if ranges.len() > 1 {
        ranges.sort_unstable();
        let mut write = 0usize;
        for read in 1..ranges.len() {
            let (next_start, next_end) = ranges[read];
            let cur_end = ranges[write].1;
            if next_start <= cur_end.saturating_add(1) {
                if next_end > cur_end {
                    ranges[write].1 = next_end;
                }
            } else {
                write += 1;
                ranges[write] = (next_start, next_end);
            }
        }
        ranges.truncate(write + 1);
    }
    ranges.shrink_to_fit();
}

impl IpRadixSet {
    pub fn new() -> Self {
        Self {
            v4_ranges: Vec::new(),
            v6_ranges: Vec::new(),
            v4_compacted: true,
            v6_compacted: true,
        }
    }

    pub fn len(&self) -> usize {
        self.v4_ranges.len() + self.v6_ranges.len()
    }

    pub fn v4_len(&self) -> usize {
        self.v4_ranges.len()
    }

    pub fn v6_len(&self) -> usize {
        self.v6_ranges.len()
    }

    pub fn is_empty(&self) -> bool {
        self.v4_ranges.is_empty() && self.v6_ranges.is_empty()
    }

    /// Sort, merge overlapping and adjacent inclusive ranges in-place, and release excess capacity.
    pub fn compact(&mut self) {
        if !self.v4_compacted {
            compact_ranges_u32(&mut self.v4_ranges);
            self.v4_compacted = true;
        } else {
            self.v4_ranges.shrink_to_fit();
        }
        if !self.v6_compacted {
            compact_ranges_u128(&mut self.v6_ranges);
            self.v6_compacted = true;
        } else {
            self.v6_ranges.shrink_to_fit();
        }
    }

    /// Estimated heap memory consumption (in bytes) for stored IPv4 and IPv6 range tables.
    pub fn estimated_heap_bytes(&self) -> usize {
        self.v4_ranges.capacity() * std::mem::size_of::<(u32, u32)>()
            + self.v6_ranges.capacity() * std::mem::size_of::<(u128, u128)>()
    }

    pub fn insert_v4(&mut self, ip: Ipv4Addr, prefix: u8) {
        self.v4_ranges.push(cidr_v4_range(ip, prefix));
        self.v4_compacted = false;
    }

    pub fn insert_v6(&mut self, ip: Ipv6Addr, prefix: u8) {
        self.v6_ranges.push(cidr_v6_range(ip, prefix));
        self.v6_compacted = false;
    }

    pub fn insert_cidr_str(&mut self, raw: &str) -> bool {
        let line = raw
            .trim()
            .split('#')
            .next()
            .unwrap_or("")
            .trim();
        if line.is_empty() {
            return false;
        }
        let lower_prefix = line.get(..9).unwrap_or("");
        let cleaned = if lower_prefix.eq_ignore_ascii_case("ip6-cidr:") {
            &line[9..]
        } else if line.get(..8).unwrap_or("").eq_ignore_ascii_case("ip-cidr:") {
            &line[8..]
        } else {
            line
        }
        .trim();

        if let Some((ip_part, pfx_part)) = cleaned.split_once('/') {
            let Ok(prefix) = pfx_part.trim().parse::<u8>() else {
                return false;
            };
            match ip_part.trim().parse::<IpAddr>() {
                Ok(IpAddr::V4(v4)) if prefix <= 32 => {
                    self.insert_v4(v4, prefix);
                    true
                }
                Ok(IpAddr::V6(v6)) if prefix <= 128 => {
                    self.insert_v6(v6, prefix);
                    true
                }
                _ => false,
            }
        } else {
            match cleaned.parse::<IpAddr>() {
                Ok(IpAddr::V4(v4)) => {
                    self.insert_v4(v4, 32);
                    true
                }
                Ok(IpAddr::V6(v6)) => {
                    self.insert_v6(v6, 128);
                    true
                }
                Err(_) => false,
            }
        }
    }

    pub fn load_file<P: AsRef<Path>>(&mut self, path: P) -> usize {
        let Ok(raw) = fs::read_to_string(path.as_ref()) else {
            return 0;
        };
        self.load_text(&raw)
    }

    pub fn load_text(&mut self, raw: &str) -> usize {
        let before = self.len();
        for line in raw.lines() {
            self.insert_cidr_str(line);
        }
        self.compact();
        self.len().saturating_sub(before)
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(v4) => self.contains_v4(v4),
            IpAddr::V6(v6) => {
                if let Some(mapped) = v6.to_ipv4_mapped() {
                    return self.contains_v4(mapped);
                }
                self.contains_v6(v6)
            }
        }
    }

    pub fn contains_v4(&self, ip: Ipv4Addr) -> bool {
        if self.v4_ranges.is_empty() {
            return false;
        }
        let val = u32::from(ip);
        if self.v4_compacted {
            let idx = self.v4_ranges.partition_point(|&(start, _)| start <= val);
            idx > 0 && val <= self.v4_ranges[idx - 1].1
        } else {
            self.v4_ranges
                .iter()
                .any(|&(start, end)| val >= start && val <= end)
        }
    }

    pub fn contains_v6(&self, ip: Ipv6Addr) -> bool {
        if self.v6_ranges.is_empty() {
            return false;
        }
        let val = u128::from(ip);
        if self.v6_compacted {
            let idx = self.v6_ranges.partition_point(|&(start, _)| start <= val);
            idx > 0 && val <= self.v6_ranges[idx - 1].1
        } else {
            self.v6_ranges
                .iter()
                .any(|&(start, end)| val >= start && val <= end)
        }
    }
}

/// Returns true if `ip` is a LAN, loopback, link-local, CGNAT, multicast, or broadcast address.
/// NOTE: Does NOT include 198.18.0.0/15 or fc00::/18 so FakeIP ranges are resolved first!
pub fn is_private_or_reserved(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_multicast()
                || v4.is_broadcast()
                || v4.is_unspecified()
                || o[0] == 0
                || (o[0] == 100 && (o[1] & 0xc0) == 64) // 100.64.0.0/10 CGNAT
                || (o[0] >= 240) // 240.0.0.0/4 reserved
        }
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_private_or_reserved(IpAddr::V4(mapped));
            }
            let segs = v6.segments();
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (segs[0] & 0xffc0) == 0xfe80 // fe80::/10 link-local
                || (segs[0] & 0xfe00) == 0xfc00 // fc00::/7 ULA (caller checks FakeIP first!)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fmt::Write;

    #[test]
    fn test_overlapping_adjacent_merge_and_uncompacted_lookup() {
        let mut set = IpRadixSet::new();
        // Adjacent /24s + overlapping /25 + duplicate + case-insensitive prefixes
        assert!(set.insert_cidr_str("IP-CIDR:192.0.2.0/24"));
        assert!(set.insert_cidr_str("192.0.2.128/25 # overlapped"));
        assert!(set.insert_cidr_str("ip-cidr:192.0.3.0/24")); // adjacent to 192.0.2.0/24!
        assert!(set.insert_cidr_str("198.51.100.7/32"));
        assert!(set.insert_cidr_str("IP6-CIDR:2400:3200::/33"));
        assert!(set.insert_cidr_str("ip6-cidr:2400:3200:8000::/33")); // adjacent -> merges into /32
        assert!(set.insert_cidr_str("2001:db8::1/128"));

        // Uncompacted transparent lookups must already work
        assert!(set.contains_v4(Ipv4Addr::new(192, 0, 2, 0)));
        assert!(set.contains_v4(Ipv4Addr::new(192, 0, 3, 255)));
        assert!(set.contains_v4(Ipv4Addr::new(198, 51, 100, 7)));
        assert!(!set.contains_v4(Ipv4Addr::new(192, 0, 4, 0)));
        assert!(set.contains_v6("2400:3200:ffff::1".parse().unwrap()));
        assert!(set.contains_v6("2001:db8::1".parse().unwrap()));
        assert!(!set.contains_v6("2001:db8::2".parse().unwrap()));

        set.compact();
        assert_eq!(set.v4_len(), 2, "192.0.2.0/24 + 192.0.3.0/24 should merge into 1 range");
        assert_eq!(set.v6_len(), 2, "two adjacent /33s should merge into 1 range");
        assert_eq!(set.len(), 4);

        // Post-compaction binary search accuracy + boundary checks
        assert!(!set.contains_v4(Ipv4Addr::new(192, 0, 1, 255)));
        assert!(set.contains_v4(Ipv4Addr::new(192, 0, 2, 0)));
        assert!(set.contains_v4(Ipv4Addr::new(192, 0, 2, 255)));
        assert!(set.contains_v4(Ipv4Addr::new(192, 0, 3, 0)));
        assert!(set.contains_v4(Ipv4Addr::new(192, 0, 3, 255)));
        assert!(!set.contains_v4(Ipv4Addr::new(192, 0, 4, 0)));
        assert!(set.contains_v4(Ipv4Addr::new(198, 51, 100, 7)));
        assert!(!set.contains_v4(Ipv4Addr::new(198, 51, 100, 6)));
        assert!(!set.contains_v4(Ipv4Addr::new(198, 51, 100, 8)));

        // IPv4-mapped IPv6 `::ffff:a.b.c.d` unmaps transparently to IPv4 lookup
        let mapped_hit = IpAddr::V6(Ipv4Addr::new(192, 0, 3, 42).to_ipv6_mapped());
        let mapped_miss = IpAddr::V6(Ipv4Addr::new(192, 0, 4, 42).to_ipv6_mapped());
        assert!(set.contains(mapped_hit));
        assert!(!set.contains(mapped_miss));

        assert!(set.contains_v6("2400:3200::".parse().unwrap()));
        assert!(set.contains_v6("2400:3200:ffff:ffff:ffff:ffff:ffff:ffff".parse().unwrap()));
        assert!(!set.contains_v6("2400:3201::".parse().unwrap()));
        assert!(set.contains_v6("2001:db8::1".parse().unwrap()));
        assert!(!set.contains_v6("2001:db8::".parse().unwrap()));
    }

    #[test]
    fn test_prefix_zero_and_full_space_edge_cases() {
        let mut v4_all = IpRadixSet::new();
        assert!(v4_all.insert_cidr_str("0.0.0.0/0"));
        assert!(v4_all.insert_cidr_str("255.255.255.255/32"));
        v4_all.compact();
        assert_eq!(v4_all.v4_len(), 1);
        assert!(v4_all.contains_v4(Ipv4Addr::new(0, 0, 0, 0)));
        assert!(v4_all.contains_v4(Ipv4Addr::new(127, 0, 0, 1)));
        assert!(v4_all.contains_v4(Ipv4Addr::new(255, 255, 255, 255)));

        let mut v4_halves = IpRadixSet::new();
        v4_halves.insert_v4(Ipv4Addr::new(0, 0, 0, 0), 1);
        v4_halves.insert_v4(Ipv4Addr::new(128, 0, 0, 0), 1);
        v4_halves.compact();
        assert_eq!(v4_halves.v4_len(), 1);
        assert!(v4_halves.contains_v4(Ipv4Addr::new(255, 255, 255, 255)));

        let mut v6_all = IpRadixSet::new();
        assert!(v6_all.insert_cidr_str("::/0"));
        assert!(v6_all.insert_cidr_str("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128"));
        v6_all.compact();
        assert_eq!(v6_all.v6_len(), 1);
        assert!(v6_all.contains_v6(Ipv6Addr::UNSPECIFIED));
        assert!(v6_all.contains_v6("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff".parse().unwrap()));
    }

    #[test]
    fn test_realistic_chnroute_memory_footprint() {
        let mut raw = String::with_capacity(250_000);
        // Simulate ~8,000 non-adjacent IPv4 CIDRs and ~3,000 non-adjacent IPv6 CIDRs
        for i in 0..8_000u32 {
            let a = 1 + ((i * 2) >> 16);
            let b = ((i * 2) >> 8) & 0xff;
            let c = (i * 2) & 0xff;
            let _ = writeln!(raw, "{a}.{b}.{c}.0/24");
        }
        for i in 0..3_000u32 {
            let _ = writeln!(raw, "2400:{:x}::/32", i * 2);
        }

        let mut set = IpRadixSet::new();
        let added = set.load_text(&raw);
        assert_eq!(added, 11_000);
        assert_eq!(set.v4_len(), 8_000);
        assert_eq!(set.v6_len(), 3_000);

        let heap = set.estimated_heap_bytes();
        // 8,000 * 8B (64 KiB) + 3,000 * 32B (96 KiB) = 160 KiB exact
        assert!(
            heap <= 256 * 1024,
            "chnroute+chnroute6 heap {heap} bytes exceeds 256 KiB budget"
        );
        assert!(set.contains_v4(Ipv4Addr::new(1, 0, 0, 42)));
        assert!(!set.contains_v4(Ipv4Addr::new(1, 0, 1, 42)));
        assert!(set.contains_v6("2400:0::1".parse().unwrap()));
        assert!(!set.contains_v6("2400:1::1".parse().unwrap()));
    }
}
