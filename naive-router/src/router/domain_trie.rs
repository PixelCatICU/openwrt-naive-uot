//! Compact flat-arena reversed-label domain suffix set + exact domain set + keyword matcher.
//! Supports plain domains, `full:`, `domain:`, `keyword:`, dnsmasq `server=/domain/...` /
//! `address=/...` / `local=/...`, hosts lines (`0.0.0.0 domain ...`), AdBlock `||domain^`,
//! and Base64-encoded GFWList.

use std::cmp::Ordering;
use std::fs;
use std::path::Path;

/// Compact sorted byte-arena string set with `u32` offset index.
/// Uncompacted insertions land in a flat staging buffer and are merged/sorted/deduped
/// into a single contiguous zero-slack allocation on [`FlatStringSet::compact`].
#[derive(Default, Debug)]
struct FlatStringSet {
    /// Contiguous packed bytes of compacted sorted unique entries.
    bytes: Vec<u8>,
    /// Monotonic byte offsets into `bytes`: empty when 0 entries, else `N + 1` offsets
    /// where entry `i` is `&bytes[offsets[i] as usize..offsets[i + 1] as usize]`.
    offsets: Vec<u32>,
    /// Flat staging buffer for ad-hoc insertions prior to `compact()`.
    staging_bytes: Vec<u8>,
    staging_offsets: Vec<u32>,
}

impl FlatStringSet {
    #[inline]
    fn compacted_len(&self) -> usize {
        self.offsets.len().saturating_sub(1)
    }

    #[inline]
    fn compacted_entry(&self, idx: usize) -> &[u8] {
        let start = self.offsets[idx] as usize;
        let end = self.offsets[idx + 1] as usize;
        &self.bytes[start..end]
    }

    #[inline]
    fn is_empty(&self) -> bool {
        self.compacted_len() == 0 && self.staging_offsets.len() <= 1
    }

    fn staging_iter(&self) -> impl Iterator<Item = &[u8]> {
        self.staging_offsets
            .windows(2)
            .map(|w| &self.staging_bytes[w[0] as usize..w[1] as usize])
    }

    fn insert_bytes(&mut self, entry: &[u8]) {
        if entry.is_empty() {
            return;
        }
        let projected = self
            .bytes
            .len()
            .saturating_add(self.staging_bytes.len())
            .saturating_add(entry.len());
        if projected > u32::MAX as usize {
            return;
        }
        if self.staging_offsets.is_empty() {
            self.staging_offsets.push(0);
        }
        self.staging_bytes.extend_from_slice(entry);
        self.staging_offsets.push(self.staging_bytes.len() as u32);
    }

    fn binary_search_from(&self, mut lo: usize, target: &[u8]) -> Result<usize, usize> {
        let mut hi = self.compacted_len();
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            match self.compacted_entry(mid).cmp(target) {
                Ordering::Less => lo = mid + 1,
                Ordering::Greater => hi = mid,
                Ordering::Equal => return Ok(mid),
            }
        }
        Err(lo)
    }

    fn contains(&self, target: &[u8]) -> bool {
        if target.is_empty() {
            return false;
        }
        if self.compacted_len() > 0 && self.binary_search_from(0, target).is_ok() {
            return true;
        }
        if self.staging_offsets.len() > 1 {
            for entry in self.staging_iter() {
                if entry == target {
                    return true;
                }
            }
        }
        false
    }

    /// Match any label-boundary prefix of reversed-label `rev` (e.g. `com.google.api`).
    fn matches_reversed_prefix(&self, rev: &[u8]) -> bool {
        if rev.is_empty() {
            return false;
        }
        let n = self.compacted_len();
        if n > 0 {
            let mut lo = 0usize;
            let mut pos = 0usize;
            while pos < rev.len() {
                let end = match rev[pos..].iter().position(|&b| b == b'.') {
                    Some(rel) => pos + rel,
                    None => rev.len(),
                };
                let prefix = &rev[..end];
                match self.binary_search_from(lo, prefix) {
                    Ok(_) => return true,
                    Err(next_lo) => {
                        lo = next_lo;
                        if lo >= n {
                            break;
                        }
                    }
                }
                pos = end + 1;
            }
        }
        if self.staging_offsets.len() > 1 {
            for entry in self.staging_iter() {
                if rev.starts_with(entry)
                    && (rev.len() == entry.len() || rev[entry.len()] == b'.')
                {
                    return true;
                }
            }
        }
        false
    }

    fn len(&self) -> usize {
        let comp = self.compacted_len();
        let stg = self.staging_offsets.len().saturating_sub(1);
        if stg == 0 {
            return comp;
        }
        let mut staged: Vec<&[u8]> = self.staging_iter().collect();
        staged.sort_unstable();
        staged.dedup();
        if comp == 0 {
            return staged.len();
        }
        let mut extra = 0usize;
        for s in staged {
            if self.binary_search_from(0, s).is_err() {
                extra += 1;
            }
        }
        comp + extra
    }

    fn compact(&mut self, prune_subdomains: bool) {
        let stg_count = self.staging_offsets.len().saturating_sub(1);
        if stg_count == 0 {
            self.staging_bytes = Vec::new();
            self.staging_offsets = Vec::new();
            self.bytes.shrink_to_fit();
            self.offsets.shrink_to_fit();
            return;
        }

        let comp_count = self.compacted_len();
        let mut spans: Vec<(u32, u32)> = Vec::with_capacity(comp_count + stg_count);

        let all_bytes = if comp_count == 0 {
            let stg_offs = std::mem::take(&mut self.staging_offsets);
            for w in stg_offs.windows(2) {
                spans.push((w[0], w[1]));
            }
            std::mem::take(&mut self.staging_bytes)
        } else {
            let mut merged = std::mem::take(&mut self.bytes);
            let comp_offs = std::mem::take(&mut self.offsets);
            for w in comp_offs.windows(2) {
                spans.push((w[0], w[1]));
            }
            let base = merged.len() as u32;
            let stg_bytes = std::mem::take(&mut self.staging_bytes);
            let stg_offs = std::mem::take(&mut self.staging_offsets);
            merged.extend_from_slice(&stg_bytes);
            for w in stg_offs.windows(2) {
                spans.push((base + w[0], base + w[1]));
            }
            merged
        };

        spans.sort_unstable_by(|&(a0, a1), &(b0, b1)| {
            all_bytes[a0 as usize..a1 as usize].cmp(&all_bytes[b0 as usize..b1 as usize])
        });
        spans.dedup_by(|a, b| {
            all_bytes[a.0 as usize..a.1 as usize] == all_bytes[b.0 as usize..b.1 as usize]
        });

        // O(N) subdomain pruning on sorted reversed-label suffix entries:
        // If `com.example` is kept, any descendant `com.example.a`, `com.example.a.b` is redundant.
        // Maintain a small prefix-ancestor stack so hyphenated siblings (`'-'` = 0x2D < `'.'` = 0x2E,
        // e.g. `com.example-cdn` sorting between `com.example` and `com.example.a`) cannot mask pruning.
        if prune_subdomains && spans.len() > 1 {
            let mut write = 0usize;
            let mut prefix_stack: Vec<(u32, u32)> = Vec::new();
            for read in 0..spans.len() {
                let span = spans[read];
                let cur = &all_bytes[span.0 as usize..span.1 as usize];
                while let Some(&(p0, p1)) = prefix_stack.last() {
                    let parent = &all_bytes[p0 as usize..p1 as usize];
                    if cur.starts_with(parent) {
                        break;
                    }
                    prefix_stack.pop();
                }
                let is_redundant_child = if let Some(&(p0, p1)) = prefix_stack.last() {
                    let parent = &all_bytes[p0 as usize..p1 as usize];
                    cur.len() > parent.len() && cur[parent.len()] == b'.'
                } else {
                    false
                };
                if !is_redundant_child {
                    spans[write] = span;
                    write += 1;
                    prefix_stack.push(span);
                }
            }
            spans.truncate(write);
        }

        let total_bytes: usize = spans.iter().map(|&(s, e)| (e - s) as usize).sum();
        let mut new_bytes = Vec::with_capacity(total_bytes);
        let mut new_offsets = Vec::with_capacity(spans.len() + 1);
        if !spans.is_empty() {
            new_offsets.push(0);
            for &(s, e) in &spans {
                new_bytes.extend_from_slice(&all_bytes[s as usize..e as usize]);
                new_offsets.push(new_bytes.len() as u32);
            }
        }

        self.bytes = new_bytes;
        self.offsets = new_offsets;
        self.bytes.shrink_to_fit();
        self.offsets.shrink_to_fit();
    }

    fn estimated_heap_bytes(&self) -> usize {
        self.bytes.capacity()
            + self.offsets.capacity() * std::mem::size_of::<u32>()
            + self.staging_bytes.capacity()
            + self.staging_offsets.capacity() * std::mem::size_of::<u32>()
    }
}

fn normalize_bytes<'a>(raw: &str, stack: &'a mut [u8; 256], heap: &'a mut Vec<u8>) -> &'a [u8] {
    let trimmed = raw
        .trim()
        .trim_start_matches('.')
        .trim_end_matches('.');
    let bytes = trimmed.as_bytes();
    if bytes.len() <= stack.len() {
        for (dst, &b) in stack.iter_mut().zip(bytes.iter()) {
            *dst = b.to_ascii_lowercase();
        }
        &stack[..bytes.len()]
    } else {
        heap.clear();
        heap.reserve(bytes.len());
        heap.extend(bytes.iter().map(|b| b.to_ascii_lowercase()));
        heap.as_slice()
    }
}

fn reverse_labels<'a>(norm: &[u8], stack: &'a mut [u8; 256], heap: &'a mut Vec<u8>) -> &'a [u8] {
    if norm.len() <= stack.len() {
        let mut len = 0usize;
        for label in norm.rsplit(|&b| b == b'.') {
            if label.is_empty() {
                continue;
            }
            if len > 0 {
                stack[len] = b'.';
                len += 1;
            }
            stack[len..len + label.len()].copy_from_slice(label);
            len += label.len();
        }
        &stack[..len]
    } else {
        heap.clear();
        heap.reserve(norm.len());
        for label in norm.rsplit(|&b| b == b'.') {
            if label.is_empty() {
                continue;
            }
            if !heap.is_empty() {
                heap.push(b'.');
            }
            heap.extend_from_slice(label);
        }
        heap.as_slice()
    }
}

#[derive(Default, Debug)]
pub struct DomainMatcher {
    suffix: FlatStringSet,
    exact: FlatStringSet,
    keywords: Vec<String>,
}

impl DomainMatcher {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> usize {
        self.suffix.len() + self.exact.len() + self.keywords.len()
    }

    pub fn is_empty(&self) -> bool {
        self.suffix.is_empty() && self.exact.is_empty() && self.keywords.is_empty()
    }

    /// Sort, deduplicate, prune redundant subdomains, and repack all domain tables into
    /// contiguous zero-slack arenas, then hint the allocator to release freed staging pages.
    pub fn compact(&mut self) {
        self.suffix.compact(true);
        self.exact.compact(false);
        self.keywords.shrink_to_fit();
        crate::release_unused_memory_to_os();
    }

    /// Estimated heap memory consumption (in bytes) across all internal arenas and buffers.
    pub fn estimated_heap_bytes(&self) -> usize {
        let kw_bytes: usize = self.keywords.capacity() * std::mem::size_of::<String>()
            + self.keywords.iter().map(|s| s.capacity()).sum::<usize>();
        self.suffix.estimated_heap_bytes() + self.exact.estimated_heap_bytes() + kw_bytes
    }

    pub fn add_suffix(&mut self, raw: &str) {
        let mut norm_stack = [0u8; 256];
        let mut norm_heap = Vec::new();
        let norm_bytes = normalize_bytes(raw, &mut norm_stack, &mut norm_heap);
        if norm_bytes.is_empty() {
            return;
        }
        let mut rev_stack = [0u8; 256];
        let mut rev_heap = Vec::new();
        let rev = reverse_labels(norm_bytes, &mut rev_stack, &mut rev_heap);
        self.suffix.insert_bytes(rev);
    }

    pub fn add_exact(&mut self, raw: &str) {
        let mut norm_stack = [0u8; 256];
        let mut norm_heap = Vec::new();
        let norm_bytes = normalize_bytes(raw, &mut norm_stack, &mut norm_heap);
        self.exact.insert_bytes(norm_bytes);
    }

    pub fn add_keyword(&mut self, raw: &str) {
        let kw = raw.trim().to_ascii_lowercase();
        if !kw.is_empty() && !self.keywords.iter().any(|k| k == &kw) {
            self.keywords.push(kw);
        }
    }

    /// Parse a single rule line (returns true if it was parsed as a domain rule).
    pub fn add_rule_line(&mut self, raw_line: &str) -> bool {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with('!') || line.starts_with('[') {
            return false;
        }
        // Ignore AdBlock cosmetic/element-hiding rules BEFORE stripping `#` comments
        // (e.g. `github.com##.ad-banner`, `google.com#@#.ad` must NEVER turn into blocking `github.com`!)
        if line.contains("##") || line.contains("#@#") || line.contains("#?#") || line.contains("#$#") {
            return false;
        }
        // Strip inline comments only when preceded by whitespace
        let line = strip_inline_comment(line);
        if line.is_empty() {
            return false;
        }

        // Ignore GFWList exception rules (@@...) and regex (/.../)
        if line.starts_with("@@") || (line.starts_with('/') && line.ends_with('/')) {
            return false;
        }

        if let Some(d) = line.strip_prefix("full:") {
            self.add_exact(d);
            return true;
        }
        if let Some(d) = line.strip_prefix("domain:") {
            self.add_suffix(d);
            return true;
        }
        if let Some(kw) = line.strip_prefix("keyword:") {
            self.add_keyword(kw);
            return true;
        }
        if line.starts_with("regexp:") || line.starts_with("ip-cidr:") || line.starts_with("ip6-cidr:") {
            return false;
        }

        // dnsmasq-china-list format: server=/baidu.com/114.114.114.114 or address=/ads.com/0.0.0.0
        if let Some(rest) = line
            .strip_prefix("server=/")
            .or_else(|| line.strip_prefix("address=/"))
            .or_else(|| line.strip_prefix("local=/"))
        {
            if let Some(dom) = rest.split('/').next() {
                if is_domain_like(dom) {
                    self.add_suffix(dom);
                    return true;
                }
            }
            return false;
        }

        // AdBlock / GFWList format: ||example.com^ or ||example.com
        if let Some(rest) = line.strip_prefix("||") {
            // Skip AdBlock rules with conditional or negation modifiers (e.g. $badfilter,
            // $domain=..., $third-party, $script) so exception/scoped rules never block a domain globally.
            if let Some((_, opts)) = rest.split_once('$') {
                let all_unconditional = opts.split(',').all(|opt| {
                    let o = opt.trim();
                    o.is_empty()
                        || o.eq_ignore_ascii_case("important")
                        || o.eq_ignore_ascii_case("all")
                });
                if !all_unconditional {
                    return false;
                }
            }
            let dom = rest
                .split(['^', '/', '$', ':'])
                .next()
                .unwrap_or("");
            if is_domain_like(dom) {
                self.add_suffix(dom);
                return true;
            }
            return false;
        }

        // GFWList |https://example.com/... or |http://example.com/...
        if let Some(rest) = line.strip_prefix('|') {
            let after_scheme = rest
                .strip_prefix("https://")
                .or_else(|| rest.strip_prefix("http://"))
                .unwrap_or(rest);
            let dom = after_scheme.split('/').next().unwrap_or("");
            let dom = dom.split(':').next().unwrap_or(dom);
            if is_domain_like(dom) {
                self.add_suffix(dom);
                return true;
            }
            return false;
        }

        // Hosts file format: 0.0.0.0 ads.example.com [ads2.example.com ...]
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() >= 2
            && matches!(parts[0], "0.0.0.0" | "127.0.0.1" | "::" | "::1")
        {
            let mut added = false;
            for &host in &parts[1..] {
                if is_domain_like(host) {
                    self.add_suffix(host);
                    added = true;
                }
            }
            return added;
        }

        // Plain domain or `.example.com` (skip pure IP / CIDR lines)
        let candidate = line.trim_start_matches('.').split('/').next().unwrap_or("");
        if candidate.parse::<std::net::IpAddr>().is_ok() {
            return false;
        }
        if is_domain_like(candidate) {
            self.add_suffix(candidate);
            return true;
        }
        false
    }

    /// Load rules from a text file (also automatically decodes Base64 GFWList if detected).
    pub fn load_file<P: AsRef<Path>>(&mut self, path: P) -> usize {
        let Ok(raw) = fs::read_to_string(path.as_ref()) else {
            return 0;
        };
        self.load_text(&raw)
    }

    pub fn load_text(&mut self, raw: &str) -> usize {
        let before = self.len();
        let decoded = maybe_decode_base64_gfwlist(raw);
        let text = decoded.as_deref().unwrap_or(raw);
        for line in text.lines() {
            self.add_rule_line(line);
        }
        self.compact();
        self.len().saturating_sub(before)
    }

    pub fn matches(&self, domain: &str) -> bool {
        if self.is_empty() {
            return false;
        }
        let mut norm_stack = [0u8; 256];
        let mut norm_heap = Vec::new();
        let norm_bytes = normalize_bytes(domain, &mut norm_stack, &mut norm_heap);
        if norm_bytes.is_empty() {
            return false;
        }
        if self.exact.contains(norm_bytes) {
            return true;
        }
        if !self.suffix.is_empty() {
            let mut rev_stack = [0u8; 256];
            let mut rev_heap = Vec::new();
            let rev = reverse_labels(norm_bytes, &mut rev_stack, &mut rev_heap);
            if self.suffix.matches_reversed_prefix(rev) {
                return true;
            }
        }
        if !self.keywords.is_empty() {
            if let Ok(norm_str) = std::str::from_utf8(norm_bytes) {
                for kw in &self.keywords {
                    if norm_str.contains(kw.as_str()) {
                        return true;
                    }
                }
            }
        }
        false
    }
}

pub fn normalize_domain(raw: &str) -> String {
    raw.trim()
        .trim_start_matches('.')
        .trim_end_matches('.')
        .to_ascii_lowercase()
}

fn is_domain_like(s: &str) -> bool {
    let s = s.trim().trim_start_matches('.').trim_end_matches('.');
    if s.is_empty() || s.len() > 253 || !s.contains('.') {
        return false;
    }
    if s.parse::<std::net::IpAddr>().is_ok() {
        return false;
    }
    s.bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-' || b == b'_')
}

fn strip_inline_comment(line: &str) -> &str {
    let bytes = line.as_bytes();
    for i in 0..bytes.len() {
        if bytes[i] == b'#' && (i == 0 || bytes[i - 1].is_ascii_whitespace()) {
            return line[..i].trim();
        }
    }
    line.trim()
}

/// Detect and decode pure Base64 GFWList payloads (`[AutoProxy ...]` when decoded).
fn maybe_decode_base64_gfwlist(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.contains('.') || trimmed.contains(':') || trimmed.contains(' ') {
        return None;
    }
    let compact: Vec<u8> = trimmed
        .bytes()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    if compact.len() < 16 || !compact.len().is_multiple_of(4) {
        return None;
    }
    let decoded = base64_decode(&compact)?;
    let text = String::from_utf8(decoded).ok()?;
    if text.contains("[AutoProxy") || text.contains("||") {
        Some(text)
    } else {
        None
    }
}

fn base64_decode(input: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(input.len() * 3 / 4);
    let mut i = 0;
    while i < input.len() {
        let is_last = i + 4 == input.len();
        let a = b64_val(input[i])?;
        let b = b64_val(input[i + 1])?;
        let pad2 = input[i + 2] == b'=';
        let pad3 = input[i + 3] == b'=';
        if (pad2 || pad3) && !is_last {
            return None;
        }
        if pad2 && !pad3 {
            return None;
        }
        let c = if pad2 { 0 } else { b64_val(input[i + 2])? };
        let d = if pad3 { 0 } else { b64_val(input[i + 3])? };
        let triple = ((a as u32) << 18) | ((b as u32) << 12) | ((c as u32) << 6) | (d as u32);
        out.push(((triple >> 16) & 0xff) as u8);
        if !pad2 {
            out.push(((triple >> 8) & 0xff) as u8);
        }
        if !pad3 {
            out.push((triple & 0xff) as u8);
        }
        i += 4;
    }
    Some(out)
}

fn b64_val(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fmt::Write;

    #[test]
    fn test_350k_domains_compact_heap_and_accuracy() {
        const TOTAL: usize = 350_000;
        let tlds = ["com", "cn", "net", "org", "io", "dev", "app"];
        let mut raw = String::with_capacity(TOTAL * 22);
        for i in 0..TOTAL {
            let tld = tlds[i % tlds.len()];
            let _ = writeln!(raw, "d{i}.s{}.{}", i % 97, tld);
        }

        let mut matcher = DomainMatcher::new();
        let added = matcher.load_text(&raw);
        assert_eq!(added, TOTAL);
        assert_eq!(matcher.len(), TOTAL);

        let heap = matcher.estimated_heap_bytes();
        eprintln!(
            "350k domains estimated_heap_bytes = {heap} ({:.2} MiB)",
            heap as f64 / (1024.0 * 1024.0)
        );
        assert!(
            heap <= 12 * 1024 * 1024,
            "350k domains heap {heap} bytes exceeds 12 MiB limit"
        );

        // Exact & subdomain suffix hits across spread indices
        for idx in [0usize, 1, 42, 12_345, 175_000, 349_999] {
            let tld = tlds[idx % tlds.len()];
            let root = format!("d{idx}.s{}.{tld}", idx % 97);
            let sub = format!("API.V2.{root}.");
            assert!(matcher.matches(&root), "expected root match for {root}");
            assert!(matcher.matches(&sub), "expected subdomain match for {sub}");

            // Non-suffix near misses must NOT match
            let prefixed = format!("xd{idx}.s{}.{tld}", idx % 97);
            let suffixed = format!("{root}.evil.com");
            assert!(!matcher.matches(&prefixed), "false positive for {prefixed}");
            assert!(!matcher.matches(&suffixed), "false positive for {suffixed}");
        }
        assert!(!matcher.matches("unlisted.example.org"));
        assert!(!matcher.matches("com"));
    }

    #[test]
    fn test_uncompacted_adhoc_and_incremental_compact() {
        let mut m = DomainMatcher::new();
        m.add_suffix("Google.COM.");
        m.add_suffix(".google.com"); // duplicate
        m.add_exact("exact.only.dev");
        m.add_exact("EXACT.ONLY.DEV"); // duplicate
        m.add_keyword("Tracker");
        m.add_keyword("tracker"); // duplicate

        assert_eq!(m.len(), 3);
        assert!(m.matches("google.com"));
        assert!(m.matches("mail.google.com"));
        assert!(!m.matches("notgoogle.com"));
        assert!(!m.matches("google.com.evil.net"));
        assert!(m.matches("exact.only.dev"));
        assert!(!m.matches("sub.exact.only.dev"));
        assert!(m.matches("my-tracker-host.net"));

        m.compact();
        assert_eq!(m.len(), 3);
        assert!(m.matches("mail.google.com"));
        assert!(m.matches("exact.only.dev"));
        assert!(!m.matches("sub.exact.only.dev"));
        assert!(m.matches("my-tracker-host.net"));

        // Add more entries after compact (including duplicate of compacted entry)
        m.add_suffix("google.com");
        m.add_suffix("github.com");
        assert_eq!(m.len(), 4);
        assert!(m.matches("api.github.com"));

        m.compact();
        assert_eq!(m.len(), 4);
        assert!(m.matches("api.github.com"));
        assert!(m.matches("mail.google.com"));
    }

    #[test]
    fn test_openwrt_parser_edge_cases() {
        let mut m = DomainMatcher::new();
        assert!(m.add_rule_line("local=/lan.baidu.com/"));
        assert!(m.add_rule_line("server=/qq.com/223.5.5.5 # inline comment"));
        assert!(m.add_rule_line("address=/ad.doubleclick.net/0.0.0.0"));
        assert!(m.add_rule_line("0.0.0.0 ad1.example.com ad2.example.com # multi-host"));
        assert!(!m.add_rule_line("github.com##.ad-banner"));
        assert!(!m.add_rule_line("google.com#@#.ad"));
        assert!(!m.add_rule_line("example.com#?#.ad"));
        assert!(!m.add_rule_line("example.com#$#hide"));
        assert!(m.add_rule_line("keyword:analytics"));
        assert!(m.add_rule_line("keyword:ANALYTICS"));

        m.compact();
        assert!(m.matches("a.lan.baidu.com"));
        assert!(m.matches("im.qq.com"));
        assert!(m.matches("x.ad.doubleclick.net"));
        assert!(m.matches("sub.ad1.example.com"));
        assert!(m.matches("sub.ad2.example.com"));
        assert!(!m.matches("github.com"));
        assert!(!m.matches("google.com"));
        assert!(m.matches("foo.analytics.example.net"));
        // 5 suffix + 1 deduped keyword = 6
        assert_eq!(m.len(), 6);

        // Strict base64 padding validation: mid-stream '=' must be rejected
        assert!(base64_decode(b"YW==YWJj").is_none());
        assert!(base64_decode(b"YW=a").is_none());
        // Valid base64 GFWList payload: "[AutoProxy 0.2.9]\n||blocked.example.org\n"
        let b64 = "W0F1dG9Qcm94eSAwLjIuOV0KfHxibG9ja2VkLmV4YW1wbGUub3JnCg==";
        let mut gfw = DomainMatcher::new();
        assert_eq!(gfw.load_text(b64), 1);
        assert!(gfw.matches("sub.blocked.example.org"));

        // >256-byte input must safely fall back to heap without panic
        let long_domain = format!("{}.qq.com", "a".repeat(260));
        assert!(m.matches(&long_domain));
    }

    #[test]
    fn test_subdomain_pruning_preserves_matching_and_excludes_exact() {
        let mut m = DomainMatcher::new();
        m.add_suffix("example.com");
        m.add_suffix("a.example.com");
        m.add_suffix("b.a.example.com");
        m.add_suffix("example2.com");
        m.compact();

        assert_eq!(m.len(), 2, "expected redundant subdomains pruned to 2 entries");
        assert!(m.matches("example.com"));
        assert!(m.matches("a.example.com"));
        assert!(m.matches("b.a.example.com"));
        assert!(m.matches("c.b.a.example.com"));
        assert!(m.matches("example2.com"));
        assert!(m.matches("sub.example2.com"));
        assert!(!m.matches("notexample.com"));
        assert!(!m.matches("example.com.evil.org"));

        // Hyphenated sibling (`'-'` < `'.'`) MUST NOT prevent pruning children of `example.com`
        let mut m2 = DomainMatcher::new();
        m2.add_suffix("example.com");
        m2.add_suffix("example-cdn.com");
        m2.add_suffix("sub.example-cdn.com");
        m2.add_suffix("a.example.com");
        m2.add_suffix("deep.a.example.com");
        m2.compact();

        assert_eq!(m2.len(), 2, "expected only example.com and example-cdn.com kept");
        assert!(m2.matches("example.com"));
        assert!(m2.matches("deep.a.example.com"));
        assert!(m2.matches("example-cdn.com"));
        assert!(m2.matches("sub.example-cdn.com"));
        assert!(!m2.matches("other-example.com"));

        // Incremental compact: adding parent later must prune previously compacted child
        let mut inc = DomainMatcher::new();
        inc.add_suffix("a.example.com");
        inc.compact();
        assert_eq!(inc.len(), 1);
        inc.add_suffix("example.com");
        inc.compact();
        assert_eq!(inc.len(), 1);
        assert!(inc.matches("example.com"));
        assert!(inc.matches("a.example.com"));
        assert!(inc.matches("z.example.com"));

        // Exact table MUST NOT prune subdomains (exact matching is distinct from suffix)
        let mut ex = DomainMatcher::new();
        ex.add_exact("example.com");
        ex.add_exact("a.example.com");
        ex.compact();
        assert_eq!(ex.len(), 2);
        assert!(ex.matches("example.com"));
        assert!(ex.matches("a.example.com"));
        assert!(!ex.matches("b.example.com"));
    }
}
