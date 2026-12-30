pub mod domain_trie;
pub mod ip_radix;

use crate::config::{LanAclDefault, LanDevicePolicy, RouterConfig, RoutingMode};
use crate::socks5::normalize_ip;
use domain_trie::DomainMatcher;
use ip_radix::{is_private_or_reserved, IpRadixSet};
use serde::Serialize;
use std::collections::HashMap;
use std::net::IpAddr;
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Action {
    Direct,
    Proxy,
    Block,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct RuleStats {
    pub chinalist_domains: usize,
    pub chnroute_v4: usize,
    pub chnroute_v6: usize,
    pub gfwlist_domains: usize,
    pub adblock_domains: usize,
    pub direct_domains: usize,
    pub direct_ips: usize,
    pub proxy_domains: usize,
    pub proxy_ips: usize,
    pub block_domains: usize,
    pub block_ips: usize,
    pub lan_acl_entries: usize,
}

pub struct RuleEngine {
    pub mode: RoutingMode,
    pub block_quic_udp443: bool,
    pub lan_default: LanAclDefault,
    lan_devices: HashMap<IpAddr, LanDevicePolicy>,
    lan_cidrs: Vec<(IpRadixSet, LanDevicePolicy)>,

    server_ips: IpRadixSet,
    server_domains: DomainMatcher,

    block_domains: DomainMatcher,
    block_ips: IpRadixSet,

    direct_domains: DomainMatcher,
    direct_ips: IpRadixSet,

    proxy_domains: DomainMatcher,
    proxy_ips: IpRadixSet,

    chinalist: DomainMatcher,
    chnroute: IpRadixSet,
    gfwlist: DomainMatcher,

    stats: RuleStats,
}

impl RuleEngine {
    pub fn build(cfg: &RouterConfig) -> Self {
        let mut engine = Self {
            mode: cfg.routing_mode,
            block_quic_udp443: cfg.block_quic_udp443,
            lan_default: cfg.lan_acl.default_policy,
            lan_devices: HashMap::new(),
            lan_cidrs: Vec::new(),
            server_ips: IpRadixSet::new(),
            server_domains: DomainMatcher::new(),
            block_domains: DomainMatcher::new(),
            block_ips: IpRadixSet::new(),
            direct_domains: DomainMatcher::new(),
            direct_ips: IpRadixSet::new(),
            proxy_domains: DomainMatcher::new(),
            proxy_ips: IpRadixSet::new(),
            chinalist: DomainMatcher::new(),
            chnroute: IpRadixSet::new(),
            gfwlist: DomainMatcher::new(),
            stats: RuleStats::default(),
        };

        // 1. Proxy server anti-loop list
        for ip in &cfg.upstream.server_ips {
            engine.server_ips.insert_cidr_str(ip);
        }
        for dom in &cfg.upstream.server_domains {
            engine.server_domains.add_exact(dom);
        }

        // 2. LAN ACL devices (supports both exact IP and CIDR subnets)
        let mut lan_cidr_count = 0usize;
        for entry in &cfg.lan_acl.rules {
            let raw = entry.ip.trim();
            if let Ok(ip) = raw.parse::<IpAddr>() {
                engine.lan_devices.insert(normalize_ip(ip), entry.policy);
            } else if raw.contains('/') {
                let mut set = IpRadixSet::new();
                if set.insert_cidr_str(raw) {
                    set.compact();
                    engine.lan_cidrs.push((set, entry.policy));
                    lan_cidr_count += 1;
                }
            }
        }

        // 3. Load rule files on-demand based on active RoutingMode (plus any per-device LAN ACL mode)
        let need_cn_rules = matches!(
            cfg.routing_mode,
            RoutingMode::BypassCn | RoutingMode::BypassCnIp
        ) || cfg
            .lan_acl
            .rules
            .iter()
            .any(|r| r.policy == LanDevicePolicy::BypassCn);

        let need_gfw_rules = matches!(cfg.routing_mode, RoutingMode::ProxyForeign)
            || cfg
                .lan_acl
                .rules
                .iter()
                .any(|r| r.policy == LanDevicePolicy::ProxyForeign);

        let dir = Path::new(&cfg.rules.dir);
        if need_cn_rules && cfg.rules.enable_chinalist {
            engine.chinalist.load_file(dir.join("chinalist.txt"));
        }
        if need_cn_rules && cfg.rules.enable_chnroute {
            engine.chnroute.load_file(dir.join("chnroute.txt"));
            engine.chnroute.load_file(dir.join("chnroute6.txt"));
        }
        if need_gfw_rules && cfg.rules.enable_gfwlist {
            engine.gfwlist.load_file(dir.join("gfwlist.txt"));
        }
        if cfg.rules.enable_adblock {
            engine.block_domains.load_file(dir.join("adblock.txt"));
        }
        engine.block_domains.compact();
        let adblock_count = engine.block_domains.len();

        // Mixed domain+IP custom and remote subscription files
        load_mixed_rule_file(dir.join("custom_block.txt"), &mut engine.block_domains, &mut engine.block_ips);
        if cfg.rules.enable_remote_blocklist {
            load_mixed_rule_file(dir.join("remote_blocklist.txt"), &mut engine.block_domains, &mut engine.block_ips);
        }

        load_mixed_rule_file(dir.join("custom_direct.txt"), &mut engine.direct_domains, &mut engine.direct_ips);
        if cfg.rules.enable_remote_whitelist {
            load_mixed_rule_file(dir.join("remote_whitelist.txt"), &mut engine.direct_domains, &mut engine.direct_ips);
        }

        load_mixed_rule_file(dir.join("custom_proxy.txt"), &mut engine.proxy_domains, &mut engine.proxy_ips);
        if cfg.rules.enable_remote_blacklist {
            load_mixed_rule_file(dir.join("remote_blacklist.txt"), &mut engine.proxy_domains, &mut engine.proxy_ips);
        }

        engine.server_domains.compact();
        engine.block_domains.compact();
        engine.direct_domains.compact();
        engine.proxy_domains.compact();
        engine.chinalist.compact();
        engine.gfwlist.compact();

        engine.server_ips.compact();
        engine.block_ips.compact();
        engine.direct_ips.compact();
        engine.proxy_ips.compact();
        engine.chnroute.compact();

        engine.stats = RuleStats {
            chinalist_domains: engine.chinalist.len(),
            chnroute_v4: engine.chnroute.v4_len(),
            chnroute_v6: engine.chnroute.v6_len(),
            gfwlist_domains: engine.gfwlist.len(),
            adblock_domains: adblock_count,
            direct_domains: engine.direct_domains.len(),
            direct_ips: engine.direct_ips.len(),
            proxy_domains: engine.proxy_domains.len(),
            proxy_ips: engine.proxy_ips.len(),
            block_domains: engine.block_domains.len(),
            block_ips: engine.block_ips.len(),
            lan_acl_entries: engine.lan_devices.len() + lan_cidr_count,
        };

        crate::release_unused_memory_to_os();
        engine
    }

    pub fn stats(&self) -> RuleStats {
        self.stats.clone()
    }

    /// Decide DNS routing for a domain query (before IP is known).
    pub fn decide_dns(&self, domain: &str) -> Action {
        self.decide_dns_with_block(domain, true)
    }

    /// Decide DNS routing with configurable blocklist enforcement (`allow_block = false`
    /// respects `dns.adblock_enabled = false` while preserving direct/proxy split-DNS).
    pub fn decide_dns_with_block(&self, domain: &str, allow_block: bool) -> Action {
        if self.server_domains.matches(domain) {
            return Action::Direct;
        }
        if allow_block && self.block_domains.matches(domain) {
            return Action::Block;
        }
        if self.direct_domains.matches(domain) {
            return Action::Direct;
        }
        if self.proxy_domains.matches(domain) {
            return Action::Proxy;
        }
        match self.mode {
            RoutingMode::Direct => Action::Direct,
            RoutingMode::Global => Action::Proxy,
            RoutingMode::BypassCn => {
                if self.chinalist.matches(domain) {
                    Action::Direct
                } else {
                    Action::Proxy
                }
            }
            RoutingMode::ProxyForeign => {
                if self.gfwlist.matches(domain) {
                    Action::Proxy
                } else {
                    Action::Direct
                }
            }
            RoutingMode::BypassCnIp => {
                // In IP-only mode, resolve via CN DNS first unless explicitly proxied;
                // if chinalist is loaded, still use it to avoid pollution for clearly foreign domains.
                if !self.chinalist.is_empty() && !self.chinalist.matches(domain) {
                    Action::Proxy
                } else {
                    Action::Direct
                }
            }
            RoutingMode::Custom => Action::Direct,
        }
    }

    /// Decide traffic routing for a TCP stream or UDP packet.
    /// Precedence:
    /// 1. Proxy server IP/domain (anti-loop) -> Direct
    /// 2. Private/LAN/Reserved IP (caller resolves FakeIP before calling!) -> Direct
    /// 3. Blocklists (custom block + remote block + adblock) -> Block
    /// 4. Whitelists (custom direct + remote whitelist) -> Direct
    /// 5. Blacklists (custom proxy + remote blacklist) -> Proxy
    /// 6. LAN Device ACL (direct / global / per-device mode / whitelist-only)
    /// 7. Active RoutingMode (bypass-cn / proxy-foreign / global / bypass-cn-ip / custom / direct)
    /// 8. Optional QUIC UDP 443 block on Proxy action
    pub fn decide(
        &self,
        src_ip: Option<IpAddr>,
        dst_domain: Option<&str>,
        dst_ip: Option<IpAddr>,
        is_udp: bool,
        dst_port: u16,
    ) -> Action {
        // 1. Proxy server anti-loop
        if let Some(d) = dst_domain {
            if self.server_domains.matches(d) {
                return Action::Direct;
            }
        }
        if let Some(ip) = dst_ip {
            if self.server_ips.contains(ip) {
                return Action::Direct;
            }
            // 2. Private / LAN / Reserved
            if is_private_or_reserved(ip) {
                return Action::Direct;
            }
        }

        // 3. Blocklists
        if let Some(d) = dst_domain {
            if self.block_domains.matches(d) {
                return Action::Block;
            }
        }
        if let Some(ip) = dst_ip {
            if self.block_ips.contains(ip) {
                return Action::Block;
            }
        }

        // 4. Explicit Direct Whitelist
        if let Some(d) = dst_domain {
            if self.direct_domains.matches(d) {
                return Action::Direct;
            }
        }
        if let Some(ip) = dst_ip {
            if self.direct_ips.contains(ip) {
                return Action::Direct;
            }
        }

        // 5. LAN Device ACL Direct / WhitelistOnly bypass (takes precedence over proxy blacklists!)
        let lan_policy = src_ip.map(|sip| self.lookup_lan_policy(sip));
        match lan_policy {
            Some(Some(LanDevicePolicy::Direct)) => return Action::Direct,
            Some(None) if self.lan_default == LanAclDefault::WhitelistOnly => return Action::Direct,
            _ => {}
        }

        // 6. Explicit Proxy Blacklist
        let mut action: Option<Action> = None;
        if let Some(d) = dst_domain {
            if self.proxy_domains.matches(d) {
                action = Some(Action::Proxy);
            }
        }
        if action.is_none() {
            if let Some(ip) = dst_ip {
                if self.proxy_ips.contains(ip) {
                    action = Some(Action::Proxy);
                }
            }
        }

        // 7. LAN Device ACL Global / per-device mode & Active Routing Mode
        if action.is_none() {
            let effective_mode = match lan_policy {
                Some(Some(LanDevicePolicy::Global)) => {
                    action = Some(Action::Proxy);
                    self.mode
                }
                Some(Some(LanDevicePolicy::BypassCn)) => RoutingMode::BypassCn,
                Some(Some(LanDevicePolicy::ProxyForeign)) => RoutingMode::ProxyForeign,
                _ => self.mode,
            };

            if action.is_none() {
                action = Some(self.decide_by_mode(effective_mode, dst_domain, dst_ip));
            }
        }

        let final_action = action.unwrap_or(Action::Direct);
        // 8. QUIC (UDP 443) drop on proxied traffic to avoid QUIC-over-TCP congestion meltdown
        if final_action == Action::Proxy && is_udp && dst_port == 443 && self.block_quic_udp443 {
            return Action::Block;
        }
        final_action
    }

    fn lookup_lan_policy(&self, src_ip: IpAddr) -> Option<LanDevicePolicy> {
        let norm = normalize_ip(src_ip);
        if let Some(&policy) = self.lan_devices.get(&norm) {
            return Some(policy);
        }
        for (cidr, policy) in &self.lan_cidrs {
            if cidr.contains(norm) {
                return Some(*policy);
            }
        }
        None
    }

    fn decide_by_mode(
        &self,
        mode: RoutingMode,
        dst_domain: Option<&str>,
        dst_ip: Option<IpAddr>,
    ) -> Action {
        match mode {
            RoutingMode::Direct => Action::Direct,
            RoutingMode::Global => Action::Proxy,
            RoutingMode::BypassCn => {
                if let Some(d) = dst_domain {
                    if self.chinalist.matches(d) {
                        return Action::Direct;
                    }
                }
                if let Some(ip) = dst_ip {
                    if self.chnroute.contains(ip) {
                        return Action::Direct;
                    }
                }
                Action::Proxy
            }
            RoutingMode::ProxyForeign => {
                if let Some(d) = dst_domain {
                    if self.gfwlist.matches(d) {
                        return Action::Proxy;
                    }
                }
                Action::Direct
            }
            RoutingMode::BypassCnIp => {
                if let Some(ip) = dst_ip {
                    if self.chnroute.contains(ip) {
                        return Action::Direct;
                    }
                    return Action::Proxy;
                }
                // Domain without IP (e.g. SOCKS5/FakeIP): fall back to chinalist if present
                if let Some(d) = dst_domain {
                    if self.chinalist.matches(d) {
                        return Action::Direct;
                    }
                }
                Action::Proxy
            }
            RoutingMode::Custom => Action::Direct,
        }
    }
}

fn load_mixed_rule_file<P: AsRef<Path>>(
    path: P,
    domains: &mut DomainMatcher,
    ips: &mut IpRadixSet,
) {
    let Ok(raw) = std::fs::read_to_string(path.as_ref()) else {
        return;
    };
    for line in raw.lines() {
        let l = line.trim();
        if l.is_empty() || l.starts_with('#') {
            continue;
        }
        if !ips.insert_cidr_str(l) {
            domains.add_rule_line(l);
        }
    }
}
