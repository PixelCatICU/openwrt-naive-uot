use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ProxyMode {
    #[default]
    Tun,
    Tproxy,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RoutingMode {
    #[default]
    BypassCn,
    ProxyForeign,
    Global,
    BypassCnIp,
    Custom,
    Direct,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DnsMode {
    #[default]
    Realip,
    Fakeip,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum LanAclDefault {
    #[default]
    Default,
    WhitelistOnly,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum LanDevicePolicy {
    Direct,
    Global,
    BypassCn,
    ProxyForeign,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LanAclEntry {
    pub ip: String,
    #[serde(default)]
    pub mac: String,
    pub policy: LanDevicePolicy,
    #[serde(default)]
    pub remark: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LanAclConfig {
    #[serde(default)]
    pub default_policy: LanAclDefault,
    #[serde(default)]
    pub rules: Vec<LanAclEntry>,
}

impl Default for LanAclConfig {
    fn default() -> Self {
        Self {
            default_policy: LanAclDefault::Default,
            rules: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TunConfig {
    #[serde(default = "default_tun_name")]
    pub name: String,
    #[serde(default = "default_tun_mtu")]
    pub mtu: usize,
    #[serde(default = "default_tun_ipv4")]
    pub ipv4: String,
    #[serde(default = "default_tun_ipv6")]
    pub ipv6: String,
}

impl Default for TunConfig {
    fn default() -> Self {
        Self {
            name: default_tun_name(),
            mtu: default_tun_mtu(),
            ipv4: default_tun_ipv4(),
            ipv6: default_tun_ipv6(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TproxyConfig {
    #[serde(default = "default_tproxy_v4")]
    pub listen_v4: String,
    #[serde(default = "default_tproxy_v6")]
    pub listen_v6: String,
}

impl Default for TproxyConfig {
    fn default() -> Self {
        Self {
            listen_v4: default_tproxy_v4(),
            listen_v6: default_tproxy_v6(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MixedConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_mixed_listen")]
    pub listen: String,
}

impl Default for MixedConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            listen: default_mixed_listen(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpstreamConfig {
    #[serde(default = "default_primary_socks")]
    pub primary_socks: String,
    #[serde(default)]
    pub backup_socks: Option<String>,
    #[serde(default)]
    pub failover_enabled: bool,
    #[serde(default = "default_probe_interval")]
    pub probe_interval_secs: u64,
    #[serde(default = "default_fail_threshold")]
    pub fail_threshold: u32,
    #[serde(default = "default_recover_threshold")]
    pub recover_threshold: u32,
    #[serde(default = "default_probe_host")]
    pub probe_host: String,
    #[serde(default = "default_probe_port")]
    pub probe_port: u16,
    #[serde(default)]
    pub server_ips: Vec<String>,
    #[serde(default)]
    pub server_domains: Vec<String>,
}

impl Default for UpstreamConfig {
    fn default() -> Self {
        Self {
            primary_socks: default_primary_socks(),
            backup_socks: None,
            failover_enabled: false,
            probe_interval_secs: default_probe_interval(),
            fail_threshold: default_fail_threshold(),
            recover_threshold: default_recover_threshold(),
            probe_host: default_probe_host(),
            probe_port: default_probe_port(),
            server_ips: Vec::new(),
            server_domains: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DnsConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_dns_listen")]
    pub listen: String,
    #[serde(default)]
    pub mode: DnsMode,
    #[serde(default = "default_fakeip_v4")]
    pub fakeip_v4: String,
    #[serde(default = "default_fakeip_v6")]
    pub fakeip_v6: String,
    #[serde(default = "default_cn_dns")]
    pub cn_servers: Vec<String>,
    #[serde(default = "default_remote_dns")]
    pub remote_servers: Vec<String>,
    #[serde(default)]
    pub filter_proxy_aaaa: bool,
    #[serde(default = "default_true")]
    pub adblock_enabled: bool,
    #[serde(default = "default_dns_cache")]
    pub cache_size: usize,
}

impl Default for DnsConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            listen: default_dns_listen(),
            mode: DnsMode::Realip,
            fakeip_v4: default_fakeip_v4(),
            fakeip_v6: default_fakeip_v6(),
            cn_servers: default_cn_dns(),
            remote_servers: default_remote_dns(),
            filter_proxy_aaaa: false,
            adblock_enabled: true,
            cache_size: default_dns_cache(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RulesConfig {
    #[serde(default = "default_rules_dir")]
    pub dir: String,
    #[serde(default = "default_true")]
    pub enable_chinalist: bool,
    #[serde(default = "default_true")]
    pub enable_chnroute: bool,
    #[serde(default = "default_true")]
    pub enable_gfwlist: bool,
    #[serde(default = "default_true")]
    pub enable_adblock: bool,
    #[serde(default = "default_true")]
    pub enable_remote_whitelist: bool,
    #[serde(default = "default_true")]
    pub enable_remote_blacklist: bool,
    #[serde(default = "default_true")]
    pub enable_remote_blocklist: bool,
}

impl Default for RulesConfig {
    fn default() -> Self {
        Self {
            dir: default_rules_dir(),
            enable_chinalist: true,
            enable_chnroute: true,
            enable_gfwlist: true,
            enable_adblock: true,
            enable_remote_whitelist: true,
            enable_remote_blacklist: true,
            enable_remote_blocklist: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApiConfig {
    #[serde(default = "default_api_listen")]
    pub listen: String,
}

impl Default for ApiConfig {
    fn default() -> Self {
        Self {
            listen: default_api_listen(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RouterConfig {
    #[serde(default)]
    pub proxy_mode: ProxyMode,
    #[serde(default)]
    pub routing_mode: RoutingMode,
    #[serde(default = "default_true")]
    pub ipv6: bool,
    #[serde(default = "default_true")]
    pub udp_enabled: bool,
    #[serde(default = "default_uot_version")]
    pub uot_version: u8,
    #[serde(default = "default_true")]
    pub block_quic_udp443: bool,
    #[serde(default = "default_so_mark")]
    pub so_mark: u32,
    #[serde(default)]
    pub low_mem_mode: bool,
    #[serde(default)]
    pub worker_threads: usize,
    #[serde(default)]
    pub tun: TunConfig,
    #[serde(default)]
    pub tproxy: TproxyConfig,
    #[serde(default)]
    pub mixed: MixedConfig,
    #[serde(default)]
    pub upstream: UpstreamConfig,
    #[serde(default)]
    pub dns: DnsConfig,
    #[serde(default)]
    pub rules: RulesConfig,
    #[serde(default)]
    pub lan_acl: LanAclConfig,
    #[serde(default)]
    pub api: ApiConfig,
}

impl Default for RouterConfig {
    fn default() -> Self {
        Self {
            proxy_mode: ProxyMode::Tun,
            routing_mode: RoutingMode::BypassCn,
            ipv6: true,
            udp_enabled: true,
            uot_version: 2,
            block_quic_udp443: true,
            so_mark: default_so_mark(),
            low_mem_mode: false,
            worker_threads: 0,
            tun: TunConfig::default(),
            tproxy: TproxyConfig::default(),
            mixed: MixedConfig::default(),
            upstream: UpstreamConfig::default(),
            dns: DnsConfig::default(),
            rules: RulesConfig::default(),
            lan_acl: LanAclConfig::default(),
            api: ApiConfig::default(),
        }
    }
}

impl RouterConfig {
    pub fn load_from_file<P: AsRef<Path>>(path: P) -> Result<Self, String> {
        let content = fs::read_to_string(path.as_ref())
            .map_err(|e| format!("failed to read config {}: {e}", path.as_ref().display()))?;
        let cfg: Self = serde_json::from_str(&content)
            .map_err(|e| format!("failed to parse config JSON: {e}"))?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.uot_version > 2 {
            return Err(format!("invalid uot_version: {} (expected 0, 1, or 2)", self.uot_version));
        }
        if self.tun.mtu < 576 || self.tun.mtu > 9000 {
            return Err(format!("invalid tun.mtu: {} (expected 576..=9000)", self.tun.mtu));
        }
        if self.tun.name.is_empty()
            || self.tun.name.len() >= 16
            || self
                .tun
                .name
                .bytes()
                .any(|b| b == 0 || b == b'/' || b == b':' || b.is_ascii_control() || b.is_ascii_whitespace())
        {
            return Err(format!("invalid tun.name: {:?}", self.tun.name));
        }
        let primary = self.upstream.primary_socks.trim();
        if primary.is_empty() || primary.bytes().any(|b| b.is_ascii_control() || b.is_ascii_whitespace()) {
            return Err("upstream.primary_socks must be a valid host:port".to_string());
        }
        if let Some(ref backup) = self.upstream.backup_socks {
            let b = backup.trim();
            if !b.is_empty() && b.bytes().any(|c| c.is_ascii_control() || c.is_ascii_whitespace()) {
                return Err("upstream.backup_socks must be a valid host:port".to_string());
            }
        }
        if self.upstream.probe_host.trim().is_empty()
            || self.upstream.probe_host.bytes().any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
        {
            return Err(format!("invalid upstream.probe_host: {:?}", self.upstream.probe_host));
        }
        if self.upstream.probe_port == 0 {
            return Err("invalid upstream.probe_port: 0 (expected 1..=65535)".to_string());
        }
        if self.proxy_mode == ProxyMode::Tproxy {
            match self.tproxy.listen_v4.parse::<std::net::SocketAddr>() {
                Ok(std::net::SocketAddr::V4(_)) => {}
                _ => return Err(format!("invalid tproxy.listen_v4: {}", self.tproxy.listen_v4)),
            }
            if self.ipv6 && !self.tproxy.listen_v6.trim().is_empty() {
                match self.tproxy.listen_v6.parse::<std::net::SocketAddr>() {
                    Ok(std::net::SocketAddr::V6(_)) => {}
                    _ => return Err(format!("invalid tproxy.listen_v6: {}", self.tproxy.listen_v6)),
                }
            }
        }
        if self.mixed.enabled && self.mixed.listen.parse::<std::net::SocketAddr>().is_err() {
            return Err(format!("invalid mixed.listen: {}", self.mixed.listen));
        }
        if self.dns.enabled && self.dns.listen.parse::<std::net::SocketAddr>().is_err() {
            return Err(format!("invalid dns.listen: {}", self.dns.listen));
        }
        if !self.api.listen.is_empty() && self.api.listen.parse::<std::net::SocketAddr>().is_err() {
            return Err(format!("invalid api.listen: {}", self.api.listen));
        }
        Ok(())
    }

    pub fn effective_worker_threads(&self) -> usize {
        if self.low_mem_mode {
            return 1;
        }
        if self.worker_threads > 0 {
            return self.worker_threads.clamp(1, 8);
        }
        let cpus = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(2);
        cpus.clamp(1, 4)
    }
}

fn default_true() -> bool {
    true
}
fn default_tun_name() -> String {
    "naive0".to_string()
}
fn default_tun_mtu() -> usize {
    1500
}
fn default_tun_ipv4() -> String {
    "172.19.0.1/30".to_string()
}
fn default_tun_ipv6() -> String {
    "fdfe:dcba:9876::1/126".to_string()
}
fn default_tproxy_v4() -> String {
    "0.0.0.0:1082".to_string()
}
fn default_tproxy_v6() -> String {
    "[::]:1082".to_string()
}
fn default_mixed_listen() -> String {
    "0.0.0.0:1088".to_string()
}
fn default_primary_socks() -> String {
    "127.0.0.1:1080".to_string()
}
fn default_probe_interval() -> u64 {
    30
}
fn default_fail_threshold() -> u32 {
    3
}
fn default_recover_threshold() -> u32 {
    2
}
fn default_probe_host() -> String {
    "www.gstatic.com".to_string()
}
fn default_probe_port() -> u16 {
    80
}
fn default_dns_listen() -> String {
    "127.0.0.1:5353".to_string()
}
fn default_fakeip_v4() -> String {
    "198.18.0.0/15".to_string()
}
fn default_fakeip_v6() -> String {
    "fc00::/18".to_string()
}
fn default_cn_dns() -> Vec<String> {
    vec!["223.5.5.5:53".to_string(), "119.29.29.29:53".to_string()]
}
fn default_remote_dns() -> Vec<String> {
    vec!["1.1.1.1:53".to_string(), "8.8.8.8:53".to_string()]
}
fn default_dns_cache() -> usize {
    4096
}
fn default_rules_dir() -> String {
    "/etc/naive-uot/rules".to_string()
}
fn default_api_listen() -> String {
    "127.0.0.1:19090".to_string()
}
fn default_uot_version() -> u8 {
    2
}
fn default_so_mark() -> u32 {
    0xff
}
