use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParsedNode {
    pub remark: String,
    pub protocol: String, // "https" or "quic"
    pub server: String,
    pub port: u16,
    pub username: String,
    pub password: String,
    pub padding: bool,
    pub uot_version: u8,
    pub insecure_concurrency: u16,
    pub extra_headers: String,
    pub host_resolver_ip: String,
}

pub fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn strip_scheme_ci<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    if s.len() >= prefix.len() && s[..prefix.len()].eq_ignore_ascii_case(prefix) {
        Some(&s[prefix.len()..])
    } else {
        None
    }
}

fn has_supported_scheme(s: &str) -> bool {
    strip_scheme_ci(s, "naive+https://").is_some()
        || strip_scheme_ci(s, "naive+quic://").is_some()
        || strip_scheme_ci(s, "https://").is_some()
        || strip_scheme_ci(s, "quic://").is_some()
}

/// Parse one `naive+https://` or `naive+quic://` (or `https://`/`quic://`) URI.
pub fn parse_naive_uri(raw: &str) -> Result<ParsedNode, String> {
    let s = raw.trim();
    if s.is_empty() {
        return Err("empty URI".to_string());
    }

    let (protocol, rest) = if let Some(r) = strip_scheme_ci(s, "naive+https://") {
        ("https".to_string(), r)
    } else if let Some(r) = strip_scheme_ci(s, "naive+quic://") {
        ("quic".to_string(), r)
    } else if let Some(r) = strip_scheme_ci(s, "https://") {
        ("https".to_string(), r)
    } else if let Some(r) = strip_scheme_ci(s, "quic://") {
        ("quic".to_string(), r)
    } else {
        return Err(format!("unsupported scheme in URI: {s}"));
    };

    // Split fragment (#remark)
    let (before_frag, remark) = match rest.split_once('#') {
        Some((a, b)) => (a, percent_decode(b).trim().to_string()),
        None => (rest, String::new()),
    };

    // Split query (?padding=1&uot=2...)
    let (authority_and_path, query) = match before_frag.split_once('?') {
        Some((a, b)) => (a, b),
        None => (before_frag, ""),
    };

    // Strip any trailing path
    let authority = authority_and_path.split('/').next().unwrap_or(authority_and_path);

    // Split userinfo@hostport (split from the right in case password contains literal '@')
    let (userinfo, hostport) = match authority.rsplit_once('@') {
        Some((u, h)) => (u, h),
        None => ("", authority),
    };

    let (username, password) = if userinfo.is_empty() {
        (String::new(), String::new())
    } else {
        match userinfo.split_once(':') {
            Some((u, p)) => (percent_decode(u), percent_decode(p)),
            None => (percent_decode(userinfo), String::new()),
        }
    };

    let (server, port) = parse_host_port(hostport, 443)?;

    let mut padding = true;
    let mut uot_version = 2u8;
    let mut insecure_concurrency = 1u16;
    let mut extra_headers = String::new();
    let mut host_resolver_ip = String::new();

    for pair in query.split('&').filter(|p| !p.is_empty()) {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        let val = percent_decode(v);
        match k.to_ascii_lowercase().as_str() {
            "padding" => {
                padding = matches!(val.to_ascii_lowercase().as_str(), "1" | "true" | "yes" | "on");
            }
            "uot" | "udp_over_tcp" => {
                if let Ok(n) = val.parse::<u8>() {
                    if n <= 2 {
                        uot_version = n;
                    }
                } else if val.eq_ignore_ascii_case("false")
                    || val.eq_ignore_ascii_case("off")
                    || val.eq_ignore_ascii_case("no")
                {
                    uot_version = 0;
                }
            }
            "insecure-concurrency" | "concurrency" => {
                if let Ok(n) = val.parse::<u16>() {
                    insecure_concurrency = n.clamp(1, 8);
                }
            }
            "extra-headers" => {
                extra_headers = val;
            }
            "ip" | "host-ip" => {
                host_resolver_ip = val;
            }
            _ => {}
        }
    }

    let final_remark = if remark.is_empty() {
        format!("{server}:{port}")
    } else {
        remark
    };

    Ok(ParsedNode {
        remark: final_remark,
        protocol,
        server,
        port,
        username,
        password,
        padding,
        uot_version,
        insecure_concurrency,
        extra_headers,
        host_resolver_ip,
    })
}

fn parse_host_port(hostport: &str, default_port: u16) -> Result<(String, u16), String> {
    let hp = hostport.trim();
    if hp.is_empty() {
        return Err("missing server host".to_string());
    }
    if let Some(rest) = hp.strip_prefix('[') {
        // IPv6 literal: [::1]:443 or [::1]
        let (host, after) = rest
            .split_once(']')
            .ok_or_else(|| format!("malformed IPv6 host: {hp}"))?;
        if host.is_empty() {
            return Err("empty IPv6 server host".to_string());
        }
        let port = if let Some(p) = after.strip_prefix(':') {
            let parsed = p.parse::<u16>().map_err(|_| format!("invalid port: {p}"))?;
            if parsed == 0 {
                return Err("port must be 1..=65535".to_string());
            }
            parsed
        } else if after.is_empty() {
            default_port
        } else {
            return Err(format!("unexpected trailing host data: {after}"));
        };
        return Ok((host.to_string(), port));
    }

    if let Some((h, p)) = hp.rsplit_once(':') {
        if h.is_empty() || h.contains(':') {
            return Err(format!("invalid host:port (wrap IPv6 literals in []): {hp}"));
        }
        let port = p.parse::<u16>().map_err(|_| format!("invalid port: {p}"))?;
        if port == 0 {
            return Err("port must be 1..=65535".to_string());
        }
        Ok((h.to_string(), port))
    } else {
        Ok((hp.to_string(), default_port))
    }
}

/// Parse PixelCatICU/forwardproxy exported JSON node snippet or batch URIs.
pub fn parse_import_text(input: &str) -> Vec<ParsedNode> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }

    // Try JSON object or array first (supports PixelCatICU/forwardproxy --export-config output)
    if let Ok(val) = serde_json::from_str::<Value>(trimmed) {
        let mut nodes = Vec::new();
        collect_json_nodes(&val, &mut nodes);
        if !nodes.is_empty() {
            return nodes;
        }
    }

    // Also try extracting embedded JSON block or scanning lines for naive+https:// / naive+quic://
    let mut results = Vec::new();
    for line in trimmed.lines() {
        let l = line.trim();
        if l.is_empty() || l.starts_with('#') {
            continue;
        }
        let cleaned_line = l.trim_matches(|c| c == '"' || c == '\'' || c == ',' || c == ';');
        let starts_with_scheme = has_supported_scheme(cleaned_line);
        if starts_with_scheme && cleaned_line.matches("://").count() == 1 {
            if let Ok(node) = parse_naive_uri(cleaned_line) {
                results.push(node);
                continue;
            }
        }
        // Extract token starting with naive+https:// or naive+quic:// anywhere on the line
        for token in l.split_whitespace() {
            let cleaned = token.trim_matches(|c| c == '"' || c == '\'' || c == ',' || c == ';');
            if has_supported_scheme(cleaned) {
                if let Ok(node) = parse_naive_uri(cleaned) {
                    results.push(node);
                }
            }
        }
    }
    results
}

fn collect_json_nodes(val: &Value, out: &mut Vec<ParsedNode>) {
    match val {
        Value::Array(arr) => {
            for item in arr {
                collect_json_nodes(item, out);
            }
        }
        Value::Object(map) => {
            if let Some(arr) = map.get("outbounds").and_then(|v| v.as_array()) {
                for item in arr {
                    collect_json_nodes(item, out);
                }
                return;
            }
            if let Some(server) = map.get("server").and_then(|v| v.as_str()) {
                let is_naive = map
                    .get("type")
                    .and_then(|v| v.as_str())
                    .map(|t| t.eq_ignore_ascii_case("naive"))
                    .unwrap_or(true);
                if !is_naive || server.is_empty() {
                    return;
                }
                let port = map
                    .get("server_port")
                    .or_else(|| map.get("port"))
                    .and_then(|v| v.as_u64())
                    .filter(|&p| (1..=65535).contains(&p))
                    .unwrap_or(443) as u16;
                let username = map
                    .get("username")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                let password = map
                    .get("password")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                let quic = map.get("quic").and_then(|v| v.as_bool()).unwrap_or(false);
                let protocol = if quic {
                    "quic".to_string()
                } else {
                    "https".to_string()
                };
                let remark = map
                    .get("tag")
                    .or_else(|| map.get("remark"))
                    .and_then(|v| v.as_str())
                    .unwrap_or(server)
                    .to_string();
                let mut uot_version = 2u8;
                if let Some(uot) = map.get("udp_over_tcp") {
                    if let Some(b) = uot.as_bool() {
                        uot_version = if b { 2 } else { 0 };
                    } else if let Some(obj) = uot.as_object() {
                        let enabled = obj.get("enabled").and_then(|v| v.as_bool()).unwrap_or(true);
                        if !enabled {
                            uot_version = 0;
                        } else {
                            uot_version = obj
                                .get("version")
                                .and_then(|v| v.as_u64())
                                .unwrap_or(2)
                                .min(2) as u8;
                        }
                    }
                }
                let insecure_concurrency = map
                    .get("insecure_concurrency")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(1)
                    .clamp(1, 8) as u16;
                let padding = map.get("padding").and_then(|v| v.as_bool()).unwrap_or(true);
                let extra_headers = map
                    .get("extra_headers")
                    .or_else(|| map.get("extra-headers"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                let host_resolver_ip = map
                    .get("host_resolver_ip")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                out.push(ParsedNode {
                    remark,
                    protocol,
                    server: server.to_string(),
                    port,
                    username,
                    password,
                    padding,
                    uot_version,
                    insecure_concurrency,
                    extra_headers,
                    host_resolver_ip,
                });
            }
        }
        _ => {}
    }
}
