//! Zero-dependency protocol sniffer for TLS ClientHello SNI, HTTP Host header, and QUIC Initial detection.

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SniffResult {
    TlsSni(String),
    HttpHost(String),
    QuicInitial,
}

/// Sniff a TCP first-packet buffer for TLS SNI or HTTP Host.
pub fn sniff_tcp(data: &[u8]) -> Option<SniffResult> {
    if let Some(sni) = sniff_tls_sni(data) {
        return Some(SniffResult::TlsSni(sni));
    }
    if let Some(host) = sniff_http_host(data) {
        return Some(SniffResult::HttpHost(host));
    }
    None
}

/// Detect whether a UDP packet looks like a QUIC v1/v2 Initial packet (long header).
pub fn is_quic_initial(data: &[u8]) -> bool {
    if data.len() < 12 {
        return false;
    }
    // Long header bit (0x80) and fixed bit (0x40)
    let first = data[0];
    if (first & 0xc0) != 0xc0 {
        return false;
    }
    let version = u32::from_be_bytes([data[1], data[2], data[3], data[4]]);
    // QUIC v1 (0x00000001), QUIC v2 (0x6b3343cf), draft-29 (0xff00001d)
    matches!(version, 0x0000_0001 | 0x6b33_43cf | 0xff00_001d)
}

/// Extract Server Name Indication (SNI) from a TLS ClientHello record.
pub fn sniff_tls_sni(data: &[u8]) -> Option<String> {
    // TLS record header: type(1)=0x16, version(2), length(2)
    if data.len() < 5 || data[0] != 0x16 {
        return None;
    }
    if data[1] != 0x03 {
        return None;
    }
    let record_len = u16::from_be_bytes([data[3], data[4]]) as usize;
    let payload = data.get(5..data.len().min(5 + record_len))?;
    // Handshake header: msg_type(1)=0x01 (ClientHello), length(3)
    if payload.len() < 4 || payload[0] != 0x01 {
        return None;
    }
    let hs_len = ((payload[1] as usize) << 16) | ((payload[2] as usize) << 8) | (payload[3] as usize);
    let body = payload.get(4..payload.len().min(4 + hs_len))?;

    // ClientVersion(2) + Random(32) = 34
    let mut pos = 34usize;
    if body.len() <= pos {
        return None;
    }
    // SessionID
    let sid_len = *body.get(pos)? as usize;
    pos = pos.checked_add(1 + sid_len)?;
    // CipherSuites
    if body.len() < pos + 2 {
        return None;
    }
    let cs_len = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
    pos = pos.checked_add(2 + cs_len)?;
    // CompressionMethods
    let comp_len = *body.get(pos)? as usize;
    pos = pos.checked_add(1 + comp_len)?;
    // Extensions length
    if body.len() < pos + 2 {
        return None;
    }
    let ext_total = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
    pos += 2;
    let ext_end = body.len().min(pos + ext_total);

    while pos + 4 <= ext_end {
        let ext_type = u16::from_be_bytes([body[pos], body[pos + 1]]);
        let ext_len = u16::from_be_bytes([body[pos + 2], body[pos + 3]]) as usize;
        pos += 4;
        if pos + ext_len > ext_end {
            break;
        }
        if ext_type == 0x0000 {
            // server_name extension (RFC 6066): list_len(2) + entries[name_type(1) + name_len(2) + name]
            let ext = &body[pos..pos + ext_len];
            if ext.len() < 2 {
                return None;
            }
            let list_len = u16::from_be_bytes([ext[0], ext[1]]) as usize;
            let list_end = ext.len().min(2 + list_len);
            let mut lpos = 2usize;
            while lpos + 3 <= list_end {
                let name_type = ext[lpos];
                let name_len = u16::from_be_bytes([ext[lpos + 1], ext[lpos + 2]]) as usize;
                lpos += 3;
                if lpos + name_len > list_end {
                    break;
                }
                if name_type == 0x00 && name_len > 0 {
                    let sni = std::str::from_utf8(&ext[lpos..lpos + name_len]).ok()?;
                    let cleaned = sni.trim().trim_end_matches('.').to_ascii_lowercase();
                    if is_valid_domain(&cleaned) {
                        return Some(cleaned);
                    }
                    return None;
                }
                lpos += name_len;
            }
            return None;
        }
        pos += ext_len;
    }
    None
}

/// Extract Host header from an HTTP/1.x request.
pub fn sniff_http_host(data: &[u8]) -> Option<String> {
    const METHODS: &[&[u8]] = &[
        b"GET ",
        b"POST ",
        b"HEAD ",
        b"PUT ",
        b"DELETE ",
        b"OPTIONS ",
        b"PATCH ",
        b"CONNECT ",
    ];
    if !METHODS.iter().any(|m| data.starts_with(m)) {
        return None;
    }
    // Only inspect header bytes (before \r\n\r\n) so binary POST bodies don't fail UTF-8 decoding
    let header_slice = data
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|idx| &data[..idx])
        .unwrap_or_else(|| &data[..data.len().min(4096)]);
    let text = String::from_utf8_lossy(header_slice);
    for line in text.lines().skip(1) {
        if line.is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("host") {
                let raw_host = v.trim();
                let host = if let Some(h) = raw_host.strip_prefix('[') {
                    h.split_once(']').map(|(a, _)| a).unwrap_or(raw_host)
                } else {
                    raw_host.split_once(':').map(|(a, _)| a).unwrap_or(raw_host)
                };
                let cleaned = host.trim().trim_end_matches('.').to_ascii_lowercase();
                if is_valid_domain(&cleaned) {
                    return Some(cleaned);
                }
            }
        }
    }
    None
}

fn is_valid_domain(s: &str) -> bool {
    if s.is_empty() || s.len() > 253 || !s.contains('.') {
        return false;
    }
    // Reject IPv4/IPv6 literals (especially FakeIP 198.18.0.0/15!)
    if s.parse::<std::net::IpAddr>().is_ok() {
        return false;
    }
    s.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    })
}
