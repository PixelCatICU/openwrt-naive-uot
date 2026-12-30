//! Zero-dependency RFC 1035 / RFC 6891 (EDNS0) DNS wire parser & response builder.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub const QTYPE_A: u16 = 1;
pub const QTYPE_AAAA: u16 = 28;
pub const QTYPE_OPT: u16 = 41;
pub const QTYPE_SVCB: u16 = 64;
pub const QTYPE_HTTPS: u16 = 65;
pub const QCLASS_IN: u16 = 1;

const MAX_COMPRESSION_JUMPS: usize = 16;
const MAX_WIRE_NAME_LEN: usize = 255;

#[derive(Debug, Clone)]
pub struct DnsQuestion {
    pub id: u16,
    pub flags: u16,
    pub name: String,
    pub qtype: u16,
    pub qclass: u16,
    pub question_end: usize,
    pub used_compression: bool,
}

/// Parse the DNS header and first question from a raw UDP/TCP DNS query payload.
/// Rejects DNS response packets (`QR=1`) so responses sent to the DNS listener aren't processed as queries.
pub fn parse_question(pkt: &[u8]) -> Option<DnsQuestion> {
    if pkt.len() < 12 {
        return None;
    }
    let id = u16::from_be_bytes([pkt[0], pkt[1]]);
    let flags = u16::from_be_bytes([pkt[2], pkt[3]]);
    if (flags & 0x8000) != 0 {
        return None;
    }
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]);
    if qdcount == 0 {
        return None;
    }
    let (name, pos, used_compression) = read_name(pkt, 12)?;
    if pos + 4 > pkt.len() {
        return None;
    }
    let qtype = u16::from_be_bytes([pkt[pos], pkt[pos + 1]]);
    let qclass = u16::from_be_bytes([pkt[pos + 2], pkt[pos + 3]]);
    Some(DnsQuestion {
        id,
        flags,
        name: name.to_ascii_lowercase(),
        qtype,
        qclass,
        question_end: pos + 4,
        used_compression,
    })
}

/// Returns true if the packet carries an EDNS0 OPT pseudo-record (TYPE=41) in its Additional section.
pub fn has_edns0_opt(pkt: &[u8]) -> bool {
    if pkt.len() < 12 {
        return false;
    }
    let arcount = u16::from_be_bytes([pkt[10], pkt[11]]);
    if arcount == 0 {
        return false;
    }
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]);
    let ancount = u16::from_be_bytes([pkt[6], pkt[7]]);
    let nscount = u16::from_be_bytes([pkt[8], pkt[9]]);

    let mut pos = 12usize;
    for _ in 0..qdcount {
        let Some((_, next, _)) = read_name(pkt, pos) else {
            return false;
        };
        pos = match next.checked_add(4) {
            Some(p) if p <= pkt.len() => p,
            _ => return false,
        };
    }
    let skip_rrs = (ancount as usize) + (nscount as usize);
    for _ in 0..skip_rrs {
        let Some((_, next, _)) = read_name(pkt, pos) else {
            return false;
        };
        if next + 10 > pkt.len() {
            return false;
        }
        let rdlen = u16::from_be_bytes([pkt[next + 8], pkt[next + 9]]) as usize;
        pos = match next.checked_add(10 + rdlen) {
            Some(p) if p <= pkt.len() => p,
            _ => return false,
        };
    }
    for _ in 0..arcount {
        let Some((name, next, _)) = read_name(pkt, pos) else {
            return false;
        };
        if next + 10 > pkt.len() {
            return false;
        }
        let rtype = u16::from_be_bytes([pkt[next], pkt[next + 1]]);
        let rdlen = u16::from_be_bytes([pkt[next + 8], pkt[next + 9]]) as usize;
        if next + 10 + rdlen > pkt.len() {
            return false;
        }
        if rtype == QTYPE_OPT && name.is_empty() {
            return true;
        }
        pos = next + 10 + rdlen;
    }
    false
}

/// Extract all IN-class A and AAAA answer IPs from a raw DNS response payload.
pub fn extract_answer_ips(pkt: &[u8]) -> Vec<IpAddr> {
    let mut ips = Vec::new();
    if pkt.len() < 12 || (pkt[2] & 0x80) == 0 {
        return ips;
    }
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]);
    let ancount = u16::from_be_bytes([pkt[6], pkt[7]]);
    let mut pos = 12usize;
    for _ in 0..qdcount {
        let Some((_, next, _)) = read_name(pkt, pos) else {
            return ips;
        };
        pos = next + 4;
        if pos > pkt.len() {
            return ips;
        }
    }
    for _ in 0..ancount {
        let Some((_, next, _)) = read_name(pkt, pos) else {
            break;
        };
        pos = next;
        if pos + 10 > pkt.len() {
            break;
        }
        let rtype = u16::from_be_bytes([pkt[pos], pkt[pos + 1]]);
        let rclass = u16::from_be_bytes([pkt[pos + 2], pkt[pos + 3]]);
        let rdlen = u16::from_be_bytes([pkt[pos + 8], pkt[pos + 9]]) as usize;
        pos += 10;
        if pos + rdlen > pkt.len() {
            break;
        }
        if rclass == QCLASS_IN {
            if rtype == QTYPE_A && rdlen == 4 {
                ips.push(IpAddr::V4(Ipv4Addr::new(
                    pkt[pos],
                    pkt[pos + 1],
                    pkt[pos + 2],
                    pkt[pos + 3],
                )));
            } else if rtype == QTYPE_AAAA && rdlen == 16 {
                let mut b = [0u8; 16];
                b.copy_from_slice(&pkt[pos..pos + 16]);
                ips.push(IpAddr::V6(Ipv6Addr::from(b)));
            }
        }
        pos += rdlen;
    }
    ips
}

/// Extract the minimum answer TTL from a DNS response packet, if any answers exist.
pub fn extract_min_ttl(pkt: &[u8]) -> Option<u32> {
    if pkt.len() < 12 || (pkt[2] & 0x80) == 0 {
        return None;
    }
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]);
    let ancount = u16::from_be_bytes([pkt[6], pkt[7]]);
    if ancount == 0 {
        return None;
    }
    let mut pos = 12usize;
    for _ in 0..qdcount {
        let (_, next, _) = read_name(pkt, pos)?;
        pos = next + 4;
        if pos > pkt.len() {
            return None;
        }
    }
    let mut min_ttl: Option<u32> = None;
    for _ in 0..ancount {
        let (_, next, _) = read_name(pkt, pos)?;
        pos = next;
        if pos + 10 > pkt.len() {
            break;
        }
        let ttl = u32::from_be_bytes([pkt[pos + 4], pkt[pos + 5], pkt[pos + 6], pkt[pos + 7]]);
        let rdlen = u16::from_be_bytes([pkt[pos + 8], pkt[pos + 9]]) as usize;
        pos += 10;
        if pos + rdlen > pkt.len() {
            break;
        }
        min_ttl = Some(min_ttl.map_or(ttl, |cur| cur.min(ttl)));
        pos += rdlen;
    }
    min_ttl
}

/// Build an NXDOMAIN response for a parsed DNS query.
pub fn build_nxdomain(req: &[u8], q: &DnsQuestion) -> Vec<u8> {
    build_empty_response(req, q, 3) // RCODE = 3 (NXDOMAIN)
}

/// Build an empty NOERROR response (used for AAAA filtering).
pub fn build_empty_noerror(req: &[u8], q: &DnsQuestion) -> Vec<u8> {
    build_empty_response(req, q, 0) // RCODE = 0 (NOERROR)
}

fn write_question_section(out: &mut Vec<u8>, req: &[u8], q: &DnsQuestion) {
    if !q.used_compression && q.question_end <= req.len() && q.question_end >= 12 {
        out.extend_from_slice(&req[12..q.question_end]);
    } else {
        encode_domain_labels(out, &q.name);
        out.extend_from_slice(&q.qtype.to_be_bytes());
        out.extend_from_slice(&q.qclass.to_be_bytes());
    }
}

fn append_edns0_opt(out: &mut Vec<u8>) {
    // Root name (0x00), TYPE=OPT (41), CLASS=1232 (safe UDP payload size), TTL=0, RDLEN=0
    out.extend_from_slice(&[0x00, 0x00, 0x29, 0x04, 0xd0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
}

fn build_empty_response(req: &[u8], q: &DnsQuestion, rcode: u16) -> Vec<u8> {
    let has_edns = has_edns0_opt(req);
    let arcount: u16 = if has_edns { 1 } else { 0 };
    let mut out = Vec::with_capacity(q.question_end + 16);
    let rd = q.flags & 0x0100;
    let resp_flags: u16 = 0x8000 | rd | 0x0080 | (rcode & 0x000f); // QR=1, RA=1
    out.extend_from_slice(&q.id.to_be_bytes());
    out.extend_from_slice(&resp_flags.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    out.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT=0
    out.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT=0
    out.extend_from_slice(&arcount.to_be_bytes());
    write_question_section(&mut out, req, q);
    if has_edns {
        append_edns0_opt(&mut out);
    }
    out
}

/// Build a synthetic A or AAAA response (used for FakeIP replies).
pub fn build_ip_response(req: &[u8], q: &DnsQuestion, ip: IpAddr, ttl: u32) -> Vec<u8> {
    let has_edns = has_edns0_opt(req);
    let arcount: u16 = if has_edns { 1 } else { 0 };
    let mut out = Vec::with_capacity(q.question_end + 48);
    let rd = q.flags & 0x0100;
    let resp_flags: u16 = 0x8000 | rd | 0x0080; // QR=1, RA=1, NOERROR
    out.extend_from_slice(&q.id.to_be_bytes());
    out.extend_from_slice(&resp_flags.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    out.extend_from_slice(&1u16.to_be_bytes()); // ANCOUNT=1
    out.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT=0
    out.extend_from_slice(&arcount.to_be_bytes());
    write_question_section(&mut out, req, q);

    // Answer RR pointing to uncompressed QNAME at offset 12 (0xC00C)
    out.extend_from_slice(&[0xc0, 0x0c]);
    match ip {
        IpAddr::V4(v4) => {
            out.extend_from_slice(&QTYPE_A.to_be_bytes());
            out.extend_from_slice(&QCLASS_IN.to_be_bytes());
            out.extend_from_slice(&ttl.to_be_bytes());
            out.extend_from_slice(&4u16.to_be_bytes());
            out.extend_from_slice(&v4.octets());
        }
        IpAddr::V6(v6) => {
            out.extend_from_slice(&QTYPE_AAAA.to_be_bytes());
            out.extend_from_slice(&QCLASS_IN.to_be_bytes());
            out.extend_from_slice(&ttl.to_be_bytes());
            out.extend_from_slice(&16u16.to_be_bytes());
            out.extend_from_slice(&v6.octets());
        }
    }
    if has_edns {
        append_edns0_opt(&mut out);
    }
    out
}

/// Build a simple standard recursive A or AAAA query packet for internal remote resolution.
pub fn build_query(id: u16, domain: &str, qtype: u16) -> Vec<u8> {
    let mut out = Vec::with_capacity(64);
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&0x0100u16.to_be_bytes()); // RD=1
    out.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    encode_domain_labels(&mut out, domain);
    out.extend_from_slice(&qtype.to_be_bytes());
    out.extend_from_slice(&QCLASS_IN.to_be_bytes());
    out
}

fn encode_domain_labels(out: &mut Vec<u8>, domain: &str) {
    for label in domain.trim_end_matches('.').split('.') {
        let lb = label.as_bytes();
        if lb.is_empty() || lb.len() > 63 {
            continue;
        }
        out.push(lb.len() as u8);
        out.extend_from_slice(lb);
    }
    out.push(0);
}

/// Parse an RFC 1035 domain name with strict compression-pointer cycle protection,
/// label-type validation, truncation rejection, and wire-length bounds.
/// Returns `(decoded_name, offset_after_name_in_stream, used_compression)`.
fn read_name(pkt: &[u8], start: usize) -> Option<(String, usize, bool)> {
    if start >= pkt.len() {
        return None;
    }
    let mut labels = Vec::new();
    let mut pos = start;
    let mut end_pos: Option<usize> = None;
    let mut used_compression = false;
    let mut visited = [0usize; MAX_COMPRESSION_JUMPS];
    let mut jumps = 0usize;
    let mut wire_len = 0usize;
    let mut terminated = false;

    while pos < pkt.len() {
        let len = pkt[pos];
        if len == 0 {
            if end_pos.is_none() {
                end_pos = Some(pos + 1);
            }
            wire_len += 1;
            if wire_len > MAX_WIRE_NAME_LEN {
                return None;
            }
            terminated = true;
            break;
        }
        let tag = len & 0xc0;
        if tag == 0xc0 {
            if pos + 1 >= pkt.len() {
                return None;
            }
            let ptr = (((len & 0x3f) as usize) << 8) | (pkt[pos + 1] as usize);
            // RFC 1035: compression pointer must point inside message body (>= 12) and never self-loop
            if ptr < 12 || ptr >= pkt.len() || ptr == pos {
                return None;
            }
            if jumps >= MAX_COMPRESSION_JUMPS || visited[..jumps].contains(&ptr) || ptr == start {
                return None;
            }
            visited[jumps] = ptr;
            jumps += 1;
            used_compression = true;
            if end_pos.is_none() {
                end_pos = Some(pos + 2);
            }
            pos = ptr;
            continue;
        }
        if tag != 0 {
            // Reserved/invalid label types (0x40, 0x80) per RFC 1035 §4.1.4
            return None;
        }
        pos += 1;
        let l = len as usize;
        if pos + l > pkt.len() {
            return None;
        }
        wire_len += 1 + l;
        if wire_len >= MAX_WIRE_NAME_LEN {
            return None;
        }
        labels.push(String::from_utf8_lossy(&pkt[pos..pos + l]).into_owned());
        pos += l;
    }

    if !terminated {
        return None;
    }

    Some((labels.join("."), end_pos.unwrap_or(pos), used_compression))
}
