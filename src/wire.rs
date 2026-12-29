// Copyright 2026, RenkuOS Contributors.
// SPDX-License-Identifier: MIT

#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::net::{Ipv4Addr, Ipv6Addr};

pub const MDNS_ADDR: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 251);
pub const MDNS_PORT: u16 = 5353;
pub const MAX_MDNS_PACKET_BYTES: usize = 4096;
pub const MAX_COMPRESSION_HOPS: usize = 16;
pub const MAX_DNS_NAME_BYTES: usize = 255;
pub const MAX_RR_PER_PACKET: usize = 64;
pub const MAX_QUESTIONS_PER_PACKET: usize = 16;
pub const MAX_TXT_ENTRIES: usize = 64;
pub const MAX_SUBTYPES_PER_SERVICE: usize = 16;

pub const QTYPE_A: u16 = 1;
pub const QTYPE_PTR: u16 = 12;
pub const QTYPE_TXT: u16 = 16;
pub const QTYPE_AAAA: u16 = 28;
pub const QTYPE_SRV: u16 = 33;

pub const SERVICE_DNSSD_ENUM: &str = "_services._dns-sd._udp.local";
pub const SERVICE_IPP: &str = "_ipp._tcp.local";
pub const SERVICE_IPPS: &str = "_ipps._tcp.local";
pub const SERVICE_AIRPRINT_IPP: &str = "_universal._sub._ipp._tcp.local";
pub const SERVICE_AIRPRINT_IPPS: &str = "_universal._sub._ipps._tcp.local";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsQuestion {
    pub name: String,
    pub qtype: u16,
    pub unicast_response: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DnsRecord {
    Ptr {
        name: String,
        target: String,
        ttl: u32,
    },
    Srv {
        name: String,
        priority: u16,
        weight: u16,
        port: u16,
        target: String,
        ttl: u32,
    },
    Txt {
        name: String,
        entries: BTreeMap<String, Option<String>>,
        ttl: u32,
    },
    A {
        name: String,
        ip: Ipv4Addr,
        ttl: u32,
    },
    Aaaa {
        name: String,
        ip: Ipv6Addr,
        ttl: u32,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsPacket {
    pub is_response: bool,
    pub questions: Vec<DnsQuestion>,
    pub records: Vec<DnsRecord>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceRegistration {
    pub instance_label: String,
    pub service_type: String,
    pub subtypes: Vec<String>,
    pub hostname: String,
    pub ip: Ipv4Addr,
    pub port: u16,
    pub txt: Vec<String>,
    pub ttl: u32,
}

impl ServiceRegistration {
    pub fn full_instance_name(&self) -> String {
        let label = sanitize_mdns_label(&self.instance_label, 63);
        let label = if label.is_empty() { "RenkuOS" } else { &label };
        let svc = self.service_type.trim_end_matches('.');
        format!("{label}.{svc}")
    }

    pub fn matches_question(&self, qname: &str) -> bool {
        let q = qname.trim_end_matches('.').to_ascii_lowercase();
        let svc = self.service_type.trim_end_matches('.').to_ascii_lowercase();
        let inst = self.full_instance_name().to_ascii_lowercase();
        let host = self.hostname.trim_end_matches('.').to_ascii_lowercase();
        if q == SERVICE_DNSSD_ENUM || q == svc || q == inst || q == host {
            return true;
        }
        self.subtypes.iter().any(|sub| {
            let sub_clean = sub.trim_end_matches('.').to_ascii_lowercase();
            let full_sub = format!("{sub_clean}._sub.{svc}");
            q == full_sub
        })
    }
}

/// Returns `true` only for RFC 1918 private LAN and non-metadata RFC 3927 link-local IPv4.
pub fn is_lan_ipv4(ip: Ipv4Addr) -> bool {
    ip.is_private() || (ip.is_link_local() && ip != Ipv4Addr::new(169, 254, 169, 254))
}

/// Returns `true` only for IPv6 link-local (`fe80::/10`) or ULA (`fc00::/7`).
pub fn is_lan_ipv6(ip: Ipv6Addr) -> bool {
    let seg0 = ip.segments()[0];
    (seg0 & 0xFFC0) == 0xFE80 || (seg0 & 0xFE00) == 0xFC00
}

/// Returns `true` if `label` is a valid single RFC 6763 DNS-SD subtype label (e.g. `_universal`).
pub fn valid_subtype_label(label: &str) -> bool {
    !label.is_empty()
        && label.len() <= 63
        && label
            .bytes()
            .all(|b| b.is_ascii_graphic() && b != b'/' && b != b'.')
}

pub fn sanitize_display_name(raw: &str) -> String {
    raw.chars()
        .filter(|c| {
            !c.is_control() && !matches!(c, '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}')
        })
        .take(128)
        .collect()
}

pub fn sanitize_mdns_label(raw: &str, max_bytes: usize) -> String {
    let mut out = String::new();
    for ch in raw.chars() {
        if ch.is_control() || matches!(ch, '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}') {
            continue;
        }
        let mapped = if ch == '.' { ' ' } else { ch };
        if out.len() + mapped.len_utf8() > max_bytes {
            break;
        }
        out.push(mapped);
    }
    out.trim().to_string()
}

pub fn encode_dns_name(name: &str, out: &mut Vec<u8>) -> Result<(), String> {
    let start_len = out.len();
    let trimmed = name.trim_end_matches('.');
    if trimmed.is_empty() {
        return Err("empty DNS name".into());
    }
    for label in trimmed.split('.') {
        if label.is_empty() || label.len() > 63 {
            out.truncate(start_len);
            return Err(format!("invalid DNS label: {label:?}"));
        }
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    if out.len().saturating_sub(start_len) > MAX_DNS_NAME_BYTES {
        out.truncate(start_len);
        return Err("DNS name exceeds RFC 1035 255-byte limit".into());
    }
    Ok(())
}

pub fn decode_dns_name(packet: &[u8], start: usize) -> Result<(String, usize), String> {
    if packet.len() > MAX_MDNS_PACKET_BYTES {
        return Err("mDNS packet exceeds size limit".into());
    }
    let mut labels = Vec::new();
    let mut total_bytes = 0usize;
    let mut pos = start;
    let mut end_pos = None;
    let mut hops = 0usize;

    loop {
        if pos >= packet.len() {
            return Err("truncated DNS name".into());
        }
        let len = packet[pos];
        if len == 0 {
            if end_pos.is_none() {
                end_pos = Some(pos + 1);
            }
            break;
        }
        if (len & 0xC0) == 0xC0 {
            if pos + 1 >= packet.len() {
                return Err("truncated DNS compression pointer".into());
            }
            hops += 1;
            if hops > MAX_COMPRESSION_HOPS {
                return Err("DNS compression pointer loop detected".into());
            }
            if end_pos.is_none() {
                end_pos = Some(pos + 2);
            }
            let ptr = (usize::from(len & 0x3F) << 8) | usize::from(packet[pos + 1]);
            if ptr >= packet.len() {
                return Err("out-of-bounds DNS compression pointer".into());
            }
            pos = ptr;
            continue;
        }
        if (len & 0xC0) != 0 {
            return Err("unsupported DNS label flags".into());
        }
        let llen = usize::from(len);
        if pos + 1 + llen > packet.len() {
            return Err("truncated DNS label".into());
        }
        total_bytes = total_bytes.saturating_add(llen + 1);
        if total_bytes.saturating_add(1) > MAX_DNS_NAME_BYTES {
            return Err("decoded DNS name exceeds 255-byte RFC 1035 limit".into());
        }
        let label = String::from_utf8_lossy(&packet[pos + 1..pos + 1 + llen]).into_owned();
        labels.push(label);
        pos += 1 + llen;
    }

    Ok((labels.join("."), end_pos.unwrap_or(pos)))
}

/// Parses RFC 6763 DNS-SD TXT RDATA into a case-folded key -> optional value map.
pub fn parse_txt_rdata(rdata: &[u8]) -> BTreeMap<String, Option<String>> {
    let mut map = BTreeMap::new();
    let mut pos = 0usize;
    let mut count = 0usize;
    while pos < rdata.len() && count < MAX_TXT_ENTRIES {
        let len = usize::from(rdata[pos]);
        pos += 1;
        if pos + len > rdata.len() {
            break;
        }
        if len > 0
            && let Ok(entry) = std::str::from_utf8(&rdata[pos..pos + len])
        {
            if let Some((k, v)) = entry.split_once('=') {
                let key = k.trim().to_ascii_lowercase();
                if !key.is_empty() {
                    map.entry(key).or_insert_with(|| Some(sanitize_display_name(v)));
                    count += 1;
                }
            } else {
                let key = entry.trim().to_ascii_lowercase();
                if !key.is_empty() {
                    map.entry(key).or_insert(None);
                    count += 1;
                }
            }
        }
        pos += len;
    }
    map
}

fn push_rr_header(
    out: &mut Vec<u8>,
    name: &str,
    rtype: u16,
    cache_flush: bool,
    ttl: u32,
    rdata: &[u8],
) -> Result<(), String> {
    if rdata.len() > usize::from(u16::MAX) {
        return Err("DNS RDATA exceeds u16::MAX".into());
    }
    encode_dns_name(name, out)?;
    out.extend_from_slice(&rtype.to_be_bytes());
    let class: u16 = if cache_flush { 0x8001 } else { 0x0001 };
    out.extend_from_slice(&class.to_be_bytes());
    out.extend_from_slice(&ttl.to_be_bytes());
    out.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
    out.extend_from_slice(rdata);
    Ok(())
}

fn push_ptr_rr(out: &mut Vec<u8>, service: &str, instance: &str, ttl: u32) -> Result<(), String> {
    let mut rdata = Vec::with_capacity(64);
    encode_dns_name(instance, &mut rdata)?;
    push_rr_header(out, service, QTYPE_PTR, false, ttl, &rdata)
}

fn push_srv_rr(
    out: &mut Vec<u8>,
    instance: &str,
    port: u16,
    target_host: &str,
    ttl: u32,
) -> Result<(), String> {
    let mut rdata = Vec::with_capacity(64);
    rdata.extend_from_slice(&0u16.to_be_bytes());
    rdata.extend_from_slice(&0u16.to_be_bytes());
    rdata.extend_from_slice(&port.to_be_bytes());
    encode_dns_name(target_host, &mut rdata)?;
    push_rr_header(out, instance, QTYPE_SRV, true, ttl, &rdata)
}

fn push_txt_rr(
    out: &mut Vec<u8>,
    instance: &str,
    entries: &[String],
    ttl: u32,
) -> Result<(), String> {
    let mut rdata = Vec::with_capacity(256);
    if entries.is_empty() {
        rdata.push(0);
    } else {
        for entry in entries.iter().take(MAX_TXT_ENTRIES) {
            if entry.len() > 255 {
                return Err("TXT entry exceeds 255 bytes".into());
            }
            rdata.push(entry.len() as u8);
            rdata.extend_from_slice(entry.as_bytes());
        }
    }
    push_rr_header(out, instance, QTYPE_TXT, true, ttl, &rdata)
}

fn push_a_rr(out: &mut Vec<u8>, hostname: &str, ip: Ipv4Addr, ttl: u32) -> Result<(), String> {
    push_rr_header(out, hostname, QTYPE_A, true, ttl, &ip.octets())
}

pub fn encode_query(questions: &[DnsQuestion]) -> Result<Vec<u8>, String> {
    if questions.is_empty() || questions.len() > MAX_QUESTIONS_PER_PACKET {
        return Err("invalid question count".into());
    }
    let mut buf = Vec::with_capacity(64 * questions.len());
    buf.extend_from_slice(&[0, 0, 0, 0]);
    buf.extend_from_slice(&(questions.len() as u16).to_be_bytes());
    buf.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
    for q in questions {
        encode_dns_name(&q.name, &mut buf)?;
        buf.extend_from_slice(&q.qtype.to_be_bytes());
        let qclass: u16 = if q.unicast_response { 0x8001 } else { 0x0001 };
        buf.extend_from_slice(&qclass.to_be_bytes());
    }
    if buf.len() > MAX_MDNS_PACKET_BYTES {
        return Err("encoded query exceeds MAX_MDNS_PACKET_BYTES".into());
    }
    Ok(buf)
}

pub fn encode_ptr_query(service: &str) -> Result<Vec<u8>, String> {
    encode_query(&[DnsQuestion {
        name: service.to_string(),
        qtype: QTYPE_PTR,
        unicast_response: true,
    }])
}

pub fn encode_a_announcement(hostname: &str, ip: Ipv4Addr, ttl: u32) -> Result<Vec<u8>, String> {
    let mut buf = Vec::with_capacity(64);
    buf.extend_from_slice(&[0, 0, 0x84, 0x00, 0, 0, 0, 1, 0, 0, 0, 0]);
    push_a_rr(&mut buf, hostname, ip, ttl)?;
    Ok(buf)
}

pub fn encode_service_announcement(
    reg: &ServiceRegistration,
    ttl_override: Option<u32>,
) -> Result<Vec<u8>, String> {
    encode_service_announcement_opts(reg, ttl_override, true)
}

pub fn encode_service_announcement_opts(
    reg: &ServiceRegistration,
    ttl_override: Option<u32>,
    include_a: bool,
) -> Result<Vec<u8>, String> {
    let ttl = ttl_override.unwrap_or(reg.ttl);
    let svc = reg.service_type.trim_end_matches('.');
    let instance = reg.full_instance_name();
    let include_enum = ttl > 0;
    let valid_subtypes: Vec<String> = reg
        .subtypes
        .iter()
        .filter_map(|s| {
            let clean = sanitize_mdns_label(s, 63);
            (!clean.is_empty()).then(|| format!("{clean}._sub.{svc}"))
        })
        .collect();

    let ancount = (if include_enum { 1usize } else { 0 })
        + 1 // base PTR
        + valid_subtypes.len()
        + 2 // SRV + TXT
        + usize::from(include_a);
    if ancount > MAX_RR_PER_PACKET {
        return Err("service announcement exceeds RR limit".into());
    }

    let mut buf = Vec::with_capacity(512);
    buf.extend_from_slice(&[0, 0, 0x84, 0x00, 0, 0]);
    buf.extend_from_slice(&(ancount as u16).to_be_bytes());
    buf.extend_from_slice(&[0, 0, 0, 0]);

    if include_enum {
        push_ptr_rr(&mut buf, SERVICE_DNSSD_ENUM, svc, ttl)?;
    }
    push_ptr_rr(&mut buf, svc, &instance, ttl)?;
    for sub in &valid_subtypes {
        push_ptr_rr(&mut buf, sub, &instance, ttl)?;
    }
    push_srv_rr(&mut buf, &instance, reg.port, &reg.hostname, ttl)?;
    push_txt_rr(&mut buf, &instance, &reg.txt, ttl)?;
    if include_a {
        push_a_rr(&mut buf, &reg.hostname, reg.ip, ttl)?;
    }

    if buf.len() > MAX_MDNS_PACKET_BYTES {
        return Err("encoded announcement exceeds MAX_MDNS_PACKET_BYTES".into());
    }
    Ok(buf)
}

pub fn parse_packet(packet: &[u8]) -> Result<DnsPacket, String> {
    if packet.len() < 12 || packet.len() > MAX_MDNS_PACKET_BYTES {
        return Err("invalid mDNS packet length".into());
    }
    let is_response = (packet[2] & 0x80) != 0;
    let qdcount = u16::from_be_bytes([packet[4], packet[5]]) as usize;
    let ancount = u16::from_be_bytes([packet[6], packet[7]]) as usize;
    let nscount = u16::from_be_bytes([packet[8], packet[9]]) as usize;
    let arcount = u16::from_be_bytes([packet[10], packet[11]]) as usize;

    if qdcount > MAX_QUESTIONS_PER_PACKET {
        return Err("too many DNS questions".into());
    }
    let total_rr = ancount
        .saturating_add(nscount)
        .saturating_add(arcount)
        .min(MAX_RR_PER_PACKET);

    let mut pos = 12usize;
    let mut questions = Vec::with_capacity(qdcount);
    for _ in 0..qdcount {
        let (name, next) = decode_dns_name(packet, pos)?;
        let after = next
            .checked_add(4)
            .ok_or_else(|| "question offset overflow".to_string())?;
        if after > packet.len() {
            return Err("truncated DNS question".into());
        }
        let qtype = u16::from_be_bytes([packet[next], packet[next + 1]]);
        let qclass = u16::from_be_bytes([packet[next + 2], packet[next + 3]]);
        questions.push(DnsQuestion {
            name,
            qtype,
            unicast_response: (qclass & 0x8000) != 0,
        });
        pos = after;
    }

    let mut records = Vec::with_capacity(total_rr);
    for _ in 0..total_rr {
        if pos >= packet.len() {
            break;
        }
        let (name, next) = decode_dns_name(packet, pos)?;
        let header_end = next
            .checked_add(10)
            .ok_or_else(|| "RR header overflow".to_string())?;
        if header_end > packet.len() {
            return Err("truncated DNS RR header".into());
        }
        let rtype = u16::from_be_bytes([packet[next], packet[next + 1]]);
        let ttl = u32::from_be_bytes([
            packet[next + 4],
            packet[next + 5],
            packet[next + 6],
            packet[next + 7],
        ]);
        let rdlen = u16::from_be_bytes([packet[next + 8], packet[next + 9]]) as usize;
        let rdata_end = header_end
            .checked_add(rdlen)
            .ok_or_else(|| "RR rdata overflow".to_string())?;
        if rdata_end > packet.len() {
            return Err("truncated DNS RR rdata".into());
        }
        let rdata = &packet[header_end..rdata_end];

        match rtype {
            QTYPE_PTR => {
                if let Ok((target, end)) = decode_dns_name(packet, header_end)
                    && end <= rdata_end
                {
                    records.push(DnsRecord::Ptr { name, target, ttl });
                }
            }
            QTYPE_SRV => {
                if rdlen >= 7 {
                    let priority = u16::from_be_bytes([rdata[0], rdata[1]]);
                    let weight = u16::from_be_bytes([rdata[2], rdata[3]]);
                    let port = u16::from_be_bytes([rdata[4], rdata[5]]);
                    if let Ok((target, end)) = decode_dns_name(packet, header_end + 6)
                        && end <= rdata_end
                    {
                        records.push(DnsRecord::Srv {
                            name,
                            priority,
                            weight,
                            port,
                            target,
                            ttl,
                        });
                    }
                }
            }
            QTYPE_TXT => {
                let entries = parse_txt_rdata(rdata);
                records.push(DnsRecord::Txt { name, entries, ttl });
            }
            QTYPE_A => {
                if rdlen == 4 {
                    records.push(DnsRecord::A {
                        name,
                        ip: Ipv4Addr::new(rdata[0], rdata[1], rdata[2], rdata[3]),
                        ttl,
                    });
                }
            }
            QTYPE_AAAA if rdlen == 16 => {
                let mut octets = [0u8; 16];
                octets.copy_from_slice(rdata);
                records.push(DnsRecord::Aaaa {
                    name,
                    ip: Ipv6Addr::from(octets),
                    ttl,
                });
            }
            _ => {}
        }
        pos = rdata_end;
    }

    Ok(DnsPacket {
        is_response,
        questions,
        records,
    })
}
