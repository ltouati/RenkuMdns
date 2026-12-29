// Copyright 2026, RenkuOS Contributors.
// SPDX-License-Identifier: MIT

#![forbid(unsafe_code)]

use crate::cache::{ResolvedService, ServiceCache};
use crate::ipc::{IpcRequest, IpcResponse, default_socket_path, read_frame, write_frame};
use crate::wire::{
    MAX_MDNS_PACKET_BYTES, MAX_QUESTIONS_PER_PACKET, MAX_SUBTYPES_PER_SERVICE, MDNS_ADDR,
    MDNS_PORT, ServiceRegistration, encode_ptr_query, encode_query, is_lan_ipv4, parse_packet,
    valid_subtype_label,
};
use std::collections::BTreeSet;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::time::{Duration, Instant};

#[derive(Debug, Clone)]
pub struct MdnsClient {
    socket_path: PathBuf,
}

impl Default for MdnsClient {
    fn default() -> Self {
        Self::new(default_socket_path())
    }
}

impl MdnsClient {
    pub fn new(socket_path: PathBuf) -> Self {
        Self { socket_path }
    }

    fn send(&self, req: &IpcRequest) -> Result<IpcResponse, String> {
        let mut stream = UnixStream::connect(&self.socket_path)
            .map_err(|e| format!("failed to connect to renku-mdnsd: {e}"))?;
        let _ = stream.set_read_timeout(Some(Duration::from_secs(6)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
        write_frame(&mut stream, req)?;
        read_frame(&mut stream)
    }

    pub fn ping(&self) -> Result<(), String> {
        match self.send(&IpcRequest::Ping)? {
            IpcResponse::Pong => Ok(()),
            IpcResponse::Error { message } => Err(message),
            other => Err(format!("unexpected ping response: {other:?}")),
        }
    }

    pub fn browse(
        &self,
        service_type: &str,
        timeout: Duration,
    ) -> Result<Vec<ResolvedService>, String> {
        let timeout_ms = timeout.as_millis().clamp(20, 5_000) as u32;
        match self.send(&IpcRequest::Browse {
            service_type: service_type.to_string(),
            timeout_ms,
        })? {
            IpcResponse::Services { services } => Ok(services),
            IpcResponse::Error { message } => Err(message),
            other => Err(format!("unexpected browse response: {other:?}")),
        }
    }

    pub fn resolve_host(
        &self,
        hostname: &str,
        timeout: Duration,
    ) -> Result<Option<Ipv4Addr>, String> {
        let timeout_ms = timeout.as_millis().clamp(20, 5_000) as u32;
        match self.send(&IpcRequest::ResolveHost {
            hostname: hostname.to_string(),
            timeout_ms,
        })? {
            IpcResponse::Host { ip, .. } => Ok(ip),
            IpcResponse::Error { message } => Err(message),
            other => Err(format!("unexpected resolve_host response: {other:?}")),
        }
    }

    pub fn register(&self, service: ServiceRegistration) -> Result<(), String> {
        match self.send(&IpcRequest::Register { service })? {
            IpcResponse::Ok => Ok(()),
            IpcResponse::Error { message } => Err(message),
            other => Err(format!("unexpected register response: {other:?}")),
        }
    }

    pub fn unregister(&self, instance_name: &str) -> Result<(), String> {
        match self.send(&IpcRequest::Unregister {
            instance_name: instance_name.to_string(),
        })? {
            IpcResponse::Ok => Ok(()),
            IpcResponse::Error { message } => Err(message),
            other => Err(format!("unexpected unregister response: {other:?}")),
        }
    }

    pub fn list_services(
        &self,
        service_type: Option<&str>,
    ) -> Result<Vec<ResolvedService>, String> {
        match self.send(&IpcRequest::ListServices {
            service_type: service_type.map(ToString::to_string),
        })? {
            IpcResponse::Services { services } => Ok(services),
            IpcResponse::Error { message } => Err(message),
            other => Err(format!("unexpected list_services response: {other:?}")),
        }
    }

    pub fn shutdown(&self) -> Result<(), String> {
        match self.send(&IpcRequest::Shutdown)? {
            IpcResponse::Ok => Ok(()),
            IpcResponse::Error { message } => Err(message),
            other => Err(format!("unexpected shutdown response: {other:?}")),
        }
    }
}

fn push_subtypes(raw: &str, out: &mut Vec<String>) -> Result<(), String> {
    if raw.is_empty() {
        return Err("empty --subtype value".into());
    }
    for part in raw.split(',') {
        if !valid_subtype_label(part) {
            return Err(format!("invalid subtype label: {part:?}"));
        }
        if !out.iter().any(|existing| existing.eq_ignore_ascii_case(part)) {
            if out.len() >= MAX_SUBTYPES_PER_SERVICE {
                return Err(format!(
                    "too many subtypes (max {MAX_SUBTYPES_PER_SERVICE})"
                ));
            }
            out.push(part.to_string());
        }
    }
    Ok(())
}

/// Parses CLI arguments for `renku-mdnsd ctl register`, supporting repeatable or
/// comma-separated `--subtype <label>` flags alongside positional service fields and TXT entries.
pub fn parse_register_args<I, S>(args: I) -> Result<ServiceRegistration, String>
where
    I: IntoIterator<Item = S>,
    S: Into<String>,
{
    let mut subtypes = Vec::new();
    let mut positional = Vec::new();
    let mut iter = args.into_iter().map(Into::into);
    let mut end_of_flags = false;

    while let Some(arg) = iter.next() {
        if !end_of_flags && arg == "--" {
            end_of_flags = true;
            continue;
        }
        if !end_of_flags && arg == "--subtype" {
            let val = iter.next().ok_or("missing value for --subtype")?;
            push_subtypes(&val, &mut subtypes)?;
            continue;
        }
        if !end_of_flags
            && let Some(val) = arg.strip_prefix("--subtype=")
        {
            push_subtypes(val, &mut subtypes)?;
            continue;
        }
        if !end_of_flags && arg.starts_with("--") {
            return Err(format!("unknown register option: {arg}"));
        }
        positional.push(arg);
    }

    let mut pos = positional.into_iter();
    let instance_label = pos.next().ok_or("missing instance_label")?;
    let service_type = pos.next().ok_or("missing service_type")?;
    let hostname = pos.next().ok_or("missing hostname")?;
    let ip: Ipv4Addr = pos
        .next()
        .ok_or("missing ip")?
        .parse()
        .map_err(|_| "invalid IPv4 address")?;
    let port: u16 = pos
        .next()
        .ok_or("missing port")?
        .parse()
        .map_err(|_| "invalid port")?;
    let txt: Vec<String> = pos.collect();

    Ok(ServiceRegistration {
        instance_label,
        service_type,
        subtypes,
        hostname,
        ip,
        port,
        txt,
        ttl: 120,
    })
}

/// Direct fallback browse when `renku-mdnsd` is not running: binds an ephemeral UDP
/// socket, queries `service_types`, and runs follow-up SRV/TXT/A queries within `budget`.
pub fn browse_direct(service_types: &[&str], budget: Duration) -> Vec<ResolvedService> {
    browse_direct_with_target(
        service_types,
        budget,
        SocketAddrV4::new(MDNS_ADDR, MDNS_PORT),
    )
}

/// Like [`browse_direct`], but sends queries to `target` (e.g. a loopback or LAN test peer).
/// Refuses non-LAN, non-loopback, non-multicast targets or port 0.
pub fn browse_direct_with_target(
    service_types: &[&str],
    budget: Duration,
    target: SocketAddrV4,
) -> Vec<ResolvedService> {
    let target_ip = *target.ip();
    if target.port() == 0
        || !(is_lan_ipv4(target_ip) || target_ip.is_loopback() || target_ip.is_multicast())
    {
        return Vec::new();
    }
    let clamped = budget.clamp(Duration::from_millis(50), Duration::from_millis(1500));
    let Ok(sock) = UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0)) else {
        return Vec::new();
    };
    let allow_loopback = target_ip.is_loopback();
    for svc in service_types {
        if let Ok(q) = encode_ptr_query(svc) {
            let _ = sock.send_to(&q, target);
        }
    }

    let deadline = Instant::now() + clamped;
    let mut cache = ServiceCache::new();
    let mut buf = [0u8; MAX_MDNS_PACKET_BYTES];
    let mut sent_followups: BTreeSet<(String, u16)> = BTreeSet::new();

    while let Some(rem) = deadline.checked_duration_since(Instant::now()) {
        if rem.is_zero() {
            break;
        }
        let _ = sock.set_read_timeout(Some(rem.min(Duration::from_millis(80))));
        if let Ok((n, SocketAddr::V4(v4))) = sock.recv_from(&mut buf)
            && (is_lan_ipv4(*v4.ip()) || (allow_loopback && v4.ip().is_loopback()))
            && let Ok(pkt) = parse_packet(&buf[..n])
        {
            cache.ingest_packet(&pkt, *v4.ip(), Instant::now());
        }
        let followups: Vec<_> = cache
            .incomplete_queries(Instant::now())
            .into_iter()
            .filter(|q| sent_followups.insert((q.name.to_ascii_lowercase(), q.qtype)))
            .collect();
        if !followups.is_empty() {
            for chunk in followups.chunks(MAX_QUESTIONS_PER_PACKET) {
                if let Ok(q) = encode_query(chunk) {
                    let _ = sock.send_to(&q, target);
                }
            }
        }
    }

    let now = Instant::now();
    let mut all = Vec::new();
    for svc in service_types {
        for item in cache.resolved_services(svc, now) {
            if !all
                .iter()
                .any(|x: &ResolvedService| x.instance_name.eq_ignore_ascii_case(&item.instance_name))
            {
                all.push(item);
            }
        }
    }
    all
}
