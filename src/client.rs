// Copyright 2026, RenkuOS Contributors.
// SPDX-License-Identifier: MIT

#![forbid(unsafe_code)]

use crate::cache::{ResolvedService, ServiceCache};
use crate::ipc::{IpcRequest, IpcResponse, default_socket_path, read_frame, write_frame};
use crate::wire::{
    MAX_MDNS_PACKET_BYTES, MAX_QUESTIONS_PER_PACKET, MDNS_ADDR, MDNS_PORT, ServiceRegistration,
    encode_ptr_query, encode_query, is_lan_ipv4, parse_packet,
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
}

/// Direct fallback browse when `renku-mdnsd` is not running: binds an ephemeral UDP
/// socket, queries `service_types`, and runs follow-up SRV/TXT/A queries within `budget`.
pub fn browse_direct(service_types: &[&str], budget: Duration) -> Vec<ResolvedService> {
    let clamped = budget.clamp(Duration::from_millis(50), Duration::from_millis(1500));
    let Ok(sock) = UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0)) else {
        return Vec::new();
    };
    let target = SocketAddrV4::new(MDNS_ADDR, MDNS_PORT);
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
            && is_lan_ipv4(*v4.ip())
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
