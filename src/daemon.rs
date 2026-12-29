// Copyright 2026, RenkuOS Contributors.
// SPDX-License-Identifier: MIT

#![forbid(unsafe_code)]

use crate::cache::ServiceCache;
use crate::ipc::{IpcRequest, IpcResponse, read_frame, write_frame};
use crate::log::{log_info, log_warn};
use crate::wire::{
    DnsQuestion, MAX_MDNS_PACKET_BYTES, MAX_QUESTIONS_PER_PACKET, MAX_SUBTYPES_PER_SERVICE,
    MDNS_ADDR, MDNS_PORT, QTYPE_A, QTYPE_PTR, ServiceRegistration, encode_query,
    encode_service_announcement, encode_service_announcement_opts, is_lan_ipv4, parse_packet,
    valid_subtype_label,
};
use std::collections::{BTreeMap, BTreeSet};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{self, SyncSender};
use std::time::{Duration, Instant};

const MAX_CONCURRENT_CLIENTS: usize = 32;
const MAX_BROWSE_TIMEOUT_MS: u32 = 5_000;
pub const MAX_REGISTERED_SERVICES: usize = 64;
const MULTICAST_REPLY_MIN_INTERVAL: Duration = Duration::from_secs(1);

struct ClientSlotGuard {
    counter: Arc<AtomicUsize>,
}

impl Drop for ClientSlotGuard {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::SeqCst);
    }
}

pub trait MdnsTransport: Send + 'static {
    fn send_multicast(&mut self, packet: &[u8]) -> Result<(), String>;
    fn recv_packet(&mut self, buf: &mut [u8], timeout: Duration) -> Option<(usize, Ipv4Addr)>;
    fn allows_source_ip(&self, src_ip: Ipv4Addr) -> bool {
        is_lan_ipv4(src_ip)
    }
}

pub struct UdpMdnsTransport {
    sock: UdpSocket,
    target: SocketAddrV4,
    current_timeout: Option<Duration>,
}

impl UdpMdnsTransport {
    pub fn bind(lan_ip: Option<Ipv4Addr>) -> Result<Self, String> {
        let sock = UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, MDNS_PORT))
            .or_else(|_| UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0)))
            .map_err(|e| format!("failed to bind mDNS UDP socket: {e}"))?;
        let iface = lan_ip.unwrap_or(Ipv4Addr::UNSPECIFIED);
        let _ = sock.join_multicast_v4(&MDNS_ADDR, &iface);
        let _ = sock.set_multicast_ttl_v4(255);
        let _ = sock.set_multicast_loop_v4(true);
        let initial_timeout = Duration::from_millis(10);
        let _ = sock.set_read_timeout(Some(initial_timeout));
        Ok(Self {
            sock,
            target: SocketAddrV4::new(MDNS_ADDR, MDNS_PORT),
            current_timeout: Some(initial_timeout),
        })
    }
    pub fn with_target(mut self, target: SocketAddrV4) -> Result<Self, String> {
        let ip = *target.ip();
        if !(is_lan_ipv4(ip) || ip.is_loopback() || ip.is_multicast()) {
            return Err(format!("refusing non-LAN mDNS target {target}"));
        }
        if target.port() == 0 {
            return Err("mDNS target port must be non-zero".into());
        }
        self.target = target;
        Ok(self)
    }
}

impl MdnsTransport for UdpMdnsTransport {
    fn send_multicast(&mut self, packet: &[u8]) -> Result<(), String> {
        self.sock
            .send_to(packet, self.target)
            .map(|_| ())
            .map_err(|e| format!("mDNS send_to failed: {e}"))
    }

    fn recv_packet(&mut self, buf: &mut [u8], timeout: Duration) -> Option<(usize, Ipv4Addr)> {
        if self.current_timeout != Some(timeout) {
            let _ = self.sock.set_read_timeout(Some(timeout));
            self.current_timeout = Some(timeout);
        }
        match self.sock.recv_from(buf) {
            Ok((n, SocketAddr::V4(v4))) => Some((n, *v4.ip())),
            _ => None,
        }
    }

    fn allows_source_ip(&self, src_ip: Ipv4Addr) -> bool {
        is_lan_ipv4(src_ip) || (self.target.ip().is_loopback() && src_ip.is_loopback())
    }
}

pub struct DaemonHandle {
    pub socket_path: PathBuf,
    pub stop_flag: Arc<AtomicBool>,
    pub join: Option<std::thread::JoinHandle<()>>,
}

impl DaemonHandle {
    pub fn wait(mut self) {
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
        let _ = std::fs::remove_file(&self.socket_path);
    }

    pub fn stop(mut self) {
        self.shutdown_inner();
    }

    fn shutdown_inner(&mut self) {
        self.stop_flag.store(true, Ordering::SeqCst);
        let _ = UnixStream::connect(&self.socket_path);
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
        let _ = std::fs::remove_file(&self.socket_path);
    }
}

impl Drop for DaemonHandle {
    fn drop(&mut self) {
        if self.join.is_some() {
            self.shutdown_inner();
        }
    }
}

enum PendingWait {
    Browse {
        service_type: String,
        deadline: Instant,
        sent_followups: BTreeSet<(String, u16)>,
        reply: SyncSender<IpcResponse>,
    },
    ResolveHost {
        hostname: String,
        deadline: Instant,
        reply: SyncSender<IpcResponse>,
    },
}

struct CommandMsg {
    req: IpcRequest,
    reply: SyncSender<IpcResponse>,
}

fn valid_dns_domain(name: &str) -> bool {
    let trimmed = name.trim_end_matches('.');
    !trimmed.is_empty()
        && trimmed.len() <= 253
        && trimmed.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && l.bytes().all(|b| b.is_ascii_graphic() && b != b'/')
        })
}

pub fn validate_request(req: &IpcRequest) -> Result<(), IpcResponse> {
    match req {
        IpcRequest::Ping => Ok(()),
        IpcRequest::Browse { service_type, .. } => {
            if !valid_dns_domain(service_type) {
                return Err(IpcResponse::Error {
                    message: "invalid service_type".into(),
                });
            }
            Ok(())
        }
        IpcRequest::ResolveHost { hostname, .. } => {
            if !valid_dns_domain(hostname) {
                return Err(IpcResponse::Error {
                    message: "invalid hostname".into(),
                });
            }
            Ok(())
        }
        IpcRequest::Register { service } => {
            if !valid_dns_domain(&service.service_type)
                || !valid_dns_domain(&service.hostname)
                || service.port == 0
                || !is_lan_ipv4(service.ip)
                || service.subtypes.len() > MAX_SUBTYPES_PER_SERVICE
                || !service.subtypes.iter().all(|s| valid_subtype_label(s))
                || encode_service_announcement(service, None).is_err()
            {
                return Err(IpcResponse::Error {
                    message: "invalid service registration".into(),
                });
            }
            Ok(())
        }
        IpcRequest::Unregister { instance_name } => {
            if instance_name.trim().is_empty() || instance_name.len() > 255 {
                return Err(IpcResponse::Error {
                    message: "invalid instance_name".into(),
                });
            }
            Ok(())
        }
        IpcRequest::ListServices { service_type } => {
            if let Some(svc) = service_type
                && !valid_dns_domain(svc)
            {
                return Err(IpcResponse::Error {
                    message: "invalid service_type filter".into(),
                });
            }
            Ok(())
        }
        IpcRequest::Shutdown => Ok(()),
    }
}

pub fn spawn_daemon<T: MdnsTransport>(
    socket_path: PathBuf,
    transport: T,
) -> Result<DaemonHandle, String> {
    if let Some(parent) = socket_path.parent()
        && !parent.as_os_str().is_empty()
    {
        if let Ok(meta) = std::fs::symlink_metadata(parent) {
            if meta.file_type().is_symlink() {
                return Err(format!("refusing to use symlink socket dir {:?}", parent));
            }
        } else {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("failed to create socket dir: {e}"))?;
            let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
        }
    }
    if let Ok(meta) = std::fs::symlink_metadata(&socket_path) {
        if meta.file_type().is_symlink() {
            return Err(format!("refusing to unlink symlink socket {:?}", socket_path));
        }
        if UnixStream::connect(&socket_path).is_ok() {
            return Err(format!(
                "another daemon is already listening on {:?}",
                socket_path
            ));
        }
        std::fs::remove_file(&socket_path)
            .map_err(|e| format!("failed to remove stale socket {:?}: {e}", socket_path))?;
    }
    let listener = UnixListener::bind(&socket_path)
        .map_err(|e| format!("failed to bind Unix socket {:?}: {e}", socket_path))?;
    let _ = std::fs::set_permissions(&socket_path, std::fs::Permissions::from_mode(0o600));

    let stop_flag = Arc::new(AtomicBool::new(false));
    let stop_listener = Arc::clone(&stop_flag);
    let stop_core = Arc::clone(&stop_flag);

    let (cmd_tx, cmd_rx) = mpsc::sync_channel::<CommandMsg>(64);
    let active_clients = Arc::new(AtomicUsize::new(0));

    let active_clients_core = Arc::clone(&active_clients);
    let socket_path_core = socket_path.clone();

    let listener_thread = std::thread::Builder::new()
        .name("mdnsd-ipc".into())
        .spawn(move || {
            while !stop_listener.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        if stop_listener.load(Ordering::SeqCst) {
                            drop(stream);
                            break;
                        }
                        let mut acquired = false;
                        let mut cur = active_clients.load(Ordering::SeqCst);
                        while cur < MAX_CONCURRENT_CLIENTS {
                            match active_clients.compare_exchange_weak(
                                cur,
                                cur + 1,
                                Ordering::SeqCst,
                                Ordering::SeqCst,
                            ) {
                                Ok(_) => {
                                    acquired = true;
                                    break;
                                }
                                Err(actual) => cur = actual,
                            }
                        }
                        if !acquired {
                            drop(stream);
                            continue;
                        }
                        let guard = ClientSlotGuard {
                            counter: Arc::clone(&active_clients),
                        };
                        let tx = cmd_tx.clone();
                        let _ = std::thread::Builder::new()
                            .name("mdnsd-client".into())
                            .spawn(move || {
                                let _guard = guard;
                                handle_client(stream, tx);
                            });
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(_) => break,
                }
            }
        })
        .map_err(|e| format!("failed to spawn IPC listener thread: {e}"))?;

    let core_thread = std::thread::Builder::new()
        .name("mdnsd-core".into())
        .spawn(move || {
            let shutdown_replies = run_core_loop(transport, cmd_rx, stop_core);
            let _ = UnixStream::connect(&socket_path_core);
            let _ = listener_thread.join();
            let _ = std::fs::remove_file(&socket_path_core);
            for reply in shutdown_replies {
                let _ = reply.send(IpcResponse::Ok);
            }
            let drain_deadline = Instant::now() + Duration::from_millis(500);
            while active_clients_core.load(Ordering::SeqCst) > 0
                && Instant::now() < drain_deadline
            {
                std::thread::sleep(Duration::from_millis(2));
            }
        })
        .map_err(|e| format!("failed to spawn core thread: {e}"))?;

    Ok(DaemonHandle {
        socket_path,
        stop_flag,
        join: Some(core_thread),
    })
}

fn handle_client(mut stream: UnixStream, cmd_tx: SyncSender<CommandMsg>) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(6)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(6)));
    let req: IpcRequest = match read_frame(&mut stream) {
        Ok(r) => r,
        Err(message) => {
            let _ = write_frame(&mut stream, &IpcResponse::Error { message });
            return;
        }
    };
    if let Err(err_resp) = validate_request(&req) {
        let _ = write_frame(&mut stream, &err_resp);
        return;
    }
    let (reply_tx, reply_rx) = mpsc::sync_channel(1);
    if cmd_tx.send(CommandMsg { req, reply: reply_tx }).is_err() {
        let _ = write_frame(
            &mut stream,
            &IpcResponse::Error {
                message: "daemon shutting down".into(),
            },
        );
        return;
    }
    let resp = reply_rx
        .recv_timeout(Duration::from_secs(6))
        .unwrap_or_else(|_| IpcResponse::Error {
            message: "daemon request timed out".into(),
        });
    let _ = write_frame(&mut stream, &resp);
}

fn run_core_loop<T: MdnsTransport>(
    mut transport: T,
    cmd_rx: mpsc::Receiver<CommandMsg>,
    stop: Arc<AtomicBool>,
) -> Vec<SyncSender<IpcResponse>> {
    let mut cache = ServiceCache::new();
    let mut registered: BTreeMap<String, ServiceRegistration> = BTreeMap::new();
    let mut last_multicast_reply: BTreeMap<String, Instant> = BTreeMap::new();
    let mut pending: Vec<PendingWait> = Vec::new();
    let mut shutdown_replies: Vec<SyncSender<IpcResponse>> = Vec::new();
    let mut buf = [0u8; MAX_MDNS_PACKET_BYTES];
    let mut last_prune = Instant::now();

    'core: while !stop.load(Ordering::SeqCst) {
        // 1. Drain IPC commands
        while let Ok(msg) = cmd_rx.try_recv() {
            let now = Instant::now();
            match msg.req {
                IpcRequest::Ping => {
                    let _ = msg.reply.send(IpcResponse::Pong);
                }
                IpcRequest::ListServices { service_type } => {
                    let services = match service_type {
                        Some(st) => cache.resolved_services(&st, now),
                        None => cache.all_resolved_services(now),
                    };
                    let _ = msg.reply.send(IpcResponse::Services { services });
                }
                IpcRequest::Register { service } => {
                    let key = service.full_instance_name().to_ascii_lowercase();
                    if !registered.contains_key(&key) && registered.len() >= MAX_REGISTERED_SERVICES
                    {
                        let _ = msg.reply.send(IpcResponse::Error {
                            message: "maximum registered services reached".into(),
                        });
                        continue;
                    }
                    if let Ok(pkt) = encode_service_announcement(&service, None) {
                        let _ = transport.send_multicast(&pkt);
                    }
                    log_info(
                        "mdnsd",
                        &format!(
                            "registered service {} ({}:{})",
                            service.full_instance_name(),
                            service.ip,
                            service.port
                        ),
                    );
                    registered.insert(key, service);
                    let _ = msg.reply.send(IpcResponse::Ok);
                }
                IpcRequest::Unregister { instance_name } => {
                    let key = instance_name.trim_end_matches('.').to_ascii_lowercase();
                    last_multicast_reply.remove(&key);
                    if let Some(reg) = registered.remove(&key) {
                        let host_shared = registered.values().any(|other| {
                            other
                                .hostname
                                .trim_end_matches('.')
                                .eq_ignore_ascii_case(reg.hostname.trim_end_matches('.'))
                        });
                        if let Ok(goodbye) =
                            encode_service_announcement_opts(&reg, Some(0), !host_shared)
                        {
                            let _ = transport.send_multicast(&goodbye);
                        }
                    }
                    let _ = msg.reply.send(IpcResponse::Ok);
                }
                IpcRequest::Browse {
                    service_type,
                    timeout_ms,
                } => {
                    let clamped = timeout_ms.clamp(20, MAX_BROWSE_TIMEOUT_MS);
                    if let Ok(q) = encode_query(&[DnsQuestion {
                        name: service_type.clone(),
                        qtype: QTYPE_PTR,
                        unicast_response: true,
                    }]) {
                        let _ = transport.send_multicast(&q);
                    }
                    pending.push(PendingWait::Browse {
                        service_type,
                        deadline: now + Duration::from_millis(u64::from(clamped)),
                        sent_followups: BTreeSet::new(),
                        reply: msg.reply,
                    });
                }
                IpcRequest::ResolveHost {
                    hostname,
                    timeout_ms,
                } => {
                    if let Some(ip) = cache.resolve_host(&hostname, now) {
                        let _ = msg.reply.send(IpcResponse::Host {
                            hostname,
                            ip: Some(ip),
                        });
                    } else {
                        let clamped = timeout_ms.clamp(20, MAX_BROWSE_TIMEOUT_MS);
                        if let Ok(q) = encode_query(&[DnsQuestion {
                            name: hostname.clone(),
                            qtype: QTYPE_A,
                            unicast_response: true,
                        }]) {
                            let _ = transport.send_multicast(&q);
                        }
                        pending.push(PendingWait::ResolveHost {
                            hostname,
                            deadline: now + Duration::from_millis(u64::from(clamped)),
                            reply: msg.reply,
                        });
                    }
                }
                IpcRequest::Shutdown => {
                    log_info("mdnsd", "received IPC shutdown request");
                    stop.store(true, Ordering::SeqCst);
                    shutdown_replies.push(msg.reply);
                    break 'core;
                }
            }
        }

        // 2. Receive incoming mDNS packet (10 ms during active browse/resolve,
        //    100 ms when idle to cut idle wakeups 10x while keeping IPC responsive).
        let recv_timeout = if pending.is_empty() {
            Duration::from_millis(100)
        } else {
            Duration::from_millis(10)
        };
        if let Some((n, src_ip)) = transport.recv_packet(&mut buf, recv_timeout)
            && transport.allows_source_ip(src_ip)
            && let Ok(pkt) = parse_packet(&buf[..n])
        {
            let now = Instant::now();
            if pkt.is_response {
                cache.ingest_packet(&pkt, src_ip, now);
            } else {
                // Answer any registered services matching incoming queries, respecting RFC 6762
                // >= 1s multicast response rate limiting per service.
                for (key, reg) in &registered {
                    if !pkt.questions.iter().any(|q| reg.matches_question(&q.name)) {
                        continue;
                    }
                    if last_multicast_reply
                        .get(key)
                        .is_some_and(|t| now.duration_since(*t) < MULTICAST_REPLY_MIN_INTERVAL)
                    {
                        continue;
                    }
                    if let Ok(resp) = encode_service_announcement(reg, None) {
                        let _ = transport.send_multicast(&resp);
                        last_multicast_reply.insert(key.clone(), now);
                    }
                }
            }
        }

        // 3. Advance pending browse/resolve requests & send follow-up queries
        let now = Instant::now();
        let mut still_pending = Vec::with_capacity(pending.len());
        for mut wait in pending.drain(..) {
            match &mut wait {
                PendingWait::Browse {
                    service_type,
                    deadline,
                    sent_followups,
                    ..
                } => {
                    let followups: Vec<_> = cache
                        .incomplete_queries(now)
                        .into_iter()
                        .filter(|q| sent_followups.insert((q.name.to_ascii_lowercase(), q.qtype)))
                        .collect();
                    if !followups.is_empty() {
                        for chunk in followups.chunks(MAX_QUESTIONS_PER_PACKET) {
                            if let Ok(q) = encode_query(chunk) {
                                let _ = transport.send_multicast(&q);
                            }
                        }
                    }
                    if now >= *deadline {
                        if let PendingWait::Browse {
                            service_type,
                            reply,
                            ..
                        } = wait
                        {
                            let services = cache.resolved_services(&service_type, now);
                            log_info(
                                "mdnsd",
                                &format!(
                                    "browse {} finished: {} resolved service(s)",
                                    service_type,
                                    services.len()
                                ),
                            );
                            let _ = reply.send(IpcResponse::Services { services });
                        }
                    } else {
                        let _ = service_type;
                        still_pending.push(wait);
                    }
                }
                PendingWait::ResolveHost {
                    hostname, deadline, ..
                } => {
                    if let Some(ip) = cache.resolve_host(hostname, now) {
                        if let PendingWait::ResolveHost {
                            hostname, reply, ..
                        } = wait
                        {
                            let _ = reply.send(IpcResponse::Host {
                                hostname,
                                ip: Some(ip),
                            });
                        }
                    } else if now >= *deadline {
                        if let PendingWait::ResolveHost {
                            hostname, reply, ..
                        } = wait
                        {
                            log_warn("mdnsd", &format!("resolve_host timeout for {hostname}"));
                            let _ = reply.send(IpcResponse::Host { hostname, ip: None });
                        }
                    } else {
                        still_pending.push(wait);
                    }
                }
            }
        }
        pending = still_pending;

        if now.duration_since(last_prune) >= Duration::from_secs(10) {
            cache.prune_expired(now);
            last_prune = now;
        }
    }

    // Fail any in-flight browse/resolve requests immediately rather than hanging until timeout
    for wait in pending.drain(..) {
        let reply = match wait {
            PendingWait::Browse { reply, .. } | PendingWait::ResolveHost { reply, .. } => reply,
        };
        let _ = reply.send(IpcResponse::Error {
            message: "daemon shutting down".into(),
        });
    }
    while let Ok(msg) = cmd_rx.try_recv() {
        match msg.req {
            IpcRequest::Shutdown => shutdown_replies.push(msg.reply),
            _ => {
                let _ = msg.reply.send(IpcResponse::Error {
                    message: "daemon shutting down".into(),
                });
            }
        }
    }

    // Emit RFC 6762 goodbyes for all registered services on clean shutdown
    let mut goodbye_hosts: BTreeSet<String> = BTreeSet::new();
    for reg in registered.values() {
        let host_key = reg.hostname.trim_end_matches('.').to_ascii_lowercase();
        let include_a = goodbye_hosts.insert(host_key);
        if let Ok(goodbye) = encode_service_announcement_opts(reg, Some(0), include_a) {
            let _ = transport.send_multicast(&goodbye);
        }
    }

    shutdown_replies
}
