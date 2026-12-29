// Copyright 2026, RenkuOS Contributors.
// SPDX-License-Identifier: MIT

#![forbid(unsafe_code)]

use renku_mdns::client::{MdnsClient, browse_direct_with_target, parse_register_args};
use renku_mdns::daemon::{
    MAX_REGISTERED_SERVICES, MdnsTransport, UdpMdnsTransport, spawn_daemon,
};
use renku_mdns::ipc::{IpcRequest, IpcResponse, MAX_IPC_FRAME_BYTES, read_frame, write_frame};
use renku_mdns::wire::{
    DnsRecord, MAX_SUBTYPES_PER_SERVICE, QTYPE_A, QTYPE_PTR, QTYPE_SRV, QTYPE_TXT,
    SERVICE_AIRPRINT_IPPS, SERVICE_IPP, SERVICE_IPPS, ServiceRegistration, encode_a_announcement,
    encode_dns_name, encode_ptr_query, encode_service_announcement, parse_packet,
};
use std::collections::VecDeque;
use std::io::Cursor;
use std::net::{Ipv4Addr, SocketAddrV4, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

type InboundQueue = Arc<Mutex<VecDeque<(Vec<u8>, Ipv4Addr)>>>;

#[derive(Clone, Default)]
struct MockNet {
    inbound: InboundQueue,
    outbound: Arc<Mutex<Vec<Vec<u8>>>>,
}

impl MockNet {
    fn push_inbound(&self, pkt: Vec<u8>, src: Ipv4Addr) {
        self.inbound.lock().unwrap().push_back((pkt, src));
    }

    fn take_outbound(&self) -> Vec<Vec<u8>> {
        std::mem::take(&mut *self.outbound.lock().unwrap())
    }
}

impl MdnsTransport for MockNet {
    fn send_multicast(&mut self, packet: &[u8]) -> Result<(), String> {
        self.outbound.lock().unwrap().push(packet.to_vec());
        Ok(())
    }

    fn recv_packet(&mut self, buf: &mut [u8], timeout: Duration) -> Option<(usize, Ipv4Addr)> {
        if let Some((pkt, src)) = self.inbound.lock().unwrap().pop_front() {
            let n = pkt.len().min(buf.len());
            buf[..n].copy_from_slice(&pkt[..n]);
            return Some((n, src));
        }
        std::thread::sleep(timeout.min(Duration::from_millis(5)));
        None
    }
}

#[test]
fn ipc_frame_round_trip_and_size_limit_enforcement() {
    let mut buf = Vec::new();
    let req = IpcRequest::Browse {
        service_type: SERVICE_IPPS.into(),
        timeout_ms: 250,
    };
    write_frame(&mut buf, &req).expect("write frame");
    let decoded: IpcRequest = read_frame(&mut Cursor::new(&buf)).expect("read frame");
    assert_eq!(decoded, req);

    // Oversized length prefix must be rejected without allocating gigabytes
    let mut bad = Vec::new();
    bad.extend_from_slice(&((MAX_IPC_FRAME_BYTES as u32) + 1).to_be_bytes());
    bad.extend_from_slice(b"{}");
    assert!(read_frame::<_, IpcRequest>(&mut Cursor::new(&bad)).is_err());

    // Zero-length frame must be rejected
    let zero = 0u32.to_be_bytes();
    assert!(read_frame::<_, IpcResponse>(&mut Cursor::new(&zero)).is_err());
}

#[test]
fn daemon_handles_register_query_response_browse_and_goodbye() {
    let sock_dir = std::env::temp_dir().join(format!(
        "renku-mdns-test-{}",
        std::process::id()
    ));
    let _ = std::fs::create_dir_all(&sock_dir);
    let sock_path = sock_dir.join("mdnsd.sock");
    let _ = std::fs::remove_file(&sock_path);

    let net = MockNet::default();
    let handle = spawn_daemon(sock_path.clone(), net.clone()).expect("spawn daemon");
    let client = MdnsClient::new(sock_path.clone());

    client.ping().expect("ping daemon");

    // 1. Register a local service -> daemon must emit multicast announcement
    let reg = ServiceRegistration {
        instance_label: "RenkuOS".into(),
        service_type: "_airplay._tcp.local".into(),
        subtypes: vec![],
        hostname: "renkuos.local".into(),
        ip: Ipv4Addr::new(192, 168, 86, 33),
        port: 7000,
        txt: vec!["model=AppleTV3,2".into(), "vv=2".into()],
        ttl: 120,
    };
    client.register(reg.clone()).expect("register airplay");
    std::thread::sleep(Duration::from_millis(30));

    let sent = net.take_outbound();
    assert!(
        sent.iter().any(|p| parse_packet(p).is_ok_and(|d| d.is_response
            && d.records.iter().any(|r| matches!(r, DnsRecord::Srv { port: 7000, .. })))),
        "daemon must announce registered service"
    );

    // 2. Incoming PTR query for _airplay._tcp.local -> daemon answers with our registration
    let query = encode_ptr_query("_airplay._tcp.local").unwrap();
    net.push_inbound(query, Ipv4Addr::new(192, 168, 86, 10));
    std::thread::sleep(Duration::from_millis(40));
    let replies = net.take_outbound();
    assert!(
        replies.iter().any(|p| parse_packet(p).is_ok_and(|d| d.is_response
            && d.records.iter().any(|r| matches!(r, DnsRecord::A { ip, .. } if *ip == Ipv4Addr::new(192, 168, 86, 33))))),
        "daemon must answer matching incoming queries"
    );

    // 3. Inject an AirPrint printer announcement on the LAN -> client browse returns it
    let printer_reg = ServiceRegistration {
        instance_label: "Canon TS8300".into(),
        service_type: SERVICE_IPPS.into(),
        subtypes: vec!["_universal".into()],
        hostname: "canon-ts8300.local".into(),
        ip: Ipv4Addr::new(192, 168, 86, 91),
        port: 631,
        txt: vec!["rp=ipp/print".into(), "ty=Canon TS8300".into(), "URF=W8,SRGB24,RS600".into()],
        ttl: 120,
    };
    let printer_pkt = encode_service_announcement(&printer_reg, None).unwrap();
    net.push_inbound(printer_pkt, Ipv4Addr::new(192, 168, 86, 91));

    let found = client
        .browse(SERVICE_IPPS, Duration::from_millis(80))
        .expect("browse ipps");
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].port, 631);
    assert_eq!(found[0].ip, Some(Ipv4Addr::new(192, 168, 86, 91)));
    assert_eq!(
        found[0].txt.get("rp").and_then(|v| v.as_deref()),
        Some("ipp/print")
    );

    // 4. Resolve .local host directly from cache
    let resolved_ip = client
        .resolve_host("canon-ts8300.local", Duration::from_millis(50))
        .expect("resolve host");
    assert_eq!(resolved_ip, Some(Ipv4Addr::new(192, 168, 86, 91)));

    // 5. Unregister emits TTL=0 goodbye
    let _ = net.take_outbound();
    client
        .unregister(&reg.full_instance_name())
        .expect("unregister");
    std::thread::sleep(Duration::from_millis(30));
    let goodbyes = net.take_outbound();
    assert!(
        goodbyes.iter().any(|p| parse_packet(p).is_ok_and(|d| d.is_response
            && !d.records.is_empty()
            && d.records.iter().all(|r| match r {
                DnsRecord::Ptr { ttl, .. }
                | DnsRecord::Srv { ttl, .. }
                | DnsRecord::Txt { ttl, .. }
                | DnsRecord::A { ttl, .. }
                | DnsRecord::Aaaa { ttl, .. } => *ttl == 0,
            }))),
        "unregister must emit TTL=0 goodbye packet"
    );

    handle.stop();
    let _ = std::fs::remove_dir_all(&sock_dir);
}

fn build_resp(records: &[(&str, u16, u32, Vec<u8>)]) -> Vec<u8> {
    let mut pkt = Vec::new();
    let count = records.len() as u16;
    pkt.extend_from_slice(&[0, 0, 0x84, 0x00, 0, 0]);
    pkt.extend_from_slice(&count.to_be_bytes());
    pkt.extend_from_slice(&[0, 0, 0, 0]);
    for (name, rtype, ttl, rdata) in records {
        encode_dns_name(name, &mut pkt).unwrap();
        pkt.extend_from_slice(&rtype.to_be_bytes());
        pkt.extend_from_slice(&0x0001u16.to_be_bytes());
        pkt.extend_from_slice(&ttl.to_be_bytes());
        pkt.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        pkt.extend_from_slice(rdata);
    }
    pkt
}

#[test]
fn daemon_performs_three_stage_followup_preserves_shared_host_and_rejects_bad_register() {
    let sock_dir = std::env::temp_dir().join(format!(
        "renku-mdns-hardening-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&sock_dir);
    let _ = std::fs::create_dir_all(&sock_dir);
    let sock_path = sock_dir.join("mdnsd.sock");

    let net = MockNet::default();
    let handle = spawn_daemon(sock_path.clone(), net.clone()).expect("spawn daemon");

    // Second daemon must fail rather than hijacking the active socket
    assert!(
        spawn_daemon(sock_path.clone(), net.clone()).is_err(),
        "second daemon must not unlink an active listening socket"
    );

    let client = MdnsClient::new(sock_path.clone());

    // Oversized TXT entry (>255 bytes) must fail fast at Register
    let bad_reg = ServiceRegistration {
        instance_label: "Bad".into(),
        service_type: SERVICE_IPP.into(),
        subtypes: vec![],
        hostname: "renku.local".into(),
        ip: Ipv4Addr::new(192, 168, 86, 33),
        port: 631,
        txt: vec!["x".repeat(300)],
        ttl: 120,
    };
    assert!(client.register(bad_reg).is_err());

    // Register two services sharing renku.local; unregistering one must NOT send A TTL=0
    let svc1 = ServiceRegistration {
        instance_label: "Svc One".into(),
        service_type: "_airplay._tcp.local".into(),
        subtypes: vec![],
        hostname: "renku.local".into(),
        ip: Ipv4Addr::new(192, 168, 86, 33),
        port: 7000,
        txt: vec!["vv=2".into()],
        ttl: 120,
    };
    let svc2 = ServiceRegistration {
        instance_label: "Svc Two".into(),
        service_type: "_raop._tcp.local".into(),
        subtypes: vec![],
        hostname: "renku.local".into(),
        ip: Ipv4Addr::new(192, 168, 86, 33),
        port: 7001,
        txt: vec!["tp=UDP".into()],
        ttl: 120,
    };
    client.register(svc1.clone()).expect("register svc1");
    client.register(svc2.clone()).expect("register svc2");
    std::thread::sleep(Duration::from_millis(25));
    let _ = net.take_outbound();

    client.unregister(&svc1.full_instance_name()).expect("unregister svc1");
    std::thread::sleep(Duration::from_millis(25));
    let goodbyes = net.take_outbound();
    assert!(
        goodbyes.iter().any(|p| parse_packet(p).is_ok_and(|d| d.is_response
            && !d.records.iter().any(|r| matches!(r, DnsRecord::A { .. })))),
        "shared-hostname goodbye must omit A TTL=0"
    );

    // Three-stage PTR -> SRV+TXT -> A browse via daemon
    let sender = Ipv4Addr::new(192, 168, 86, 200);
    let real_ip = Ipv4Addr::new(192, 168, 86, 88);
    let inst = "Brother HL._ipp._tcp.local";
    let host = "brother-hl.local";
    let mut ptr_rdata = Vec::new();
    encode_dns_name(inst, &mut ptr_rdata).unwrap();
    let ptr_pkt = build_resp(&[(SERVICE_IPP, QTYPE_PTR, 120, ptr_rdata)]);

    let mut srv_rdata = Vec::new();
    srv_rdata.extend_from_slice(&0u16.to_be_bytes());
    srv_rdata.extend_from_slice(&0u16.to_be_bytes());
    srv_rdata.extend_from_slice(&631u16.to_be_bytes());
    encode_dns_name(host, &mut srv_rdata).unwrap();
    let txt_rdata = b"\x0crp=ipp/print".to_vec();
    let srv_pkt = build_resp(&[
        (inst, QTYPE_SRV, 120, srv_rdata),
        (inst, QTYPE_TXT, 120, txt_rdata),
    ]);
    let a_pkt = encode_a_announcement(host, real_ip, 120).unwrap();

    let net_bg = net.clone();
    let feeder = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(25));
        net_bg.push_inbound(ptr_pkt, sender);
        // Wait until daemon emits SRV/TXT follow-up
        let mut saw_srv_q = false;
        for _ in 0..40 {
            let out = net_bg.take_outbound();
            if out.iter().any(|p| {
                parse_packet(p).is_ok_and(|d| {
                    d.questions
                        .iter()
                        .any(|q| q.qtype == QTYPE_SRV && q.name.eq_ignore_ascii_case(inst))
                })
            }) {
                saw_srv_q = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(saw_srv_q, "daemon must emit SRV follow-up after PTR");
        net_bg.push_inbound(srv_pkt, sender);

        // Wait until daemon emits A follow-up for brother-hl.local
        let mut saw_a_q = false;
        for _ in 0..40 {
            let out = net_bg.take_outbound();
            if out.iter().any(|p| {
                parse_packet(p).is_ok_and(|d| {
                    d.questions
                        .iter()
                        .any(|q| q.qtype == QTYPE_A && q.name.eq_ignore_ascii_case(host))
                })
            }) {
                saw_a_q = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(saw_a_q, "daemon must emit A follow-up after SRV");
        net_bg.push_inbound(a_pkt, sender);
    });

    let found = client
        .browse(SERVICE_IPP, Duration::from_millis(450))
        .expect("3-stage browse");
    feeder.join().expect("feeder thread");
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].ip, Some(real_ip));

    handle.stop();
    let _ = std::fs::remove_dir_all(&sock_dir);
}

#[test]
fn daemon_loopback_udp_target_receives_responses() {
    let sock_dir = std::env::temp_dir().join(format!(
        "renku-mdns-loopback-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&sock_dir);
    let _ = std::fs::create_dir_all(&sock_dir);
    let sock_path = sock_dir.join("mdnsd.sock");

    let responder = UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))
        .expect("bind loopback responder");
    responder
        .set_read_timeout(Some(Duration::from_millis(20)))
        .expect("set responder read timeout");
    let responder_addr = match responder.local_addr().expect("responder local_addr") {
        std::net::SocketAddr::V4(v4) => v4,
        _ => panic!("expected IPv4 socket"),
    };

    let stop_responder = Arc::new(AtomicBool::new(false));
    let stop_bg = Arc::clone(&stop_responder);
    let svc_type = "_renkuloop._tcp.local";
    let reg = ServiceRegistration {
        instance_label: "Loopback TV".into(),
        service_type: svc_type.into(),
        subtypes: vec![],
        hostname: "loopback-tv.local".into(),
        ip: Ipv4Addr::new(192, 168, 86, 77),
        port: 7000,
        txt: vec!["model=LoopbackBox".into()],
        ttl: 120,
    };
    let announce_pkt = encode_service_announcement(&reg, None).expect("encode announcement");

    let responder_thread = std::thread::spawn(move || {
        let mut buf = [0u8; 4096];
        while !stop_bg.load(Ordering::SeqCst) {
            if let Ok((n, from)) = responder.recv_from(&mut buf)
                && let Ok(pkt) = parse_packet(&buf[..n])
                && !pkt.is_response
                && pkt
                    .questions
                    .iter()
                    .any(|q| q.name.eq_ignore_ascii_case(svc_type))
            {
                let _ = responder.send_to(&announce_pkt, from);
            }
        }
    });

    let transport = UdpMdnsTransport::bind(None)
        .expect("bind udp transport")
        .with_target(responder_addr)
        .expect("set loopback target");
    assert!(
        transport.allows_source_ip(Ipv4Addr::LOCALHOST),
        "loopback-targeted transport must allow loopback replies"
    );
    assert!(
        !transport.allows_source_ip(Ipv4Addr::new(8, 8, 8, 8)),
        "loopback-targeted transport must still reject public WAN IPs"
    );
    assert!(
        !transport.allows_source_ip(Ipv4Addr::new(169, 254, 169, 254)),
        "loopback-targeted transport must still reject cloud IMDS IP"
    );

    let default_multicast = UdpMdnsTransport::bind(None).expect("bind default multicast transport");
    assert!(
        !default_multicast.allows_source_ip(Ipv4Addr::LOCALHOST),
        "normal multicast mode must keep rejecting loopback source IPs"
    );
    assert!(
        default_multicast.allows_source_ip(Ipv4Addr::new(192, 168, 1, 5)),
        "normal multicast mode must allow RFC 1918 LAN IPs"
    );
    assert!(
        UdpMdnsTransport::bind(None)
            .unwrap()
            .with_target(SocketAddrV4::new(Ipv4Addr::new(8, 8, 8, 8), 5353))
            .is_err()
    );
    assert!(
        UdpMdnsTransport::bind(None)
            .unwrap()
            .with_target(SocketAddrV4::new(Ipv4Addr::new(169, 254, 169, 254), 5353))
            .is_err()
    );
    assert!(
        UdpMdnsTransport::bind(None)
            .unwrap()
            .with_target(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))
            .is_err()
    );

    let handle = spawn_daemon(sock_path.clone(), transport).expect("spawn daemon");
    let client = MdnsClient::new(sock_path.clone());

    let found = client
        .browse(svc_type, Duration::from_millis(250))
        .expect("browse over loopback target");
    let resolved_host = client
        .resolve_host("loopback-tv.local", Duration::from_millis(100))
        .expect("resolve cached loopback host");

    stop_responder.store(true, Ordering::SeqCst);
    let _ = responder_thread.join();
    handle.stop();
    let _ = std::fs::remove_dir_all(&sock_dir);

    assert_eq!(found.len(), 1, "loopback --target must receive UDP responses");
    assert_eq!(found[0].ip, Some(Ipv4Addr::new(192, 168, 86, 77)));
    assert_eq!(found[0].port, 7000);
    assert_eq!(
        found[0].txt.get("model").and_then(|v| v.as_deref()),
        Some("LoopbackBox")
    );
    assert_eq!(resolved_host, Some(Ipv4Addr::new(192, 168, 86, 77)));
}

#[test]
fn browse_direct_discovers_multi_stage_service_over_real_loopback_udp_and_handles_timeouts() {
    let responder = UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))
        .expect("bind loopback responder");
    responder
        .set_read_timeout(Some(Duration::from_millis(20)))
        .expect("set read timeout");
    let responder_addr = match responder.local_addr().expect("local_addr") {
        std::net::SocketAddr::V4(v4) => v4,
        _ => panic!("expected IPv4"),
    };

    let inst = "Direct AirPrint._ipps._tcp.local";
    let host = "direct-printer.local";
    let printer_ip = Ipv4Addr::new(192, 168, 50, 12);

    let mut ptr_rdata = Vec::new();
    encode_dns_name(inst, &mut ptr_rdata).unwrap();
    let ptr_pkt = build_resp(&[
        (SERVICE_IPPS, QTYPE_PTR, 120, ptr_rdata.clone()),
        (SERVICE_AIRPRINT_IPPS, QTYPE_PTR, 120, ptr_rdata),
    ]);

    let mut srv_rdata = Vec::new();
    srv_rdata.extend_from_slice(&0u16.to_be_bytes());
    srv_rdata.extend_from_slice(&0u16.to_be_bytes());
    srv_rdata.extend_from_slice(&631u16.to_be_bytes());
    encode_dns_name(host, &mut srv_rdata).unwrap();
    let txt_rdata = b"\x0crp=ipp/print".to_vec();
    let srv_txt_pkt = build_resp(&[
        (inst, QTYPE_SRV, 120, srv_rdata),
        (inst, QTYPE_TXT, 120, txt_rdata),
    ]);
    let a_pkt = encode_a_announcement(host, printer_ip, 120).unwrap();

    let stop = Arc::new(AtomicBool::new(false));
    let stop_bg = Arc::clone(&stop);
    let thread = std::thread::spawn(move || {
        let mut buf = [0u8; 4096];
        while !stop_bg.load(Ordering::SeqCst) {
            if let Ok((n, from)) = responder.recv_from(&mut buf)
                && let Ok(pkt) = parse_packet(&buf[..n])
                && !pkt.is_response
            {
                for q in &pkt.questions {
                    if q.qtype == QTYPE_PTR && q.name.eq_ignore_ascii_case(SERVICE_IPPS) {
                        let _ = responder.send_to(&ptr_pkt, from);
                    } else if (q.qtype == QTYPE_SRV || q.qtype == QTYPE_TXT)
                        && q.name.eq_ignore_ascii_case(inst)
                    {
                        let _ = responder.send_to(&srv_txt_pkt, from);
                    } else if q.qtype == QTYPE_A && q.name.eq_ignore_ascii_case(host) {
                        let _ = responder.send_to(&a_pkt, from);
                    }
                }
            }
        }
    });

    let found = browse_direct_with_target(
        &[SERVICE_IPPS],
        Duration::from_millis(250),
        responder_addr,
    );

    // Silent browse for an unadvertised service type must time out cleanly with empty result
    let empty = browse_direct_with_target(
        &["_doesnotexist._tcp.local"],
        Duration::from_millis(80),
        responder_addr,
    );

    stop.store(true, Ordering::SeqCst);
    let _ = thread.join();

    assert_eq!(found.len(), 1);
    assert_eq!(found[0].instance_name, inst);
    assert_eq!(found[0].ip, Some(printer_ip));
    assert_eq!(found[0].port, 631);
    assert_eq!(
        found[0].txt.get("rp").and_then(|v| v.as_deref()),
        Some("ipp/print")
    );
    assert!(found[0].subtypes.contains(&"_universal".to_string()));
    assert!(empty.is_empty());

    // Non-LAN / IMDS / port-0 targets must be rejected immediately
    assert!(
        browse_direct_with_target(
            &[SERVICE_IPPS],
            Duration::from_millis(50),
            SocketAddrV4::new(Ipv4Addr::new(8, 8, 8, 8), 5353),
        )
        .is_empty()
    );
    assert!(
        browse_direct_with_target(
            &[SERVICE_IPPS],
            Duration::from_millis(50),
            SocketAddrV4::new(Ipv4Addr::new(169, 254, 169, 254), 5353),
        )
        .is_empty()
    );
    assert!(
        browse_direct_with_target(
            &[SERVICE_IPPS],
            Duration::from_millis(50),
            SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0),
        )
        .is_empty()
    );
}

#[test]
fn daemon_enforces_rfc6762_one_second_multicast_reply_rate_limit() {
    let sock_dir = std::env::temp_dir().join(format!(
        "renku-mdns-ratelimit-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&sock_dir);
    let _ = std::fs::create_dir_all(&sock_dir);
    let sock_path = sock_dir.join("mdnsd.sock");

    let net = MockNet::default();
    let handle = spawn_daemon(sock_path.clone(), net.clone()).expect("spawn daemon");
    let client = MdnsClient::new(sock_path.clone());

    let reg = ServiceRegistration {
        instance_label: "RateLimitSvc".into(),
        service_type: "_ratelimit._tcp.local".into(),
        subtypes: vec![],
        hostname: "ratelimit.local".into(),
        ip: Ipv4Addr::new(192, 168, 86, 40),
        port: 9000,
        txt: vec!["v=1".into()],
        ttl: 120,
    };
    client.register(reg).expect("register service");
    std::thread::sleep(Duration::from_millis(30));
    let _ = net.take_outbound();

    let query = encode_ptr_query("_ratelimit._tcp.local").unwrap();
    let lan_peer = Ipv4Addr::new(192, 168, 86, 15);

    // First query must be answered immediately
    let first_query_at = Instant::now();
    net.push_inbound(query.clone(), lan_peer);
    std::thread::sleep(Duration::from_millis(120));
    let replies1 = net.take_outbound();
    assert_eq!(replies1.len(), 1, "first query must trigger 1 multicast reply");

    // Second query within < 1s must be suppressed by RFC 6762 rate limiting
    net.push_inbound(query.clone(), lan_peer);
    std::thread::sleep(Duration::from_millis(120));
    let replies2 = net.take_outbound();
    assert!(
        replies2.is_empty(),
        "second query within 1 second must be rate-limited"
    );

    // After >= 1.05s from first reply, another query must be answered again
    let target_wait = Duration::from_millis(1080);
    if let Some(rem) = target_wait.checked_sub(first_query_at.elapsed()) {
        std::thread::sleep(rem);
    }
    net.push_inbound(query, lan_peer);
    std::thread::sleep(Duration::from_millis(120));
    let replies3 = net.take_outbound();
    assert_eq!(
        replies3.len(),
        1,
        "query after 1-second cooldown must trigger a multicast reply"
    );

    handle.stop();
    let _ = std::fs::remove_dir_all(&sock_dir);
}

#[test]
fn daemon_enforces_max_registered_services_limit_and_subtype_validation() {
    let sock_dir = std::env::temp_dir().join(format!(
        "renku-mdns-maxreg-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&sock_dir);
    let _ = std::fs::create_dir_all(&sock_dir);
    let sock_path = sock_dir.join("mdnsd.sock");

    let net = MockNet::default();
    let handle = spawn_daemon(sock_path.clone(), net.clone()).expect("spawn daemon");
    let client = MdnsClient::new(sock_path.clone());

    // Invalid subtypes must be rejected by daemon validation
    for bad_subtypes in [
        vec!["".to_string()],
        vec!["../evil".to_string()],
        vec!["bad.label".to_string()],
        vec!["a".repeat(64)],
        (0..=MAX_SUBTYPES_PER_SERVICE)
            .map(|i| format!("_s{i}"))
            .collect::<Vec<_>>(),
    ] {
        let bad = ServiceRegistration {
            instance_label: "BadSub".into(),
            service_type: SERVICE_IPPS.into(),
            subtypes: bad_subtypes,
            hostname: "printer.local".into(),
            ip: Ipv4Addr::new(192, 168, 86, 55),
            port: 631,
            txt: vec![],
            ttl: 120,
        };
        assert!(
            client.register(bad).is_err(),
            "daemon must reject invalid subtype registration"
        );
    }

    // Registering with a valid subtype answers subtype PTR queries
    let parsed_cli = parse_register_args([
        "--subtype",
        "_universal",
        "AirPrint0",
        SERVICE_IPPS,
        "printer0.local",
        "192.168.86.55",
        "631",
        "rp=ipp/print",
    ])
    .expect("parse CLI register args with --subtype");
    assert_eq!(parsed_cli.subtypes, vec!["_universal"]);
    client
        .register(parsed_cli.clone())
        .expect("register service with valid subtype");
    std::thread::sleep(Duration::from_millis(30));
    let _ = net.take_outbound();

    let sub_q = encode_ptr_query(SERVICE_AIRPRINT_IPPS).unwrap();
    net.push_inbound(sub_q, Ipv4Addr::new(192, 168, 86, 10));
    std::thread::sleep(Duration::from_millis(120));
    let sub_replies = net.take_outbound();
    assert!(
        sub_replies.iter().any(|p| parse_packet(p).is_ok_and(|d| {
            d.is_response
                && d.records.iter().any(|r| {
                    matches!(
                        r,
                        DnsRecord::Ptr { name, target, .. }
                            if name == SERVICE_AIRPRINT_IPPS
                            && target == "AirPrint0._ipps._tcp.local"
                    )
                })
        })),
        "daemon must answer subtype PTR queries for registered subtypes"
    );

    // Fill remaining slots up to MAX_REGISTERED_SERVICES (64)
    for idx in 1..MAX_REGISTERED_SERVICES {
        let reg = ServiceRegistration {
            instance_label: format!("Svc{idx}"),
            service_type: "_limit._tcp.local".into(),
            subtypes: vec![],
            hostname: "limit.local".into(),
            ip: Ipv4Addr::new(192, 168, 86, 55),
            port: 8000 + idx as u16,
            txt: vec![],
            ttl: 120,
        };
        client.register(reg).expect("register within limit");
    }

    // Re-registering an existing instance key at capacity must still succeed (update in place)
    client
        .register(parsed_cli.clone())
        .expect("updating existing service at capacity must succeed");

    // 65th distinct service must be rejected
    let overflow = ServiceRegistration {
        instance_label: "Overflow65".into(),
        service_type: "_limit._tcp.local".into(),
        subtypes: vec![],
        hostname: "limit.local".into(),
        ip: Ipv4Addr::new(192, 168, 86, 55),
        port: 9999,
        txt: vec![],
        ttl: 120,
    };
    let err = client
        .register(overflow.clone())
        .expect_err("65th service must be rejected");
    assert!(
        err.contains("maximum registered services"),
        "unexpected error: {err}"
    );

    // Unregistering one service frees a slot
    client
        .unregister(&parsed_cli.full_instance_name())
        .expect("unregister one service");
    client
        .register(overflow)
        .expect("registering after freeing a slot must succeed");

    handle.stop();
    let _ = std::fs::remove_dir_all(&sock_dir);
}

#[test]
fn daemon_graceful_shutdown_emits_ttl0_goodbyes_and_unlinks_socket() {
    let sock_dir = std::env::temp_dir().join(format!(
        "renku-mdns-shutdown-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&sock_dir);
    let _ = std::fs::create_dir_all(&sock_dir);

    // 1. Graceful IPC shutdown (`client.shutdown()` / `ctl shutdown`)
    let sock_path1 = sock_dir.join("mdnsd-ipc-shutdown.sock");
    let net1 = MockNet::default();
    let handle1 = spawn_daemon(sock_path1.clone(), net1.clone()).expect("spawn daemon 1");
    let client1 = MdnsClient::new(sock_path1.clone());

    let svc_a = ServiceRegistration {
        instance_label: "ShutdownA".into(),
        service_type: "_airplay._tcp.local".into(),
        subtypes: vec![],
        hostname: "renku-shutdown.local".into(),
        ip: Ipv4Addr::new(192, 168, 86, 61),
        port: 7000,
        txt: vec!["vv=2".into()],
        ttl: 120,
    };
    let svc_b = ServiceRegistration {
        instance_label: "ShutdownB".into(),
        service_type: SERVICE_IPPS.into(),
        subtypes: vec!["_universal".into()],
        hostname: "renku-shutdown.local".into(),
        ip: Ipv4Addr::new(192, 168, 86, 61),
        port: 631,
        txt: vec!["rp=ipp/print".into()],
        ttl: 120,
    };
    client1.register(svc_a).expect("register svc_a");
    client1.register(svc_b).expect("register svc_b");
    std::thread::sleep(Duration::from_millis(30));
    let _ = net1.take_outbound();

    client1.shutdown().expect("IPC shutdown must succeed");
    assert!(
        !sock_path1.exists(),
        "IPC shutdown must unlink Unix socket before returning ok"
    );
    handle1.wait();

    let goodbyes1 = net1.take_outbound();
    assert_eq!(
        goodbyes1.len(),
        2,
        "shutdown must emit one TTL=0 goodbye packet per registered service"
    );
    let mut a_goodbye_count = 0usize;
    for pkt_bytes in &goodbyes1 {
        let pkt = parse_packet(pkt_bytes).expect("parse goodbye packet");
        assert!(pkt.is_response);
        assert!(!pkt.records.is_empty());
        for rec in &pkt.records {
            let ttl = match rec {
                DnsRecord::Ptr { ttl, .. }
                | DnsRecord::Srv { ttl, .. }
                | DnsRecord::Txt { ttl, .. }
                | DnsRecord::Aaaa { ttl, .. } => *ttl,
                DnsRecord::A { ttl, .. } => {
                    a_goodbye_count += 1;
                    *ttl
                }
            };
            assert_eq!(ttl, 0, "shutdown goodbye record must have TTL=0");
        }
    }
    assert_eq!(
        a_goodbye_count, 1,
        "shared hostname A TTL=0 goodbye must be emitted once"
    );

    // 2. Programmatic `handle.stop()` also emits TTL=0 goodbye and unlinks socket
    let sock_path2 = sock_dir.join("mdnsd-handle-stop.sock");
    let net2 = MockNet::default();
    let handle2 = spawn_daemon(sock_path2.clone(), net2.clone()).expect("spawn daemon 2");
    let client2 = MdnsClient::new(sock_path2.clone());
    client2
        .register(ServiceRegistration {
            instance_label: "StopTest".into(),
            service_type: "_stoptest._tcp.local".into(),
            subtypes: vec![],
            hostname: "stoptest.local".into(),
            ip: Ipv4Addr::new(192, 168, 86, 62),
            port: 5000,
            txt: vec![],
            ttl: 120,
        })
        .expect("register stop test");
    std::thread::sleep(Duration::from_millis(30));
    let _ = net2.take_outbound();

    handle2.stop();
    assert!(
        !sock_path2.exists(),
        "handle.stop() must unlink Unix socket"
    );
    let goodbyes2 = net2.take_outbound();
    assert!(
        goodbyes2.iter().any(|p| parse_packet(p).is_ok_and(|d| d.is_response
            && !d.records.is_empty()
            && d.records.iter().all(|r| match r {
                DnsRecord::Ptr { ttl, .. }
                | DnsRecord::Srv { ttl, .. }
                | DnsRecord::Txt { ttl, .. }
                | DnsRecord::A { ttl, .. }
                | DnsRecord::Aaaa { ttl, .. } => *ttl == 0,
            }))),
        "handle.stop() must emit TTL=0 goodbye packet"
    );

    let _ = std::fs::remove_dir_all(&sock_dir);
}

#[test]
fn cli_binary_env_overrides_subtype_register_and_clean_shutdown() {
    use std::process::{Command, Stdio};

    let bin = env!("CARGO_BIN_EXE_renku-mdnsd");
    let sock_dir = std::env::temp_dir().join(format!("renku-mdns-cli-e2e-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&sock_dir);
    let _ = std::fs::create_dir_all(&sock_dir);
    let sock_path = sock_dir.join("cli-e2e.sock");

    let responder = UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))
        .expect("bind loopback responder");
    responder
        .set_read_timeout(Some(Duration::from_millis(20)))
        .expect("set read timeout");
    let responder_addr = match responder.local_addr().expect("local_addr") {
        std::net::SocketAddr::V4(v4) => v4,
        _ => panic!("expected IPv4"),
    };

    let svc_type = "_renkucli._tcp.local";
    let announce = encode_service_announcement(
        &ServiceRegistration {
            instance_label: "CLI Mock Peer".into(),
            service_type: svc_type.into(),
            subtypes: vec![],
            hostname: "cli-mock.local".into(),
            ip: Ipv4Addr::new(192, 168, 86, 99),
            port: 7100,
            txt: vec!["role=cli-test".into()],
            ttl: 120,
        },
        None,
    )
    .expect("encode announcement");

    let stop = Arc::new(AtomicBool::new(false));
    let stop_bg = Arc::clone(&stop);
    let responder_thread = std::thread::spawn(move || {
        let mut buf = [0u8; 4096];
        while !stop_bg.load(Ordering::SeqCst) {
            if let Ok((n, from)) = responder.recv_from(&mut buf)
                && let Ok(pkt) = parse_packet(&buf[..n])
                && !pkt.is_response
                && pkt
                    .questions
                    .iter()
                    .any(|q| q.name.eq_ignore_ascii_case(svc_type))
            {
                let _ = responder.send_to(&announce, from);
            }
        }
    });

    let mut daemon = Command::new(bin)
        .env("RENKU_MDNSD_SOCKET", &sock_path)
        .env("RENKU_MDNSD_TARGET", responder_addr.to_string())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn renku-mdnsd binary");

    for _ in 0..50 {
        if sock_path.exists() {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(sock_path.exists(), "daemon must create RENKU_MDNSD_SOCKET");

    let run_ctl = |args: &[&str]| {
        Command::new(bin)
            .env("RENKU_MDNSD_SOCKET", &sock_path)
            .args(args)
            .output()
            .expect("run renku-mdnsd ctl")
    };

    let ping = run_ctl(&["ctl", "ping"]);
    assert!(ping.status.success());
    assert_eq!(String::from_utf8_lossy(&ping.stdout).trim(), "pong");

    let browse = run_ctl(&["ctl", "browse", svc_type, "250"]);
    assert!(browse.status.success());
    let browse_out = String::from_utf8_lossy(&browse.stdout);
    assert!(
        browse_out.contains("CLI Mock Peer") && browse_out.contains("192.168.86.99"),
        "expected loopback peer in browse output, got: {browse_out}"
    );

    let reg = run_ctl(&[
        "ctl",
        "register",
        "--subtype",
        "_universal",
        "CLI AirPrint",
        SERVICE_IPPS,
        "cli-airprint.local",
        "192.168.86.50",
        "631",
        "rp=ipp/print",
    ]);
    assert!(reg.status.success());
    assert_eq!(String::from_utf8_lossy(&reg.stdout).trim(), "ok");

    // Invalid subcommands / flags must exit non-zero
    assert!(!run_ctl(&["ctl", "nonexistent"]).status.success());
    assert!(!run_ctl(&["ctl", "register", "--subtype"]).status.success());
    assert!(!run_ctl(&["--unknown-flag"]).status.success());

    let shutdown = run_ctl(&["ctl", "shutdown"]);
    assert!(shutdown.status.success());
    assert_eq!(String::from_utf8_lossy(&shutdown.stdout).trim(), "ok");

    let status = daemon.wait().expect("wait for daemon exit");
    assert!(status.success(), "daemon must exit 0 after ctl shutdown");
    assert!(
        !sock_path.exists(),
        "daemon must unlink socket cleanly on ctl shutdown"
    );

    stop.store(true, Ordering::SeqCst);
    let _ = responder_thread.join();
    let _ = std::fs::remove_dir_all(&sock_dir);
}
