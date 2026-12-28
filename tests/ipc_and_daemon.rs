// Copyright 2026, RenkuOS Contributors.
// SPDX-License-Identifier: MIT

#![forbid(unsafe_code)]

use renku_mdns::client::MdnsClient;
use renku_mdns::daemon::{MdnsTransport, spawn_daemon};
use renku_mdns::ipc::{IpcRequest, IpcResponse, MAX_IPC_FRAME_BYTES, read_frame, write_frame};
use renku_mdns::wire::{
    DnsRecord, QTYPE_A, QTYPE_PTR, QTYPE_SRV, QTYPE_TXT, SERVICE_IPP, SERVICE_IPPS,
    ServiceRegistration, encode_a_announcement, encode_dns_name, encode_ptr_query,
    encode_service_announcement, parse_packet,
};
use std::collections::VecDeque;
use std::io::Cursor;
use std::net::Ipv4Addr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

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
