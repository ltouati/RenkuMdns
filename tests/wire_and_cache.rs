// Copyright 2026, RenkuOS Contributors.
// SPDX-License-Identifier: MIT

#![forbid(unsafe_code)]

use renku_mdns::cache::{MAX_SUBTYPES_PER_SERVICE, ServiceCache};
use renku_mdns::client::parse_register_args;
use renku_mdns::wire::{
    DnsQuestion, DnsRecord, QTYPE_A, QTYPE_PTR, QTYPE_SRV, QTYPE_TXT, SERVICE_AIRPRINT_IPP,
    SERVICE_IPP, SERVICE_IPPS, ServiceRegistration, decode_dns_name, encode_a_announcement,
    encode_dns_name, encode_ptr_query, encode_query, encode_service_announcement, is_lan_ipv4,
    is_lan_ipv6, parse_packet, parse_txt_rdata, valid_subtype_label,
};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::time::{Duration, Instant};

fn build_response_packet(records: &[(&str, u16, u32, Vec<u8>)]) -> Vec<u8> {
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
fn round_trips_ptr_query_and_rejects_malformed_dns_names() {
    let pkt = encode_ptr_query(SERVICE_IPP).expect("encode ptr query");
    let parsed = parse_packet(&pkt).expect("parse ptr query");
    assert!(!parsed.is_response);
    assert_eq!(parsed.questions.len(), 1);
    assert_eq!(parsed.questions[0].name, SERVICE_IPP);
    assert_eq!(parsed.questions[0].qtype, QTYPE_PTR);
    assert!(parsed.questions[0].unicast_response);

    // Compression pointer loop must be rejected
    let mut loop_pkt = vec![0u8; 16];
    loop_pkt[12] = 0xC0;
    loop_pkt[13] = 0x0C;
    assert!(decode_dns_name(&loop_pkt, 12).is_err());

    // encode_dns_name rolls back on invalid input
    let mut buf = vec![0xDE, 0xAD];
    assert!(encode_dns_name("bad..name", &mut buf).is_err());
    assert_eq!(buf, vec![0xDE, 0xAD]);
}

#[test]
fn parses_airprint_txt_records_including_boolean_flags_and_empty() {
    let mut rdata = Vec::new();
    for entry in [
        "txtvers=1",
        "rp=ipp/print",
        "ty=HP OfficeJet Pro 9010",
        "pdl=application/pdf,image/urf,image/pwg-raster,image/jpeg",
        "URF=CP1,MT1-2-8-9-10-11,RS300-600,W8,SRGB24,DM3",
        "Color=T",
        "Duplex=T",
        "TLS=1.2",
        "UUID=54525320-1111-2222-3333-444455556666",
        "flagonly",
    ] {
        rdata.push(entry.len() as u8);
        rdata.extend_from_slice(entry.as_bytes());
    }
    let map = parse_txt_rdata(&rdata);
    assert_eq!(map.get("rp").and_then(|v| v.as_deref()), Some("ipp/print"));
    assert_eq!(
        map.get("ty").and_then(|v| v.as_deref()),
        Some("HP OfficeJet Pro 9010")
    );
    assert_eq!(map.get("color").and_then(|v| v.as_deref()), Some("T"));
    assert_eq!(map.get("duplex").and_then(|v| v.as_deref()), Some("T"));
    assert_eq!(map.get("flagonly"), Some(&None));
    assert!(parse_txt_rdata(&[]).is_empty());
}

#[test]
fn encodes_and_parses_full_service_announcement_with_subtype() {
    let ip = Ipv4Addr::new(192, 168, 86, 42);
    let reg = ServiceRegistration {
        instance_label: "Office Printer".into(),
        service_type: SERVICE_IPPS.into(),
        subtypes: vec!["_universal".into()],
        hostname: "office-printer.local".into(),
        ip,
        port: 631,
        txt: vec![
            "txtvers=1".into(),
            "rp=ipp/print".into(),
            "ty=Brother HL-L2395DW".into(),
            "pdl=application/pdf,image/urf".into(),
            "URF=W8,SRGB24,RS300".into(),
        ],
        ttl: 120,
    };

    let pkt = encode_service_announcement(&reg, None).expect("encode announcement");
    let parsed = parse_packet(&pkt).expect("parse announcement");
    assert!(parsed.is_response);

    let has_subtype_ptr = parsed.records.iter().any(|r| {
        matches!(
            r,
            DnsRecord::Ptr { name, target, ttl }
                if name == "_universal._sub._ipps._tcp.local"
                && target == "Office Printer._ipps._tcp.local"
                && *ttl == 120
        )
    });
    assert!(has_subtype_ptr, "expected AirPrint subtype PTR record");

    let has_srv = parsed.records.iter().any(|r| {
        matches!(
            r,
            DnsRecord::Srv { name, port, target, .. }
                if name == "Office Printer._ipps._tcp.local"
                && *port == 631
                && target == "office-printer.local"
        )
    });
    assert!(has_srv, "expected SRV record");

    let has_a = parsed.records.iter().any(|r| {
        matches!(r, DnsRecord::A { name, ip: a_ip, .. } if name == "office-printer.local" && *a_ip == ip)
    });
    assert!(has_a, "expected A record");

    // Goodbye packet has TTL = 0
    let goodbye = encode_service_announcement(&reg, Some(0)).expect("encode goodbye");
    let parsed_goodbye = parse_packet(&goodbye).expect("parse goodbye");
    assert!(parsed_goodbye.records.iter().all(|r| match r {
        DnsRecord::Ptr { ttl, .. }
        | DnsRecord::Srv { ttl, .. }
        | DnsRecord::Txt { ttl, .. }
        | DnsRecord::A { ttl, .. }
        | DnsRecord::Aaaa { ttl, .. } => *ttl == 0,
    }));
}

#[test]
fn correlates_multi_packet_airprint_records_and_generates_followup_queries() {
    let mut cache = ServiceCache::new();
    let now = Instant::now();
    let sender = Ipv4Addr::new(192, 168, 1, 50);
    let printer_ip = Ipv4Addr::new(192, 168, 1, 77);
    let instance = "HP LaserJet._ipp._tcp.local";
    let host = "hp-laserjet.local";

    // Packet 1: PTR only (common on HP/Brother firmware)
    let mut ptr_rdata = Vec::new();
    encode_dns_name(instance, &mut ptr_rdata).unwrap();
    let pkt1 = build_response_packet(&[
        (SERVICE_IPP, QTYPE_PTR, 120, ptr_rdata.clone()),
        (SERVICE_AIRPRINT_IPP, QTYPE_PTR, 120, ptr_rdata),
    ]);
    cache.ingest_packet(&parse_packet(&pkt1).unwrap(), sender, now);

    // Follow-up queries must ask for SRV and TXT of the discovered instance
    let followups = cache.incomplete_queries(now);
    assert!(followups.contains(&DnsQuestion {
        name: instance.into(),
        qtype: QTYPE_SRV,
        unicast_response: true,
    }));
    assert!(followups.contains(&DnsQuestion {
        name: instance.into(),
        qtype: QTYPE_TXT,
        unicast_response: true,
    }));

    // Packet 2: SRV + TXT (non-standard port 6310)
    let mut srv_rdata = Vec::new();
    srv_rdata.extend_from_slice(&0u16.to_be_bytes());
    srv_rdata.extend_from_slice(&0u16.to_be_bytes());
    srv_rdata.extend_from_slice(&6310u16.to_be_bytes());
    encode_dns_name(host, &mut srv_rdata).unwrap();
    let mut txt_rdata = Vec::new();
    for kv in ["rp=ipp/print", "ty=HP LaserJet M404", "URF=W8,RS600"] {
        txt_rdata.push(kv.len() as u8);
        txt_rdata.extend_from_slice(kv.as_bytes());
    }
    let pkt2 = build_response_packet(&[
        (instance, QTYPE_SRV, 120, srv_rdata),
        (instance, QTYPE_TXT, 120, txt_rdata),
    ]);
    cache.ingest_packet(&parse_packet(&pkt2).unwrap(), sender, now);

    // Now follow-up should ask for A record of hp-laserjet.local
    let followups2 = cache.incomplete_queries(now);
    assert!(followups2.contains(&DnsQuestion {
        name: host.into(),
        qtype: QTYPE_A,
        unicast_response: true,
    }));

    // Packet 3: A + AAAA records
    let a_pkt = encode_a_announcement(host, printer_ip, 120).unwrap();
    cache.ingest_packet(&parse_packet(&a_pkt).unwrap(), sender, now);
    let ipv6 = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0x42);
    let aaaa_pkt = build_response_packet(&[(host, 28, 120, ipv6.octets().to_vec())]);
    cache.ingest_packet(&parse_packet(&aaaa_pkt).unwrap(), sender, now);

    // Cache should now have a fully resolved service on port 6310 with printer_ip (not sender!)
    let services = cache.resolved_services(SERVICE_IPP, now);
    assert_eq!(services.len(), 1);
    let svc = &services[0];
    assert_eq!(svc.instance_name, instance);
    assert_eq!(svc.hostname, host);
    assert_eq!(svc.port, 6310);
    assert_eq!(svc.ip, Some(printer_ip));
    assert_eq!(svc.ipv6, Some(ipv6));
    assert_eq!(svc.txt.get("rp").and_then(|v| v.as_deref()), Some("ipp/print"));
    assert!(svc.subtypes.contains(&"_universal".to_string()));
    assert_eq!(cache.resolve_host(host, now), Some(printer_ip));

    // TTL=0 goodbye evicts the service
    let mut ptr_rdata2 = Vec::new();
    encode_dns_name(instance, &mut ptr_rdata2).unwrap();
    let goodbye = build_response_packet(&[(SERVICE_IPP, QTYPE_PTR, 0, ptr_rdata2)]);
    cache.ingest_packet(&parse_packet(&goodbye).unwrap(), sender, now + Duration::from_secs(1));
    assert!(cache.resolved_services(SERVICE_IPP, now + Duration::from_secs(1)).is_empty());
}

#[test]
fn filters_non_lan_ipv4_and_encodes_multi_question_queries() {
    assert!(is_lan_ipv4(Ipv4Addr::new(192, 168, 1, 10)));
    assert!(is_lan_ipv4(Ipv4Addr::new(10, 0, 0, 5)));
    assert!(is_lan_ipv4(Ipv4Addr::new(172, 16, 4, 2)));
    assert!(is_lan_ipv4(Ipv4Addr::new(169, 254, 12, 34)));
    assert!(!is_lan_ipv4(Ipv4Addr::new(8, 8, 8, 8)));
    assert!(!is_lan_ipv4(Ipv4Addr::new(127, 0, 0, 1)));
    assert!(!is_lan_ipv4(Ipv4Addr::new(169, 254, 169, 254)));

    assert!(is_lan_ipv6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1)));
    assert!(is_lan_ipv6(Ipv6Addr::new(0xfd12, 0, 0, 0, 0, 0, 0, 1)));
    assert!(!is_lan_ipv6(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1)));
    assert!(!is_lan_ipv6(Ipv6Addr::LOCALHOST));

    let q = encode_query(&[
        DnsQuestion {
            name: SERVICE_IPP.into(),
            qtype: QTYPE_PTR,
            unicast_response: true,
        },
        DnsQuestion {
            name: SERVICE_IPPS.into(),
            qtype: QTYPE_PTR,
            unicast_response: true,
        },
    ])
    .expect("encode multi-question");
    let parsed = parse_packet(&q).expect("parse multi-question");
    assert_eq!(parsed.questions.len(), 2);
}

#[test]
fn cache_filters_non_lan_aaaa_caps_subtypes_and_requires_unexpired_srv() {
    let mut cache = ServiceCache::new();
    let now = Instant::now();
    let sender = Ipv4Addr::new(192, 168, 1, 50);
    let instance = "Epson EcoTank._ipp._tcp.local";
    let host = "epson.local";

    // Register more subtypes than MAX_SUBTYPES_PER_SERVICE
    let mut ptr_rdata = Vec::new();
    encode_dns_name(instance, &mut ptr_rdata).unwrap();
    for i in 0..(MAX_SUBTYPES_PER_SERVICE + 8) {
        let sub_name = format!("_sub{i}._sub.{SERVICE_IPP}");
        let pkt = build_response_packet(&[(&sub_name, QTYPE_PTR, 120, ptr_rdata.clone())]);
        cache.ingest_packet(&parse_packet(&pkt).unwrap(), sender, now);
    }

    // Add SRV with short 5s TTL + global IPv6 AAAA (must be ignored)
    let mut srv_rdata = Vec::new();
    srv_rdata.extend_from_slice(&0u16.to_be_bytes());
    srv_rdata.extend_from_slice(&0u16.to_be_bytes());
    srv_rdata.extend_from_slice(&631u16.to_be_bytes());
    encode_dns_name(host, &mut srv_rdata).unwrap();
    let global_v6 = Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1);
    let pkt = build_response_packet(&[
        (instance, QTYPE_SRV, 5, srv_rdata),
        (host, 28, 120, global_v6.octets().to_vec()),
    ]);
    cache.ingest_packet(&parse_packet(&pkt).unwrap(), sender, now);

    let resolved = cache.resolved_services(SERVICE_IPP, now);
    assert_eq!(resolved.len(), 1);
    assert_eq!(resolved[0].subtypes.len(), MAX_SUBTYPES_PER_SERVICE);
    assert_eq!(resolved[0].ipv6, None, "global IPv6 must not be cached");

    // After SRV expires (6s > 5s) even though PTR TTL=120s is still valid, service is not returned
    assert!(
        cache
            .resolved_services(SERVICE_IPP, now + Duration::from_secs(6))
            .is_empty(),
        "expired SRV must not be returned"
    );
}

#[test]
fn parses_and_validates_register_cli_subtypes() {
    assert!(valid_subtype_label("_universal"));
    assert!(valid_subtype_label("_printer"));
    assert!(!valid_subtype_label(""));
    assert!(!valid_subtype_label("../evil"));
    assert!(!valid_subtype_label("a.b"));
    assert!(!valid_subtype_label("bad space"));
    assert!(!valid_subtype_label(&"x".repeat(64)));

    // Repeatable and comma-separated --subtype before and after positionals
    let reg = parse_register_args([
        "--subtype",
        "_universal,_fax",
        "Office Printer",
        SERVICE_IPPS,
        "office.local",
        "192.168.1.20",
        "631",
        "--subtype=_printer",
        "--subtype",
        "_UNIVERSAL",
        "rp=ipp/print",
        "ty=Laser",
    ])
    .expect("parse valid subtypes");
    assert_eq!(reg.instance_label, "Office Printer");
    assert_eq!(reg.service_type, SERVICE_IPPS);
    assert_eq!(reg.subtypes, vec!["_universal", "_fax", "_printer"]);
    assert_eq!(reg.hostname, "office.local");
    assert_eq!(reg.ip, Ipv4Addr::new(192, 168, 1, 20));
    assert_eq!(reg.port, 631);
    assert_eq!(reg.txt, vec!["rp=ipp/print", "ty=Laser"]);

    // Missing value, empty segments, invalid labels, unknown flags, and >MAX subtypes must fail
    assert!(parse_register_args(["--subtype"]).is_err());
    assert!(parse_register_args(["--subtype", "", "A", SERVICE_IPP, "h.local", "10.0.0.1", "631"]).is_err());
    assert!(parse_register_args(["--subtype=_a,,_b", "A", SERVICE_IPP, "h.local", "10.0.0.1", "631"]).is_err());
    assert!(parse_register_args(["--subtype", "../evil", "A", SERVICE_IPP, "h.local", "10.0.0.1", "631"]).is_err());
    assert!(parse_register_args(["--unknown", "A", SERVICE_IPP, "h.local", "10.0.0.1", "631"]).is_err());

    let too_many: String = (0..=MAX_SUBTYPES_PER_SERVICE)
        .map(|i| format!("_sub{i}"))
        .collect::<Vec<_>>()
        .join(",");
    assert!(
        parse_register_args([
            "--subtype",
            &too_many,
            "A",
            SERVICE_IPP,
            "h.local",
            "10.0.0.1",
            "631"
        ])
        .is_err()
    );
}
