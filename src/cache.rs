// Copyright 2026, RenkuOS Contributors.
// SPDX-License-Identifier: MIT

#![forbid(unsafe_code)]

use crate::wire::{
    DnsPacket, DnsQuestion, DnsRecord, QTYPE_A, QTYPE_SRV, QTYPE_TXT, SERVICE_DNSSD_ENUM,
    is_lan_ipv4, is_lan_ipv6, sanitize_display_name,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::time::{Duration, Instant};

pub const MAX_CACHED_SERVICES: usize = 256;
pub const MAX_CACHED_HOSTS: usize = 256;
pub const MAX_SUBTYPES_PER_SERVICE: usize = 16;
const MAX_CACHE_TTL_SECS: u32 = 3600;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedService {
    pub instance_name: String,
    pub service_type: String,
    pub subtypes: Vec<String>,
    pub hostname: String,
    pub ip: Option<Ipv4Addr>,
    pub ipv6: Option<Ipv6Addr>,
    pub port: u16,
    pub txt: BTreeMap<String, Option<String>>,
}

#[derive(Debug, Clone)]
struct InstanceState {
    instance_name: String,
    service_type: String,
    subtypes: BTreeSet<String>,
    ptr_expires: Option<Instant>,
    hostname: Option<String>,
    port: Option<u16>,
    srv_expires: Option<Instant>,
    txt: BTreeMap<String, Option<String>>,
    txt_expires: Option<Instant>,
    fallback_sender_ip: Option<(Ipv4Addr, Instant)>,
}

#[derive(Debug, Clone)]
struct HostState {
    ipv4: Option<(Ipv4Addr, Instant)>,
    ipv6: Option<(Ipv6Addr, Instant)>,
}

#[derive(Debug, Default)]
pub struct ServiceCache {
    instances: BTreeMap<String, InstanceState>,
    hosts: BTreeMap<String, HostState>,
}

fn split_subtype_service(name: &str) -> (String, Option<String>) {
    let clean = name.trim_end_matches('.');
    let lower = clean.to_ascii_lowercase();
    if let Some((sub, rest)) = lower.split_once("._sub.") {
        (rest.to_string(), Some(sub.to_string()))
    } else {
        (lower, None)
    }
}

fn infer_service_type(instance: &str) -> String {
    let clean = instance.trim_end_matches('.');
    if let Some((_, rest)) = clean.split_once('.') {
        rest.to_ascii_lowercase()
    } else {
        String::new()
    }
}

impl ServiceCache {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn ingest_packet(&mut self, pkt: &DnsPacket, sender_ip: Ipv4Addr, now: Instant) {
        if !pkt.is_response {
            return;
        }
        let sender_lan = is_lan_ipv4(sender_ip).then_some(sender_ip);

        for rec in &pkt.records {
            match rec {
                DnsRecord::Ptr { name, target, ttl } => {
                    let norm_name = name.trim_end_matches('.').to_ascii_lowercase();
                    if norm_name == SERVICE_DNSSD_ENUM {
                        continue;
                    }
                    let (base_service, subtype) = split_subtype_service(&norm_name);
                    let clean_target = sanitize_display_name(target.trim_end_matches('.'));
                    if clean_target.is_empty() {
                        continue;
                    }
                    let key = clean_target.to_ascii_lowercase();
                    if *ttl == 0 {
                        if let Some(sub) = subtype {
                            if let Some(entry) = self.instances.get_mut(&key) {
                                entry.subtypes.remove(&sub);
                            }
                        } else {
                            self.instances.remove(&key);
                        }
                        continue;
                    }
                    if !self.instances.contains_key(&key)
                        && self.instances.len() >= MAX_CACHED_SERVICES
                    {
                        self.prune_expired(now);
                        if self.instances.len() >= MAX_CACHED_SERVICES {
                            continue;
                        }
                    }
                    let expires = now + Duration::from_secs(u64::from((*ttl).min(MAX_CACHE_TTL_SECS)));
                    let entry = self
                        .instances
                        .entry(key)
                        .or_insert_with(|| InstanceState {
                            instance_name: clean_target.clone(),
                            service_type: base_service.clone(),
                            subtypes: BTreeSet::new(),
                            ptr_expires: None,
                            hostname: None,
                            port: None,
                            srv_expires: None,
                            txt: BTreeMap::new(),
                            txt_expires: None,
                            fallback_sender_ip: sender_lan.map(|ip| (ip, expires)),
                        });
                    entry.service_type = base_service;
                    entry.ptr_expires = Some(expires);
                    if let Some(sub) = subtype
                        && entry.subtypes.len() < MAX_SUBTYPES_PER_SERVICE
                    {
                        entry.subtypes.insert(sub);
                    }
                    if let Some(ip) = sender_lan {
                        entry.fallback_sender_ip = Some((ip, expires));
                    }
                }
                DnsRecord::Srv {
                    name,
                    port,
                    target,
                    ttl,
                    ..
                } => {
                    let clean_name = sanitize_display_name(name.trim_end_matches('.'));
                    let clean_target = sanitize_display_name(target.trim_end_matches('.'));
                    if clean_name.is_empty() || clean_target.is_empty() || *port == 0 {
                        continue;
                    }
                    let key = clean_name.to_ascii_lowercase();
                    if *ttl == 0 {
                        if let Some(entry) = self.instances.get_mut(&key) {
                            entry.hostname = None;
                            entry.port = None;
                            entry.srv_expires = None;
                        }
                        continue;
                    }
                    if !self.instances.contains_key(&key)
                        && self.instances.len() >= MAX_CACHED_SERVICES
                    {
                        self.prune_expired(now);
                        if self.instances.len() >= MAX_CACHED_SERVICES {
                            continue;
                        }
                    }
                    let expires = now + Duration::from_secs(u64::from((*ttl).min(MAX_CACHE_TTL_SECS)));
                    let entry = self
                        .instances
                        .entry(key)
                        .or_insert_with(|| InstanceState {
                            instance_name: clean_name.clone(),
                            service_type: infer_service_type(&clean_name),
                            subtypes: BTreeSet::new(),
                            ptr_expires: None,
                            hostname: None,
                            port: None,
                            srv_expires: None,
                            txt: BTreeMap::new(),
                            txt_expires: None,
                            fallback_sender_ip: sender_lan.map(|ip| (ip, expires)),
                        });
                    entry.hostname = Some(clean_target);
                    entry.port = Some(*port);
                    entry.srv_expires = Some(expires);
                    if let Some(ip) = sender_lan {
                        entry.fallback_sender_ip = Some((ip, expires));
                    }
                }
                DnsRecord::Txt { name, entries, ttl } => {
                    let clean_name = sanitize_display_name(name.trim_end_matches('.'));
                    if clean_name.is_empty() {
                        continue;
                    }
                    let key = clean_name.to_ascii_lowercase();
                    if *ttl == 0 {
                        if let Some(entry) = self.instances.get_mut(&key) {
                            entry.txt.clear();
                            entry.txt_expires = None;
                        }
                        continue;
                    }
                    if !self.instances.contains_key(&key)
                        && self.instances.len() >= MAX_CACHED_SERVICES
                    {
                        self.prune_expired(now);
                        if self.instances.len() >= MAX_CACHED_SERVICES {
                            continue;
                        }
                    }
                    let expires = now + Duration::from_secs(u64::from((*ttl).min(MAX_CACHE_TTL_SECS)));
                    let entry = self
                        .instances
                        .entry(key)
                        .or_insert_with(|| InstanceState {
                            instance_name: clean_name.clone(),
                            service_type: infer_service_type(&clean_name),
                            subtypes: BTreeSet::new(),
                            ptr_expires: None,
                            hostname: None,
                            port: None,
                            srv_expires: None,
                            txt: BTreeMap::new(),
                            txt_expires: None,
                            fallback_sender_ip: sender_lan.map(|ip| (ip, expires)),
                        });
                    entry.txt = entries.clone();
                    entry.txt_expires = Some(expires);
                }
                DnsRecord::A { name, ip, ttl } => {
                    if !is_lan_ipv4(*ip) {
                        continue;
                    }
                    let key = sanitize_display_name(name.trim_end_matches('.')).to_ascii_lowercase();
                    if key.is_empty() {
                        continue;
                    }
                    if *ttl == 0 {
                        if let Some(h) = self.hosts.get_mut(&key) {
                            h.ipv4 = None;
                        }
                        continue;
                    }
                    if !self.hosts.contains_key(&key) && self.hosts.len() >= MAX_CACHED_HOSTS {
                        self.prune_expired(now);
                        if self.hosts.len() >= MAX_CACHED_HOSTS {
                            continue;
                        }
                    }
                    let expires = now + Duration::from_secs(u64::from((*ttl).min(MAX_CACHE_TTL_SECS)));
                    let h = self.hosts.entry(key).or_insert(HostState {
                        ipv4: None,
                        ipv6: None,
                    });
                    h.ipv4 = Some((*ip, expires));
                }
                DnsRecord::Aaaa { name, ip, ttl } => {
                    if !is_lan_ipv6(*ip) {
                        continue;
                    }
                    let key = sanitize_display_name(name.trim_end_matches('.')).to_ascii_lowercase();
                    if key.is_empty() {
                        continue;
                    }
                    if *ttl == 0 {
                        if let Some(h) = self.hosts.get_mut(&key) {
                            h.ipv6 = None;
                        }
                        continue;
                    }
                    if !self.hosts.contains_key(&key) && self.hosts.len() >= MAX_CACHED_HOSTS {
                        self.prune_expired(now);
                        if self.hosts.len() >= MAX_CACHED_HOSTS {
                            continue;
                        }
                    }
                    let expires = now + Duration::from_secs(u64::from((*ttl).min(MAX_CACHE_TTL_SECS)));
                    let h = self.hosts.entry(key).or_insert(HostState {
                        ipv4: None,
                        ipv6: None,
                    });
                    h.ipv6 = Some((*ip, expires));
                }
            }
        }
    }

    pub fn incomplete_queries(&self, now: Instant) -> Vec<DnsQuestion> {
        let mut questions = Vec::new();
        let mut seen = BTreeSet::new();
        for inst in self.instances.values() {
            let active = inst.ptr_expires.is_some_and(|e| e > now)
                || inst.srv_expires.is_some_and(|e| e > now);
            if !active {
                continue;
            }
            if inst.srv_expires.is_none_or(|e| e <= now) {
                let k = (inst.instance_name.to_ascii_lowercase(), QTYPE_SRV);
                if seen.insert(k) {
                    questions.push(DnsQuestion {
                        name: inst.instance_name.clone(),
                        qtype: QTYPE_SRV,
                        unicast_response: true,
                    });
                }
            }
            if inst.txt_expires.is_none_or(|e| e <= now) {
                let k = (inst.instance_name.to_ascii_lowercase(), QTYPE_TXT);
                if seen.insert(k) {
                    questions.push(DnsQuestion {
                        name: inst.instance_name.clone(),
                        qtype: QTYPE_TXT,
                        unicast_response: true,
                    });
                }
            }
            if let Some(host) = &inst.hostname
                && inst.srv_expires.is_some_and(|e| e > now)
                && self.resolve_host(host, now).is_none()
            {
                let k = (host.to_ascii_lowercase(), QTYPE_A);
                if seen.insert(k) {
                    questions.push(DnsQuestion {
                        name: host.clone(),
                        qtype: QTYPE_A,
                        unicast_response: true,
                    });
                }
            }
        }
        questions
    }

    pub fn resolve_host(&self, hostname: &str, now: Instant) -> Option<Ipv4Addr> {
        let key = hostname.trim_end_matches('.').to_ascii_lowercase();
        self.hosts
            .get(&key)
            .and_then(|h| h.ipv4)
            .and_then(|(ip, exp)| (exp > now).then_some(ip))
    }

    fn resolve_host_v6(&self, hostname: &str, now: Instant) -> Option<Ipv6Addr> {
        let key = hostname.trim_end_matches('.').to_ascii_lowercase();
        self.hosts
            .get(&key)
            .and_then(|h| h.ipv6)
            .and_then(|(ip, exp)| (exp > now).then_some(ip))
    }

    pub fn resolved_services(&self, service_type: &str, now: Instant) -> Vec<ResolvedService> {
        let (target_base, target_sub) = split_subtype_service(service_type);
        let mut out = Vec::new();
        for inst in self.instances.values() {
            if inst.service_type != target_base {
                continue;
            }
            if let Some(sub) = &target_sub
                && !inst.subtypes.contains(sub)
            {
                continue;
            }
            if let Some(svc) = self.build_resolved(inst, now) {
                out.push(svc);
            }
        }
        out.sort_by_key(|a| a.instance_name.to_lowercase());
        out
    }

    pub fn all_resolved_services(&self, now: Instant) -> Vec<ResolvedService> {
        let mut out = Vec::new();
        for inst in self.instances.values() {
            if let Some(svc) = self.build_resolved(inst, now) {
                out.push(svc);
            }
        }
        out.sort_by_key(|a| a.instance_name.to_lowercase());
        out
    }

    fn build_resolved(&self, inst: &InstanceState, now: Instant) -> Option<ResolvedService> {
        // Require a non-expired SRV record so stale hostname/port is never returned.
        if !inst.srv_expires.is_some_and(|e| e > now) {
            return None;
        }
        let port = inst.port?;
        let hostname = inst.hostname.clone()?;
        let fallback = inst
            .fallback_sender_ip
            .and_then(|(ip, exp)| (exp > now).then_some(ip));
        let ip = self.resolve_host(&hostname, now).or(fallback);
        let ipv6 = self.resolve_host_v6(&hostname, now);
        let txt = if inst.txt_expires.is_some_and(|e| e > now) {
            inst.txt.clone()
        } else {
            BTreeMap::new()
        };
        Some(ResolvedService {
            instance_name: inst.instance_name.clone(),
            service_type: inst.service_type.clone(),
            subtypes: inst.subtypes.iter().cloned().collect(),
            hostname,
            ip,
            ipv6,
            port,
            txt,
        })
    }

    pub fn prune_expired(&mut self, now: Instant) {
        self.instances.retain(|_, inst| {
            inst.ptr_expires.is_some_and(|e| e > now)
                || inst.srv_expires.is_some_and(|e| e > now)
                || inst.txt_expires.is_some_and(|e| e > now)
        });
        self.hosts.retain(|_, h| {
            h.ipv4.is_some_and(|(_, e)| e > now) || h.ipv6.is_some_and(|(_, e)| e > now)
        });
    }
}
