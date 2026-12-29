// Copyright 2026, RenkuOS Contributors.
// SPDX-License-Identifier: MIT

#![forbid(unsafe_code)]

use renku_mdns::client::MdnsClient;
use renku_mdns::daemon::{UdpMdnsTransport, spawn_daemon};
use renku_mdns::ipc::default_socket_path;
use renku_mdns::log::{default_log_path, log_error, log_info};
use renku_mdns::wire::ServiceRegistration;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::path::PathBuf;
use std::time::Duration;

fn print_usage() {
    println!("Usage: renku-mdnsd [--socket <path>] [--target <ip:port>]");
    println!("       renku-mdnsd [--socket <path>] ctl <ping|browse|resolve|register|unregister|list> [args...]");
}

fn run_ctl(socket_path: PathBuf, mut args: impl Iterator<Item = String>) -> Result<(), String> {
    let client = MdnsClient::new(socket_path);
    let sub = args.next().ok_or("missing ctl subcommand")?;
    match sub.as_str() {
        "ping" => {
            client.ping()?;
            println!("pong");
            Ok(())
        }
        "browse" => {
            let stype = args.next().ok_or("usage: ctl browse <service_type> [timeout_ms]")?;
            let ms: u64 = args
                .next()
                .map(|s| s.parse().map_err(|_| "invalid timeout_ms"))
                .transpose()?
                .unwrap_or(1000);
            let svcs = client.browse(&stype, Duration::from_millis(ms))?;
            println!(
                "{}",
                serde_json::to_string(&svcs).map_err(|e| e.to_string())?
            );
            Ok(())
        }
        "resolve" => {
            let host = args.next().ok_or("usage: ctl resolve <hostname> [timeout_ms]")?;
            let ms: u64 = args
                .next()
                .map(|s| s.parse().map_err(|_| "invalid timeout_ms"))
                .transpose()?
                .unwrap_or(1000);
            match client.resolve_host(&host, Duration::from_millis(ms))? {
                Some(ip) => println!("{ip}"),
                None => println!("null"),
            }
            Ok(())
        }
        "register" => {
            let label = args.next().ok_or("missing instance_label")?;
            let stype = args.next().ok_or("missing service_type")?;
            let host = args.next().ok_or("missing hostname")?;
            let ip: Ipv4Addr = args
                .next()
                .ok_or("missing ip")?
                .parse()
                .map_err(|_| "invalid IPv4 address")?;
            let port: u16 = args
                .next()
                .ok_or("missing port")?
                .parse()
                .map_err(|_| "invalid port")?;
            let txt: Vec<String> = args.collect();
            client.register(ServiceRegistration {
                instance_label: label,
                service_type: stype,
                subtypes: Vec::new(),
                hostname: host,
                ip,
                port,
                txt,
                ttl: 120,
            })?;
            println!("ok");
            Ok(())
        }
        "unregister" => {
            let inst = args.next().ok_or("usage: ctl unregister <instance_name>")?;
            client.unregister(&inst)?;
            println!("ok");
            Ok(())
        }
        "list" => {
            let stype = args.next();
            let svcs = client.list_services(stype.as_deref())?;
            println!(
                "{}",
                serde_json::to_string(&svcs).map_err(|e| e.to_string())?
            );
            Ok(())
        }
        other => Err(format!("unknown ctl subcommand: {other}")),
    }
}

fn main() {
    let mut socket_path = default_socket_path();
    let mut target_override: Option<SocketAddrV4> = std::env::var("RENKU_MDNSD_TARGET")
        .ok()
        .and_then(|v| v.parse().ok());
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--socket" => {
                if let Some(val) = args.next() {
                    socket_path = PathBuf::from(val);
                } else {
                    eprintln!("Missing value for --socket");
                    std::process::exit(2);
                }
            }
            "--target" => {
                let Some(val) = args.next() else {
                    eprintln!("Missing value for --target");
                    std::process::exit(2);
                };
                match val.parse::<SocketAddrV4>() {
                    Ok(addr) => target_override = Some(addr),
                    Err(_) => {
                        eprintln!("Invalid --target <ip:port>: {val}");
                        std::process::exit(2);
                    }
                }
            }
            "ctl" => {
                if let Err(e) = run_ctl(socket_path, args) {
                    eprintln!("ctl error: {e}");
                    std::process::exit(1);
                }
                return;
            }
            "--help" | "-h" => {
                print_usage();
                return;
            }
            other => {
                eprintln!("Unknown argument: {other}");
                std::process::exit(2);
            }
        }
    }

    log_info(
        "mdnsd",
        &format!(
            "starting renku-mdnsd (socket={}, log={})",
            socket_path.display(),
            default_log_path().display()
        ),
    );

    let mut transport = match UdpMdnsTransport::bind(None) {
        Ok(t) => t,
        Err(e) => {
            log_error("mdnsd", &format!("UDP bind failed: {e}"));
            std::process::exit(1);
        }
    };
    if let Some(target) = target_override {
        transport = match transport.with_target(target) {
            Ok(t) => t,
            Err(e) => {
                log_error("mdnsd", &format!("invalid mDNS target: {e}"));
                std::process::exit(2);
            }
        };
    }

    let handle = match spawn_daemon(socket_path.clone(), transport) {
        Ok(h) => h,
        Err(e) => {
            log_error("mdnsd", &format!("daemon startup failed: {e}"));
            std::process::exit(1);
        }
    };

    log_info(
        "mdnsd",
        &format!("listening on {}", socket_path.display()),
    );
    loop {
        std::thread::sleep(Duration::from_secs(60));
        if handle
            .stop_flag
            .load(std::sync::atomic::Ordering::SeqCst)
        {
            break;
        }
    }
}
