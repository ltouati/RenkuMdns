// Copyright 2026, RenkuOS Contributors.
// SPDX-License-Identifier: MIT

#![forbid(unsafe_code)]

use renku_mdns::daemon::{UdpMdnsTransport, spawn_daemon};
use renku_mdns::ipc::default_socket_path;
use std::path::PathBuf;
use std::time::Duration;

fn main() {
    let mut socket_path = default_socket_path();
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--socket" => {
                if let Some(val) = args.next() {
                    socket_path = PathBuf::from(val);
                }
            }
            "--help" | "-h" => {
                println!("Usage: renku-mdnsd [--socket <path>]");
                return;
            }
            other => {
                eprintln!("Unknown argument: {other}");
                std::process::exit(2);
            }
        }
    }

    let transport = match UdpMdnsTransport::bind(None) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("renku-mdnsd: {e}");
            std::process::exit(1);
        }
    };

    let handle = match spawn_daemon(socket_path.clone(), transport) {
        Ok(h) => h,
        Err(e) => {
            eprintln!("renku-mdnsd: {e}");
            std::process::exit(1);
        }
    };

    eprintln!("renku-mdnsd listening on {}", socket_path.display());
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
