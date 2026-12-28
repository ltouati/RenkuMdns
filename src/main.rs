// Copyright 2026, RenkuOS Contributors.
// SPDX-License-Identifier: MIT

#![forbid(unsafe_code)]

use renku_mdns::daemon::{UdpMdnsTransport, spawn_daemon};
use renku_mdns::ipc::default_socket_path;
use renku_mdns::log::{default_log_path, log_error, log_info};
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

    log_info(
        "mdnsd",
        &format!(
            "starting renku-mdnsd (socket={}, log={})",
            socket_path.display(),
            default_log_path().display()
        ),
    );

    let transport = match UdpMdnsTransport::bind(None) {
        Ok(t) => t,
        Err(e) => {
            log_error("mdnsd", &format!("UDP bind failed: {e}"));
            std::process::exit(1);
        }
    };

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
