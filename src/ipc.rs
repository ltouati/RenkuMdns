// Copyright 2026, RenkuOS Contributors.
// SPDX-License-Identifier: MIT

#![forbid(unsafe_code)]

use crate::cache::ResolvedService;
use crate::wire::ServiceRegistration;
use serde::{Deserialize, Serialize};
use std::io::{Read, Write};
use std::net::Ipv4Addr;
use std::path::PathBuf;

pub const MAX_IPC_FRAME_BYTES: usize = 64 * 1024;
pub const DEFAULT_SOCKET_NAME: &str = "renku-mdnsd.sock";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum IpcRequest {
    Ping,
    Browse {
        service_type: String,
        timeout_ms: u32,
    },
    ResolveHost {
        hostname: String,
        timeout_ms: u32,
    },
    Register {
        service: ServiceRegistration,
    },
    Unregister {
        instance_name: String,
    },
    ListServices {
        service_type: Option<String>,
    },
    Shutdown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum IpcResponse {
    Ok,
    Pong,
    Services { services: Vec<ResolvedService> },
    Host { hostname: String, ip: Option<Ipv4Addr> },
    Error { message: String },
}

/// Returns a user-private runtime directory for RenkuOS daemon sockets (never directly in `/tmp`).
pub fn private_runtime_dir() -> PathBuf {
    if let Ok(xdg) = std::env::var("XDG_RUNTIME_DIR")
        && !xdg.is_empty()
    {
        return PathBuf::from(xdg).join("renku");
    }
    if let Ok(home) = std::env::var("HOME")
        && !home.is_empty()
    {
        let haiku_settings = PathBuf::from(&home).join("config/settings");
        if haiku_settings.exists() {
            return PathBuf::from(&home).join("config/var/run/renku");
        }
        return PathBuf::from(home).join(".cache/renku-run");
    }
    PathBuf::from("/boot/home/config/var/run/renku")
}

pub fn default_socket_path() -> PathBuf {
    if let Ok(p) = std::env::var("RENKU_MDNSD_SOCKET")
        && !p.is_empty()
    {
        return PathBuf::from(p);
    }
    private_runtime_dir().join(DEFAULT_SOCKET_NAME)
}

pub fn write_frame<W: Write, T: Serialize>(writer: &mut W, msg: &T) -> Result<(), String> {
    let payload = serde_json::to_vec(msg).map_err(|e| format!("IPC serialize error: {e}"))?;
    if payload.is_empty() || payload.len() > MAX_IPC_FRAME_BYTES {
        return Err("IPC frame exceeds MAX_IPC_FRAME_BYTES".into());
    }
    let len = payload.len() as u32;
    writer
        .write_all(&len.to_be_bytes())
        .map_err(|e| format!("IPC write length error: {e}"))?;
    writer
        .write_all(&payload)
        .map_err(|e| format!("IPC write payload error: {e}"))?;
    writer
        .flush()
        .map_err(|e| format!("IPC flush error: {e}"))?;
    Ok(())
}

pub fn read_frame<R: Read, T: for<'de> Deserialize<'de>>(reader: &mut R) -> Result<T, String> {
    let mut len_buf = [0u8; 4];
    reader
        .read_exact(&mut len_buf)
        .map_err(|e| format!("IPC read length error: {e}"))?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 || len > MAX_IPC_FRAME_BYTES {
        return Err(format!("invalid IPC frame length: {len}"));
    }
    let mut payload = vec![0u8; len];
    reader
        .read_exact(&mut payload)
        .map_err(|e| format!("IPC read payload error: {e}"))?;
    serde_json::from_slice(&payload).map_err(|e| format!("IPC deserialize error: {e}"))
}
