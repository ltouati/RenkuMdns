// Copyright 2026, RenkuOS Contributors.
// SPDX-License-Identifier: MIT

#![forbid(unsafe_code)]

use std::fs::OpenOptions;
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

const MAX_LOG_BYTES: u64 = 1024 * 1024; // 1 MiB
static LOG_LOCK: Mutex<()> = Mutex::new(());

pub fn default_log_path() -> PathBuf {
    if let Ok(p) = std::env::var("RENKU_MDNSD_LOG")
        && !p.is_empty()
    {
        return PathBuf::from(p);
    }
    if let Ok(home) = std::env::var("HOME")
        && !home.is_empty()
    {
        let haiku_var = PathBuf::from(&home).join("config/var");
        if PathBuf::from(&home).join("config/settings").exists() {
            return haiku_var.join("log/renku-mdnsd.log");
        }
        return PathBuf::from(home).join(".cache/renku-log/renku-mdnsd.log");
    }
    PathBuf::from("/boot/home/config/var/log/renku-mdnsd.log")
}

fn format_utc_timestamp() -> String {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let secs = dur.as_secs();
    let millis = dur.subsec_millis();
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let hour = rem / 3600;
    let min = (rem % 3600) / 60;
    let sec = rem % 60;
    // Civil date from days since 1970-01-01 (Howard Hinnant's algorithm)
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    format!("{year:04}-{m:02}-{d:02} {hour:02}:{min:02}:{sec:02}.{millis:03}Z")
}

fn sanitize_line(raw: &str) -> String {
    raw.chars()
        .map(|c| if c == '\n' || c == '\r' { ' ' } else { c })
        .filter(|c| !c.is_control())
        .take(1024)
        .collect()
}

pub fn append_log_to(path: &Path, level: &str, component: &str, msg: &str) {
    let _guard = LOG_LOCK.lock().ok();
    let line = format!(
        "[{}] [{}] [{}] {}\n",
        format_utc_timestamp(),
        level,
        component,
        sanitize_line(msg)
    );
    eprint!("{line}");

    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        if let Ok(meta) = std::fs::symlink_metadata(parent) {
            if meta.file_type().is_symlink() {
                return;
            }
        } else {
            if std::fs::create_dir_all(parent).is_err() {
                return;
            }
            let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
        }
    }

    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return;
        }
        if meta.len() >= MAX_LOG_BYTES {
            let rotated = path.with_extension("log.1");
            let _ = std::fs::rename(path, rotated);
        }
    }

    if let Ok(mut file) = OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .open(path)
    {
        let _ = file.write_all(line.as_bytes());
    }
}

pub fn log_info(component: &str, msg: &str) {
    append_log_to(&default_log_path(), "INFO", component, msg);
}

pub fn log_warn(component: &str, msg: &str) {
    append_log_to(&default_log_path(), "WARN", component, msg);
}

pub fn log_error(component: &str, msg: &str) {
    append_log_to(&default_log_path(), "ERROR", component, msg);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn writes_sanitized_log_lines_and_refuses_symlinks() {
        let dir = std::env::temp_dir().join(format!("renku-mdns-log-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let log_path = dir.join("mdnsd.log");
        append_log_to(&log_path, "INFO", "mdnsd", "hello\nworld");
        let content = std::fs::read_to_string(&log_path).expect("read log");
        assert!(content.contains("[INFO] [mdnsd] hello world\n"));

        // Symlink log target must be ignored safely
        let target = dir.join("real.txt");
        std::fs::write(&target, "untouched").unwrap();
        let link = dir.join("link.log");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        append_log_to(&link, "ERROR", "mdnsd", "should not overwrite");
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "untouched");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
