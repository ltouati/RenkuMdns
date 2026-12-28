// Copyright 2026, RenkuOS Contributors.
// SPDX-License-Identifier: MIT

#![forbid(unsafe_code)]

use std::ffi::OsString;
use std::fs::OpenOptions;
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

const MAX_LOG_BYTES: u64 = 1024 * 1024; // 1 MiB
static LOG_LOCK: Mutex<()> = Mutex::new(());

/// Platform `O_NOFOLLOW` flag so log file opens fail atomically on symlinks
/// without a check-then-open TOCTOU race.
#[cfg(target_os = "haiku")]
const O_NOFOLLOW_FLAG: i32 = 0x0008_0000; // headers/posix/fcntl.h
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "x86", target_arch = "riscv64")
))]
const O_NOFOLLOW_FLAG: i32 = 0o400_000;
#[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")))]
const O_NOFOLLOW_FLAG: i32 = 0o100_000;
#[cfg(target_os = "macos")]
const O_NOFOLLOW_FLAG: i32 = 0x0100;
#[cfg(not(any(
    target_os = "haiku",
    target_os = "macos",
    all(
        target_os = "linux",
        any(
            target_arch = "x86_64",
            target_arch = "x86",
            target_arch = "riscv64",
            target_arch = "aarch64",
            target_arch = "arm"
        )
    )
)))]
const O_NOFOLLOW_FLAG: i32 = 0;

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

/// Computes the rotated log path by appending `.1` to the filename (works for
/// both `.log` and extensionless custom paths).
pub fn rotated_log_path(path: &Path) -> PathBuf {
    let mut os = OsString::from(path.as_os_str());
    os.push(".1");
    PathBuf::from(os)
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

pub fn append_log_to_with_limit(
    path: &Path,
    level: &str,
    component: &str,
    msg: &str,
    max_log_bytes: u64,
) {
    let _guard = LOG_LOCK.lock().ok();
    let line = format!(
        "[{}] [{}] [{}] {}\n",
        format_utc_timestamp(),
        sanitize_line(level),
        sanitize_line(component),
        sanitize_line(msg)
    );
    eprint!("{line}");

    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        if let Ok(meta) = std::fs::symlink_metadata(parent) {
            if meta.file_type().is_symlink() || !meta.is_dir() {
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
        if meta.file_type().is_symlink() || !meta.is_file() {
            return;
        }
        if max_log_bytes > 0 && meta.len() >= max_log_bytes {
            let rotated = rotated_log_path(path);
            let rotated_unsafe = std::fs::symlink_metadata(&rotated)
                .is_ok_and(|m| m.file_type().is_symlink() || m.is_dir());
            if !rotated_unsafe {
                let _ = std::fs::rename(path, &rotated);
            }
        }
    }

    let mut opts = OpenOptions::new();
    opts.create(true).append(true).mode(0o600);
    if O_NOFOLLOW_FLAG != 0 {
        opts.custom_flags(O_NOFOLLOW_FLAG);
    }
    if let Ok(mut file) = opts.open(path) {
        let _ = file.write_all(line.as_bytes());
    }
}

pub fn append_log_to(path: &Path, level: &str, component: &str, msg: &str) {
    append_log_to_with_limit(path, level, component, msg, MAX_LOG_BYTES);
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

        // Symlink log target must be ignored safely (and O_NOFOLLOW must reject direct open)
        let target = dir.join("real.txt");
        std::fs::write(&target, "untouched").unwrap();
        let link = dir.join("link.log");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        append_log_to(&link, "ERROR", "mdnsd", "should not overwrite");
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "untouched");
        if O_NOFOLLOW_FLAG != 0 {
            let direct = OpenOptions::new()
                .create(true)
                .append(true)
                .custom_flags(O_NOFOLLOW_FLAG)
                .open(&link);
            assert!(direct.is_err(), "O_NOFOLLOW must reject symlink open");
        }

        // Symlink parent directory must be refused
        let real_sub = dir.join("real_sub");
        std::fs::create_dir_all(&real_sub).unwrap();
        let link_sub = dir.join("link_sub");
        std::os::unix::fs::symlink(&real_sub, &link_sub).unwrap();
        append_log_to(&link_sub.join("child.log"), "INFO", "mdnsd", "blocked");
        assert!(!real_sub.join("child.log").exists());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rotates_extensionless_paths_and_refuses_symlink_rotation_target() {
        let dir = std::env::temp_dir().join(format!("renku-mdns-rot-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);

        // Extensionless log path rotates to <path>.1
        let custom = dir.join("mylog");
        assert_eq!(rotated_log_path(&custom), dir.join("mylog.1"));
        assert_eq!(rotated_log_path(&dir.join("a.log")), dir.join("a.log.1"));

        append_log_to_with_limit(&custom, "INFO", "mdnsd", "first-entry", 16);
        append_log_to_with_limit(&custom, "INFO", "mdnsd", "second-entry", 16);
        assert!(dir.join("mylog.1").exists(), "expected rotated .1 file");
        let rotated = std::fs::read_to_string(dir.join("mylog.1")).unwrap();
        assert!(rotated.contains("first-entry"));
        let current = std::fs::read_to_string(&custom).unwrap();
        assert!(current.contains("second-entry"));

        // If rotated target is a symlink, rotation must not replace/follow it
        let victim = dir.join("victim.txt");
        std::fs::write(&victim, "keep").unwrap();
        let protected = dir.join("prot.log");
        let prot_rot = dir.join("prot.log.1");
        std::os::unix::fs::symlink(&victim, &prot_rot).unwrap();
        append_log_to_with_limit(&protected, "INFO", "mdnsd", "line-one", 8);
        append_log_to_with_limit(&protected, "INFO", "mdnsd", "line-two", 8);
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "keep");
        assert!(
            std::fs::symlink_metadata(&prot_rot)
                .unwrap()
                .file_type()
                .is_symlink()
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
