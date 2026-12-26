use crate::utils::elevation::is_elevated;
use crate::utils::fs_utils::app_data_dir;
use chrono::Utc;
use std::ffi::OsStr;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use windows::core::PCWSTR;
use windows::Win32::UI::WindowsAndMessaging::{MessageBoxW, MB_ICONERROR, MB_OK};

const MAX_CRASH_LOG_BYTES: u64 = 256 * 1024;
static EXITING_CLEANLY: AtomicBool = AtomicBool::new(false);

pub fn mark_exiting() {
    EXITING_CLEANLY.store(true, Ordering::Relaxed);
}

pub fn default_crash_log_path() -> PathBuf {
    app_data_dir().join("crash.log")
}

/// Appends a formatted crash entry to `path`, trimming cleanly on an `\n===== ` entry boundary
/// when the log exceeds `max_bytes` so the file stays readable and never starts mid-line.
pub fn append_crash_entry_to(path: &Path, summary: &str, max_bytes: u64) {
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    if let Ok(meta) = fs::metadata(path) {
        if meta.len() > max_bytes {
            if let Ok(old) = fs::read_to_string(path) {
                let half = old.len() / 2;
                let cut_start = old
                    .char_indices()
                    .find(|(idx, _)| *idx >= half)
                    .map(|(idx, _)| idx)
                    .unwrap_or(old.len());
                let slice = &old[cut_start..];
                let trimmed = if let Some(pos) = slice.find("\n===== ") {
                    &slice[pos + 1..]
                } else if let Some(pos) = slice.find('\n') {
                    &slice[pos + 1..]
                } else {
                    slice
                };
                let _ = fs::write(path, trimmed);
            }
        }
    }

    let now = Utc::now().format("%Y-%m-%d %H:%M:%S UTC");
    let entry = format!(
        "===== {now} · WinMedic v{}\nOS: {} ({}) · admin: {}\n{}\n\n",
        env!("CARGO_PKG_VERSION"),
        std::env::consts::OS,
        std::env::consts::ARCH,
        if is_elevated() { "yes" } else { "no" },
        summary.trim()
    );

    if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(path) {
        let _ = f.write_all(entry.as_bytes());
    }
}

fn to_wide(s: &str) -> Vec<u16> {
    OsStr::new(s)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

/// Installs a native Rust panic hook that writes diagnostics to `%LOCALAPPDATA%\WinMedic\crash.log`
/// (stays strictly local on this PC) and shows a native `MessageBoxW` when not shutting down.
pub fn install_panic_hook() {
    let prev = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let loc = info
            .location()
            .map(|l| format!("{}:{}:{}", l.file(), l.line(), l.column()))
            .unwrap_or_else(|| "unknown location".to_string());
        let payload = if let Some(s) = info.payload().downcast_ref::<&str>() {
            (*s).to_string()
        } else if let Some(s) = info.payload().downcast_ref::<String>() {
            s.clone()
        } else {
            "Unexpected panic".to_string()
        };
        let summary = format!("Location: {loc}\nMessage: {payload}");
        let log_path = default_crash_log_path();
        append_crash_entry_to(&log_path, &summary, MAX_CRASH_LOG_BYTES);

        if !EXITING_CLEANLY.load(Ordering::Relaxed) {
            let text = format!(
                "WinMedic encountered an unexpected error and had to close.\n\n{payload}\n\nDetails were saved locally to:\n{}\n(Nothing is sent over the network.)",
                log_path.display()
            );
            let t_w = to_wide(&text);
            let cap_w = to_wide("WinMedic Crash Report");
            unsafe {
                let _ = MessageBoxW(
                    None,
                    PCWSTR(t_w.as_ptr()),
                    PCWSTR(cap_w.as_ptr()),
                    MB_OK | MB_ICONERROR,
                );
            }
        }
        prev(info);
    }));
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    #[test]
    fn test_crash_log_trims_on_entry_boundary_in_temp_dir() {
        let tmp = std::env::temp_dir().join(format!("winmedic_crash_{}", Uuid::new_v4()));
        fs::create_dir_all(&tmp).unwrap();
        let file = tmp.join("crash.log");

        for i in 0..20 {
            append_crash_entry_to(&file, &format!("Sample panic entry #{i}: detail line"), 1024);
        }

        let content = fs::read_to_string(&file).unwrap();
        assert!(content.starts_with("===== "), "trimmed log must start cleanly at an entry header");
        assert!(content.contains("Sample panic entry #19"));

        let _ = fs::remove_dir_all(&tmp);
    }
}
