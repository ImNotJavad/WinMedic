use crate::models::{
    CommandExecutionRecord, DebugSnapshot, DebugStreamEvent, IpcCallRecord, ScanProfileEntry,
    SkippedItemRecord, SystemOverview,
};
use chrono::Utc;
use serde_json::{json, Value};
use std::collections::VecDeque;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use uuid::Uuid;

pub const MAX_IPC_RECORDS: usize = 500;
pub const MAX_PROFILE_RECORDS: usize = 500;
pub const MAX_SKIPPED_RECORDS: usize = 500;
pub const MAX_COMMAND_RECORDS: usize = 200;
pub const MAX_COMMAND_OUTPUT_BYTES: usize = 64 * 1024;
pub const MAX_LOG_FILE_BYTES: u64 = 5 * 1024 * 1024;
pub const MAX_LOG_BACKUPS: usize = 3;

type EmitterFn = Arc<dyn Fn(DebugStreamEvent) + Send + Sync>;

pub struct DebugHub {
    verbose: AtomicBool,
    log_dir: Mutex<Option<PathBuf>>,
    settings_path: Mutex<Option<PathBuf>>,
    file_lock: Mutex<()>,
    emitter: Mutex<Option<EmitterFn>>,
    ipc_calls: Mutex<VecDeque<IpcCallRecord>>,
    profiler_entries: Mutex<VecDeque<ScanProfileEntry>>,
    skipped_items: Mutex<VecDeque<SkippedItemRecord>>,
    command_executions: Mutex<VecDeque<CommandExecutionRecord>>,
}

static GLOBAL_DEBUG_HUB: OnceLock<Arc<DebugHub>> = OnceLock::new();

impl Default for DebugHub {
    fn default() -> Self {
        Self::new()
    }
}

impl DebugHub {
    pub fn new() -> Self {
        Self {
            verbose: AtomicBool::new(false),
            log_dir: Mutex::new(None),
            settings_path: Mutex::new(None),
            file_lock: Mutex::new(()),
            emitter: Mutex::new(None),
            ipc_calls: Mutex::new(VecDeque::with_capacity(MAX_IPC_RECORDS)),
            profiler_entries: Mutex::new(VecDeque::with_capacity(MAX_PROFILE_RECORDS)),
            skipped_items: Mutex::new(VecDeque::with_capacity(MAX_SKIPPED_RECORDS)),
            command_executions: Mutex::new(VecDeque::with_capacity(MAX_COMMAND_RECORDS)),
        }
    }

    pub fn global() -> &'static Arc<DebugHub> {
        GLOBAL_DEBUG_HUB.get_or_init(|| Arc::new(DebugHub::new()))
    }

    /// Enables file logging to `log_dir/debug.log` (disabled by default so `cargo test` never mutates `%LOCALAPPDATA%`).
    pub fn enable_file_logging(&self, log_dir: PathBuf) {
        let _ = fs::create_dir_all(&log_dir);
        if let Ok(mut guard) = self.log_dir.lock() {
            *guard = Some(log_dir);
        }
    }

    /// Enables reading/writing `verbose_debug` in the given `settings.json` path.
    pub fn enable_settings_persistence(&self, settings_path: PathBuf) {
        if let Some(parent) = settings_path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let persisted = load_verbose_debug_from(&settings_path);
        self.verbose.store(persisted, Ordering::Relaxed);
        if let Ok(mut guard) = self.settings_path.lock() {
            *guard = Some(settings_path);
        }
    }

    pub fn set_emitter<F>(&self, emitter: F)
    where
        F: Fn(DebugStreamEvent) + Send + Sync + 'static,
    {
        if let Ok(mut guard) = self.emitter.lock() {
            *guard = Some(Arc::new(emitter));
        }
    }

    pub fn is_verbose(&self) -> bool {
        self.verbose.load(Ordering::Relaxed)
    }

    pub fn set_verbose_debug(&self, enabled: bool) -> bool {
        self.verbose.store(enabled, Ordering::Relaxed);
        if let Ok(guard) = self.settings_path.lock() {
            if let Some(ref path) = *guard {
                let _ = save_verbose_debug_to(path, enabled);
            }
        }
        self.log_line(
            "INFO",
            "DebugHub",
            &format!("Verbose debug mode set to {enabled}"),
        );
        enabled
    }

    fn emit_event(&self, event: DebugStreamEvent) {
        let cb = self.emitter.lock().ok().and_then(|g| g.clone());
        if let Some(f) = cb {
            f(event);
        }
    }

    pub fn log_line(&self, level: &str, component: &str, message: &str) {
        let dir_opt = self.log_dir.lock().ok().and_then(|g| g.clone());
        let Some(dir) = dir_opt else {
            return;
        };
        let ts = Utc::now().to_rfc3339();
        let clean_msg = message.replace('\r', " ").replace('\n', " | ");
        let line = format!("[{ts}] [{level}] [{component}] {clean_msg}");
        let _guard = self.file_lock.lock();
        let _ = append_log_line_with_limit(&dir, &line, MAX_LOG_FILE_BYTES);
    }

    pub fn log_verbose(&self, component: &str, message: &str) {
        if self.is_verbose() {
            self.log_line("DEBUG", component, message);
        }
    }

    pub fn record_ipc(
        &self,
        command: &str,
        input_summary: String,
        duration_ms: u64,
        success: bool,
        error: Option<String>,
    ) {
        // Loop-free rule: exclude polling/clearing commands from stream emission & recorder
        if matches!(command, "get_debug_snapshot" | "clear_debug_buffers") {
            return;
        }

        let rec = IpcCallRecord {
            id: Uuid::new_v4().to_string(),
            timestamp: Utc::now().to_rfc3339(),
            command: command.to_string(),
            input_summary,
            duration_ms,
            success,
            error,
        };

        if let Ok(mut buf) = self.ipc_calls.lock() {
            push_bounded(&mut buf, rec.clone(), MAX_IPC_RECORDS);
        }

        let status = if rec.success { "OK" } else { "ERR" };
        self.log_line(
            if rec.success { "INFO" } else { "WARN" },
            "IPC",
            &format!(
                "{} ({}ms) [{}] input={} err={}",
                rec.command,
                rec.duration_ms,
                status,
                rec.input_summary,
                rec.error.as_deref().unwrap_or("-")
            ),
        );

        self.emit_event(DebugStreamEvent::Ipc(rec));
    }

    pub fn record_profile(&self, entry: ScanProfileEntry) {
        if let Ok(mut buf) = self.profiler_entries.lock() {
            push_bounded(&mut buf, entry.clone(), MAX_PROFILE_RECORDS);
        }

        self.log_line(
            "INFO",
            "Profiler",
            &format!(
                "{}::{} took {}ms (items={}, thread={})",
                entry.scanner, entry.step, entry.duration_ms, entry.items_found, entry.thread_name
            ),
        );

        self.emit_event(DebugStreamEvent::Profile(entry));
    }

    pub fn record_skipped(&self, record: SkippedItemRecord) {
        if let Ok(mut buf) = self.skipped_items.lock() {
            push_bounded(&mut buf, record.clone(), MAX_SKIPPED_RECORDS);
        }

        let code_str = record
            .os_error_code
            .map(|c| format!("OS Error {c}"))
            .unwrap_or_else(|| "OS Error ?".to_string());
        let lock_str = match (&record.locking_process, record.locking_pid) {
            (Some(p), Some(pid)) => format!(" locked_by={p}({pid})"),
            (Some(p), None) => format!(" locked_by={p}"),
            _ => String::new(),
        };
        self.log_line(
            "WARN",
            "Skipped",
            &format!(
                "[{}] {} -> {}: {}{} reboot_scheduled={}",
                record.operation,
                record.path_or_key,
                code_str,
                record.os_error_message,
                lock_str,
                record.scheduled_for_reboot
            ),
        );

        self.emit_event(DebugStreamEvent::Skipped(record));
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record_command(
        &self,
        program: &str,
        args: &[&str],
        duration_ms: u64,
        exit_code: i32,
        success: bool,
        stdout: &str,
        stderr: &str,
    ) {
        let rec = CommandExecutionRecord {
            id: Uuid::new_v4().to_string(),
            timestamp: Utc::now().to_rfc3339(),
            program: program.to_string(),
            args: args.iter().map(|s| s.to_string()).collect(),
            duration_ms,
            exit_code,
            success,
            stdout: truncate_utf8(stdout, MAX_COMMAND_OUTPUT_BYTES),
            stderr: truncate_utf8(stderr, MAX_COMMAND_OUTPUT_BYTES),
        };

        if let Ok(mut buf) = self.command_executions.lock() {
            push_bounded(&mut buf, rec.clone(), MAX_COMMAND_RECORDS);
        }

        let level = if rec.success { "INFO" } else { "WARN" };
        if self.is_verbose() {
            self.log_line(
                level,
                "Cmd",
                &format!(
                    "{} {:?} -> exit={} ({}ms)",
                    rec.program, rec.args, rec.exit_code, rec.duration_ms
                ),
            );
        } else {
            self.log_line(
                level,
                "Cmd",
                &format!(
                    "{} (args={}) -> exit={} ({}ms)",
                    rec.program,
                    rec.args.len(),
                    rec.exit_code,
                    rec.duration_ms
                ),
            );
        }

        self.emit_event(DebugStreamEvent::Command(rec));
    }

    pub fn clear_buffers(&self) {
        if let Ok(mut b) = self.ipc_calls.lock() {
            b.clear();
        }
        if let Ok(mut b) = self.profiler_entries.lock() {
            b.clear();
        }
        if let Ok(mut b) = self.skipped_items.lock() {
            b.clear();
        }
        if let Ok(mut b) = self.command_executions.lock() {
            b.clear();
        }
        self.log_line("INFO", "DebugHub", "Cleared in-memory debug buffers.");
    }

    pub fn snapshot(&self) -> DebugSnapshot {
        let log_path = self
            .log_dir
            .lock()
            .ok()
            .and_then(|g| g.as_ref().map(|d| d.join("debug.log")));
        let log_file_size_bytes = log_path
            .as_ref()
            .and_then(|p| fs::metadata(p).ok().map(|m| m.len()))
            .unwrap_or(0);
        let log_file_path = log_path
            .map(|p| p.to_string_lossy().to_string())
            .unwrap_or_default();

        let ipc_calls = self
            .ipc_calls
            .lock()
            .map(|b| b.iter().cloned().collect())
            .unwrap_or_default();
        let profiler_entries = self
            .profiler_entries
            .lock()
            .map(|b| b.iter().cloned().collect())
            .unwrap_or_default();
        let skipped_items = self
            .skipped_items
            .lock()
            .map(|b| b.iter().cloned().collect())
            .unwrap_or_default();
        let command_executions = self
            .command_executions
            .lock()
            .map(|b| b.iter().cloned().collect())
            .unwrap_or_default();

        DebugSnapshot {
            verbose_debug: self.is_verbose(),
            log_file_path,
            log_file_size_bytes,
            ipc_calls,
            profiler_entries,
            skipped_items,
            command_executions,
        }
    }
}

fn push_bounded<T>(buf: &mut VecDeque<T>, item: T, max: usize) {
    if buf.len() >= max {
        buf.pop_front();
    }
    buf.push_back(item);
}

fn truncate_utf8(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_string();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    let mut out = s[..end].to_string();
    out.push_str("\n...[truncated at 64 KB]");
    out
}

pub fn load_verbose_debug_from(path: &Path) -> bool {
    let Ok(data) = fs::read_to_string(path) else {
        return false;
    };
    let Ok(val) = serde_json::from_str::<Value>(&data) else {
        return false;
    };
    val.get("verbose_debug")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
}

pub fn save_verbose_debug_to(path: &Path, enabled: bool) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("Failed to create settings dir: {e}"))?;
    }
    let mut obj = fs::read_to_string(path)
        .ok()
        .and_then(|s| serde_json::from_str::<Value>(&s).ok())
        .and_then(|v| v.as_object().cloned())
        .unwrap_or_default();
    obj.insert("verbose_debug".to_string(), Value::Bool(enabled));
    let json = serde_json::to_string_pretty(&Value::Object(obj))
        .map_err(|e| format!("Failed to serialize settings: {e}"))?;
    fs::write(path, json).map_err(|e| format!("Failed to write settings: {e}"))
}

pub fn append_log_line_with_limit(log_dir: &Path, line: &str, max_bytes: u64) -> Result<(), String> {
    fs::create_dir_all(log_dir).map_err(|e| format!("Failed to create log dir: {e}"))?;
    let active = log_dir.join("debug.log");
    let line_bytes = line.len() as u64 + 1;

    if let Ok(meta) = fs::metadata(&active) {
        if meta.len().saturating_add(line_bytes) > max_bytes && meta.len() > 0 {
            rotate_logs(log_dir, MAX_LOG_BACKUPS);
        }
    }

    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&active)
        .map_err(|e| format!("Failed to open debug.log: {e}"))?;
    writeln!(file, "{line}").map_err(|e| format!("Failed to write debug.log: {e}"))
}

fn rotate_logs(log_dir: &Path, max_backups: usize) {
    let oldest = log_dir.join(format!("debug.log.{max_backups}"));
    if oldest.exists() {
        let _ = fs::remove_file(&oldest);
    }
    for i in (1..max_backups).rev() {
        let src = log_dir.join(format!("debug.log.{i}"));
        let dst = log_dir.join(format!("debug.log.{}", i + 1));
        if src.exists() {
            let _ = fs::rename(&src, &dst);
        }
    }
    let active = log_dir.join("debug.log");
    if active.exists() {
        let dst = log_dir.join("debug.log.1");
        let _ = fs::rename(&active, &dst);
    }
}

/// Builds a sanitized AI debug bundle (`"markdown"` or `"json"`) from `DebugHub::global()` (or a provided snapshot).
pub fn build_ai_debug_bundle(
    format: &str,
    overview: Option<&SystemOverview>,
) -> Result<String, String> {
    let snap = DebugHub::global().snapshot();
    build_ai_debug_bundle_from_snapshot(&snap, format, overview)
}

pub fn build_ai_debug_bundle_from_snapshot(
    snap: &DebugSnapshot,
    format: &str,
    overview: Option<&SystemOverview>,
) -> Result<String, String> {
    let raw = match format.trim().to_lowercase().as_str() {
        "json" => {
            let payload = json!({
                "app": "WinMedic",
                "app_version": env!("CARGO_PKG_VERSION"),
                "generated_at": Utc::now().to_rfc3339(),
                "system_overview": overview,
                "debug_snapshot": snap,
            });
            serde_json::to_string_pretty(&payload)
                .map_err(|e| format!("Failed to serialize debug bundle: {e}"))?
        }
        "markdown" | "md" => {
            let mut md = String::new();
            md.push_str("# WinMedic AI Debug Bundle\n\n");
            md.push_str(&format!("- **App Version**: v{}\n", env!("CARGO_PKG_VERSION")));
            md.push_str(&format!("- **Generated At**: {}\n", Utc::now().to_rfc3339()));
            md.push_str(&format!("- **Verbose Debug**: {}\n", snap.verbose_debug));
            if let Some(ov) = overview {
                md.push_str(&format!(
                    "- **OS**: {} {} (Build {})\n",
                    ov.os_name, ov.os_version, ov.os_build
                ));
                md.push_str(&format!("- **Admin Elevated**: {}\n", ov.is_admin));
                md.push_str(&format!("- **Pending Reboot**: {}\n", ov.pending_reboot));
            }
            md.push('\n');

            md.push_str(&format!("## IPC Calls ({})\n", snap.ipc_calls.len()));
            for c in snap.ipc_calls.iter().rev().take(40) {
                md.push_str(&format!(
                    "- `{}` ({}ms) ok={} input=`{}` err={}\n",
                    c.command,
                    c.duration_ms,
                    c.success,
                    c.input_summary,
                    c.error.as_deref().unwrap_or("none")
                ));
            }
            md.push('\n');

            md.push_str(&format!(
                "## Profiler Timings ({})\n",
                snap.profiler_entries.len()
            ));
            for p in snap.profiler_entries.iter().rev().take(50) {
                md.push_str(&format!(
                    "- `{}::{}`: {}ms (items={}, thread={})\n",
                    p.scanner, p.step, p.duration_ms, p.items_found, p.thread_name
                ));
            }
            md.push('\n');

            md.push_str(&format!(
                "## Skipped Items & OS Errors ({})\n",
                snap.skipped_items.len()
            ));
            for s in snap.skipped_items.iter().rev().take(50) {
                let code = s
                    .os_error_code
                    .map(|c| format!("OS Error {c}"))
                    .unwrap_or_else(|| "OS Error ?".to_string());
                let lock = s
                    .locking_process
                    .as_deref()
                    .map(|p| format!(" | locked_by={p} (pid={:?})", s.locking_pid))
                    .unwrap_or_default();
                md.push_str(&format!(
                    "- `[{}]` `{}` -> {}: {}{} (reboot_scheduled={})\n",
                    s.operation, s.path_or_key, code, s.os_error_message, lock, s.scheduled_for_reboot
                ));
            }
            md.push('\n');

            md.push_str(&format!(
                "## Command Executions ({})\n",
                snap.command_executions.len()
            ));
            for cmd in snap.command_executions.iter().rev().take(25) {
                md.push_str(&format!(
                    "### `{}` {:?} (exit={}, {}ms)\n",
                    cmd.program, cmd.args, cmd.exit_code, cmd.duration_ms
                ));
                if !cmd.stdout.trim().is_empty() {
                    md.push_str("```text\n");
                    md.push_str(cmd.stdout.trim());
                    md.push_str("\n```\n");
                }
                if !cmd.stderr.trim().is_empty() {
                    md.push_str("**stderr:**\n```text\n");
                    md.push_str(cmd.stderr.trim());
                    md.push_str("\n```\n");
                }
            }
            md
        }
        other => return Err(format!("Unsupported debug bundle format: {other}")),
    };

    Ok(sanitize_for_debug_bundle(&raw))
}

/// Sanitizes PII, user paths, hostnames, tokens, and non-loopback IPv4 addresses from debug bundles.
pub fn sanitize_for_debug_bundle(input: &str) -> String {
    let user_profile = std::env::var("USERPROFILE").unwrap_or_default();
    let username = std::env::var("USERNAME").unwrap_or_default();
    let hostname = std::env::var("COMPUTERNAME")
        .ok()
        .filter(|s| !s.is_empty())
        .or_else(sysinfo::System::host_name)
        .unwrap_or_default();
    sanitize_for_debug_bundle_with_env(input, &user_profile, &username, &hostname)
}

pub fn sanitize_for_debug_bundle_with_env(
    input: &str,
    user_profile: &str,
    username: &str,
    hostname: &str,
) -> String {
    let mut out = input.to_string();

    // 1. Replace %USERPROFILE% and C:\Users\<username> (including JSON-escaped backslashes `\\`)
    if !user_profile.trim().is_empty() {
        let norm_profile = user_profile.trim().trim_end_matches(['\\', '/']);
        out = replace_case_insensitive(&out, norm_profile, r"C:\Users\<USER>");
        let escaped_profile = norm_profile.replace('\\', "\\\\");
        if escaped_profile != norm_profile {
            out = replace_case_insensitive(&out, &escaped_profile, r"C:\\Users\\<USER>");
        }
        let fwd_profile = norm_profile.replace('\\', "/");
        if fwd_profile != norm_profile {
            out = replace_case_insensitive(&out, &fwd_profile, "C:/Users/<USER>");
        }
    }

    if !username.trim().is_empty() {
        let u = username.trim();
        let users_prefix = format!(r"C:\Users\{u}");
        out = replace_case_insensitive(&out, &users_prefix, r"C:\Users\<USER>");
        let users_prefix_esc = format!(r"C:\\Users\\{u}");
        out = replace_case_insensitive(&out, &users_prefix_esc, r"C:\\Users\\<USER>");
        let users_prefix_fwd = format!("C:/Users/{u}");
        out = replace_case_insensitive(&out, &users_prefix_fwd, "C:/Users/<USER>");

        // Replace standalone username occurrences when >= 3 chars and non-generic
        let low = u.to_lowercase();
        let generic = matches!(
            low.as_str(),
            "user" | "admin" | "administrator" | "system" | "default" | "public" | "local"
        );
        if u.len() >= 3 && !generic {
            out = replace_identifier_case_insensitive(&out, u, "<USER>");
        }
    }

    // 2. Replace machine hostname
    if hostname.trim().len() >= 3 {
        let h = hostname.trim();
        if !h.eq_ignore_ascii_case("localhost") {
            out = replace_identifier_case_insensitive(&out, h, "<HOST>");
        }
    }

    // 3. Redact Bearer / token / password / secret / apikey patterns
    out = redact_secrets(&out);

    // 4. Redact non-loopback IPv4 addresses while preserving 127.0.0.1, 0.0.0.0, and OS/app version dotted-quads
    out = redact_non_loopback_ipv4(&out);

    out
}

fn replace_case_insensitive(haystack: &str, needle: &str, replacement: &str) -> String {
    if needle.is_empty() || haystack.is_empty() {
        return haystack.to_string();
    }
    if needle.is_ascii() {
        let h_bytes = haystack.as_bytes();
        let n_bytes = needle.as_bytes();
        let n_len = n_bytes.len();
        if n_len > h_bytes.len() {
            return haystack.to_string();
        }
        let mut result = String::with_capacity(haystack.len());
        let mut last = 0usize;
        let mut idx = 0usize;
        while idx + n_len <= h_bytes.len() {
            if h_bytes[idx..idx + n_len].eq_ignore_ascii_case(n_bytes) {
                result.push_str(&haystack[last..idx]);
                result.push_str(replacement);
                idx += n_len;
                last = idx;
            } else {
                idx += 1;
            }
        }
        if last == 0 {
            return haystack.to_string();
        }
        result.push_str(&haystack[last..]);
        return result;
    }

    let needle_low = needle.to_lowercase();
    let (hay_low, byte_to_orig, orig_starts) = build_lowercase_map(haystack);
    if !hay_low.contains(&needle_low) {
        return haystack.to_string();
    }

    let mut result = String::with_capacity(haystack.len());
    let mut last_orig = 0usize;
    let mut search_from = 0usize;
    while let Some(rel_pos) = hay_low[search_from..].find(&needle_low) {
        let low_start = search_from + rel_pos;
        let low_end = low_start + needle_low.len();
        let valid_start = orig_starts[low_start];
        let valid_end = low_end == hay_low.len() || orig_starts[low_end];
        if valid_start && valid_end {
            let orig_start = byte_to_orig[low_start].0;
            let orig_end = byte_to_orig[low_end - 1].1;
            result.push_str(&haystack[last_orig..orig_start]);
            result.push_str(replacement);
            last_orig = orig_end;
            search_from = low_end;
        } else {
            let ch_len = hay_low[low_start..]
                .chars()
                .next()
                .map(|c| c.len_utf8())
                .unwrap_or(1);
            search_from = low_start + ch_len;
        }
    }
    result.push_str(&haystack[last_orig..]);
    result
}

fn build_lowercase_map(s: &str) -> (String, Vec<(usize, usize)>, Vec<bool>) {
    let mut lower = String::with_capacity(s.len());
    let mut byte_to_orig = Vec::with_capacity(s.len());
    let mut orig_starts = Vec::with_capacity(s.len());
    for (orig_start, ch) in s.char_indices() {
        let orig_end = orig_start + ch.len_utf8();
        let mut first_in_orig = true;
        for lc in ch.to_lowercase() {
            let lc_len = lc.len_utf8();
            lower.push(lc);
            for b in 0..lc_len {
                byte_to_orig.push((orig_start, orig_end));
                orig_starts.push(first_in_orig && b == 0);
            }
            first_in_orig = false;
        }
    }
    (lower, byte_to_orig, orig_starts)
}

fn replace_identifier_case_insensitive(haystack: &str, ident: &str, replacement: &str) -> String {
    if ident.is_empty() || haystack.is_empty() {
        return haystack.to_string();
    }
    let bytes = haystack.as_bytes();
    if ident.is_ascii() {
        let i_bytes = ident.as_bytes();
        let i_len = i_bytes.len();
        if i_len > bytes.len() {
            return haystack.to_string();
        }
        let mut result = String::with_capacity(haystack.len());
        let mut last = 0usize;
        let mut idx = 0usize;
        while idx + i_len <= bytes.len() {
            if bytes[idx..idx + i_len].eq_ignore_ascii_case(i_bytes) {
                let end = idx + i_len;
                let left_ok = idx == 0 || !is_ident_char(bytes[idx - 1]);
                let right_ok = end == bytes.len() || !is_ident_char(bytes[end]);
                let inside_angle =
                    idx > 0 && bytes[idx - 1] == b'<' && end < bytes.len() && bytes[end] == b'>';
                if left_ok && right_ok && !inside_angle {
                    result.push_str(&haystack[last..idx]);
                    result.push_str(replacement);
                    idx = end;
                    last = end;
                    continue;
                }
            }
            idx += 1;
        }
        if last == 0 {
            return haystack.to_string();
        }
        result.push_str(&haystack[last..]);
        return result;
    }

    let ident_low = ident.to_lowercase();
    let (hay_low, byte_to_orig, orig_starts) = build_lowercase_map(haystack);
    if !hay_low.contains(&ident_low) {
        return haystack.to_string();
    }

    let mut result = String::with_capacity(haystack.len());
    let mut last_orig = 0usize;
    let mut search_from = 0usize;
    while let Some(rel_pos) = hay_low[search_from..].find(&ident_low) {
        let low_start = search_from + rel_pos;
        let low_end = low_start + ident_low.len();
        let valid_start = orig_starts[low_start];
        let valid_end = low_end == hay_low.len() || orig_starts[low_end];
        if valid_start && valid_end {
            let orig_start = byte_to_orig[low_start].0;
            let orig_end = byte_to_orig[low_end - 1].1;
            let left_ok = orig_start == 0 || !is_ident_char(bytes[orig_start - 1]);
            let right_ok = orig_end == bytes.len() || !is_ident_char(bytes[orig_end]);
            let inside_angle = orig_start > 0
                && bytes[orig_start - 1] == b'<'
                && orig_end < bytes.len()
                && bytes[orig_end] == b'>';
            if left_ok && right_ok && !inside_angle {
                result.push_str(&haystack[last_orig..orig_start]);
                result.push_str(replacement);
                last_orig = orig_end;
                search_from = low_end;
                continue;
            }
        }
        let ch_len = hay_low[low_start..]
            .chars()
            .next()
            .map(|c| c.len_utf8())
            .unwrap_or(1);
        search_from = low_start + ch_len;
    }
    result.push_str(&haystack[last_orig..]);
    result
}

fn is_ident_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn redact_secrets(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();

    let keywords = [
        "authorization",
        "bearer",
        "password",
        "passwd",
        "secret",
        "api_key",
        "apikey",
        "token",
    ];

    let mut i = 0;
    while i < bytes.len() {
        // Check if a keyword starts at `i` on a word boundary (all keywords are pure ASCII)
        let left_ok = i == 0 || !is_ident_char(bytes[i - 1]);
        let mut matched_kw: Option<&str> = None;
        if left_ok {
            for kw in keywords {
                let after = i + kw.len();
                if after <= bytes.len()
                    && bytes[i..after].eq_ignore_ascii_case(kw.as_bytes())
                    && (after == bytes.len() || !is_ident_char(bytes[after]))
                {
                    matched_kw = Some(kw);
                    break;
                }
            }
        }

        if let Some(kw) = matched_kw {
            let mut j = i + kw.len();
            // Case A: `Bearer <token>`
            if kw == "bearer" {
                while j < bytes.len() && (bytes[j] == b' ' || bytes[j] == b'\t') {
                    j += 1;
                }
                if j > i + kw.len() && j < bytes.len() && !matches!(bytes[j], b'\r' | b'\n' | b'"' | b'\'') {
                    out.push_str(&input[i..i + kw.len()]);
                    out.push_str(" <REDACTED>");
                    while j < bytes.len()
                        && !bytes[j].is_ascii_whitespace()
                        && !matches!(bytes[j], b'"' | b'\'' | b',' | b'}' | b']')
                    {
                        j += 1;
                    }
                    i = j;
                    continue;
                }
            }

            // Case B: `<kw> [:|=] <value>` (including JSON `"token": "secret"` or `token=secret`)
            let mut k = j;
            if k < bytes.len() && (bytes[k] == b'"' || bytes[k] == b'\'') {
                k += 1;
            }
            while k < bytes.len() && (bytes[k] == b' ' || bytes[k] == b'\t') {
                k += 1;
            }
            if k < bytes.len() && (bytes[k] == b':' || bytes[k] == b'=') {
                let sep = bytes[k] as char;
                k += 1;
                while k < bytes.len() && (bytes[k] == b' ' || bytes[k] == b'\t') {
                    k += 1;
                }
                // Special case: `Authorization: Bearer <token>`
                if kw == "authorization"
                    && k + 7 <= bytes.len()
                    && bytes[k..k + 7].eq_ignore_ascii_case(b"bearer ")
                {
                    out.push_str(&input[i..k]);
                    out.push_str("Bearer <REDACTED>");
                    let mut m = k + "bearer ".len();
                    while m < bytes.len() && (bytes[m] == b' ' || bytes[m] == b'\t') {
                        m += 1;
                    }
                    while m < bytes.len()
                        && !bytes[m].is_ascii_whitespace()
                        && !matches!(bytes[m], b'"' | b'\'' | b',' | b'}' | b']')
                    {
                        m += 1;
                    }
                    i = m;
                    continue;
                }

                if k < bytes.len() && (bytes[k] == b'"' || bytes[k] == b'\'') {
                    let quote = bytes[k];
                    let mut end = k + 1;
                    while end < bytes.len() && bytes[end] != quote && bytes[end] != b'\n' {
                        end += 1;
                    }
                    if end < bytes.len() && bytes[end] == quote {
                        out.push_str(&input[i..k + 1]);
                        out.push_str("<REDACTED>");
                        out.push(quote as char);
                        i = end + 1;
                        continue;
                    }
                } else if k < bytes.len() && !matches!(bytes[k], b'\r' | b'\n' | b',' | b'}' | b']') {
                    out.push_str(&input[i..i + kw.len()]);
                    out.push(sep);
                    out.push_str("<REDACTED>");
                    while k < bytes.len()
                        && !bytes[k].is_ascii_whitespace()
                        && !matches!(bytes[k], b',' | b'}' | b']' | b';')
                    {
                        k += 1;
                    }
                    i = k;
                    continue;
                }
            }
        }

        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }

    out
}

fn redact_non_loopback_ipv4(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;

    while i < bytes.len() {
        let prev_ok = i == 0 || (!bytes[i - 1].is_ascii_alphanumeric() && bytes[i - 1] != b'.');
        if prev_ok && bytes[i].is_ascii_digit() {
            if let Some((end, ip_str, octets)) = parse_dotted_quad(&bytes[i..]) {
                let abs_end = i + end;
                let next_ok = abs_end == bytes.len()
                    || (!bytes[abs_end].is_ascii_alphanumeric() && bytes[abs_end] != b'.');
                if next_ok {
                    let is_loopback = octets == [127, 0, 0, 1] || octets == [0, 0, 0, 0];
                    let looks_like_version = is_version_context(input, i, &ip_str);
                    if !is_loopback && !looks_like_version {
                        out.push_str("<IP>");
                    } else {
                        out.push_str(&ip_str);
                    }
                    i = abs_end;
                    continue;
                }
            }
        }
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }

    out
}

fn parse_dotted_quad(slice: &[u8]) -> Option<(usize, String, [u8; 4])> {
    let mut pos = 0;
    let mut octets = [0u8; 4];
    for (idx, slot) in octets.iter_mut().enumerate() {
        let start = pos;
        while pos < slice.len() && slice[pos].is_ascii_digit() {
            pos += 1;
        }
        if pos == start || pos - start > 3 {
            return None;
        }
        let seg = std::str::from_utf8(&slice[start..pos]).ok()?;
        // Reject leading zeros on multi-digit numbers (except "0") to avoid version tokens like 01.02
        if seg.len() > 1 && seg.starts_with('0') {
            return None;
        }
        let val: u16 = seg.parse().ok()?;
        if val > 255 {
            return None;
        }
        *slot = val as u8;
        if idx < 3 {
            if pos >= slice.len() || slice[pos] != b'.' {
                return None;
            }
            pos += 1;
        }
    }
    let ip_str = std::str::from_utf8(&slice[..pos]).ok()?.to_string();
    Some((pos, ip_str, octets))
}

fn ends_with_marker_word(s: &str, marker: &str) -> bool {
    if !s.ends_with(marker) {
        return false;
    }
    let before_idx = s.len() - marker.len();
    if before_idx == 0 {
        return true;
    }
    let prev = s[..before_idx].chars().next_back().unwrap_or(' ');
    !prev.is_ascii_alphanumeric()
}

fn is_version_context(full: &str, start_idx: usize, quad: &str) -> bool {
    let mut prefix_start = start_idx.saturating_sub(36);
    while prefix_start < start_idx && !full.is_char_boundary(prefix_start) {
        prefix_start += 1;
    }
    let prefix = full[prefix_start..start_idx].to_ascii_lowercase();

    // Direct `v` prefix immediately before digits (e.g. `v1.1.0.0`, `(v1.1.0.0)`)
    if prefix.ends_with('v') && ends_with_marker_word(&prefix, "v") {
        return true;
    }

    // Explicit version/build markers immediately preceding the dotted-quad
    // (separated only by spaces, tabs, quotes, `:` or `=`).
    // Prose like `"Checking build server 192.168.1.44 failed"` ends with `"server"`, not `"build"`.
    let trimmed = prefix.trim_end_matches([' ', '\t', '"', '\'', ':', '=']);
    let markers = [
        "os build",
        "os_build",
        "os_version",
        "app_version",
        "version",
        "build",
        "ver",
        "ubr",
    ];
    if markers.iter().any(|m| ends_with_marker_word(trimmed, m)) {
        return true;
    }

    // Windows 10/11 build numbers often start with 10.0.<build>.<ubr>
    if quad.starts_with("10.0.") && quad.ends_with(".0") {
        return true;
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TestTempDir(PathBuf);
    impl TestTempDir {
        fn new(prefix: &str) -> Self {
            let dir = std::env::temp_dir().join(format!("{prefix}_{}", Uuid::new_v4()));
            fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }
    }
    impl Drop for TestTempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn test_debug_hub_ring_buffers_and_loop_exclusion() {
        let hub = DebugHub::new();
        for i in 0..510 {
            hub.record_ipc(
                "run_diagnostic_scan",
                format!("cat_{i}"),
                i as u64,
                true,
                None,
            );
        }
        // Excluded commands must not be recorded
        hub.record_ipc("get_debug_snapshot", "".to_string(), 1, true, None);
        hub.record_ipc("clear_debug_buffers", "".to_string(), 1, true, None);

        let snap = hub.snapshot();
        assert_eq!(snap.ipc_calls.len(), MAX_IPC_RECORDS);
        assert_eq!(snap.ipc_calls.first().unwrap().input_summary, "cat_10");
        assert_eq!(snap.ipc_calls.last().unwrap().input_summary, "cat_509");

        hub.clear_buffers();
        assert!(hub.snapshot().ipc_calls.is_empty());
    }

    #[test]
    fn test_debug_log_rotation_in_temp_dir() {
        let tmp = TestTempDir::new("winmedic_dbg_rot");
        for i in 0..30 {
            let line = format!("[2026-12-19T00:00:00Z] [INFO] [Test] Entry number {i:02} with padding text 0123456789abcdef");
            append_log_line_with_limit(&tmp.0, &line, 250).unwrap();
        }
        assert!(tmp.0.join("debug.log").exists());
        assert!(tmp.0.join("debug.log.1").exists());
        assert!(tmp.0.join("debug.log.2").exists());
        assert!(tmp.0.join("debug.log.3").exists());
        assert!(!tmp.0.join("debug.log.4").exists());
    }

    #[test]
    fn test_settings_json_preserves_other_fields() {
        let tmp = TestTempDir::new("winmedic_settings");
        let path = tmp.0.join("settings.json");
        fs::write(&path, r#"{"eventlog_baseline_at":"2026-12-01T00:00:00Z"}"#).unwrap();
        assert!(!load_verbose_debug_from(&path));

        save_verbose_debug_to(&path, true).unwrap();
        assert!(load_verbose_debug_from(&path));
        let raw = fs::read_to_string(&path).unwrap();
        assert!(raw.contains("2026-12-01T00:00:00Z"));
    }

    #[test]
    fn test_sanitize_for_debug_bundle_redacts_pii_preserves_versions_and_loopback() {
        let sample = r#"
User path: C:\Users\AliceSmith\AppData\Local\Temp\foo.tmp
JSON path: C:\\Users\\AliceSmith\\Desktop\\bar.lnk
Username: AliceSmith on host DESKTOP-ALICE99
Proxy: http://127.0.0.1:10808
Remote DNS: 192.168.1.42 and 8.8.8.8
Auth: Authorization: Bearer super_secret_token_123
API: api_key=my_private_key_999
Error: OS Error 32: Sharing violation
OS: Windows 11 Build 10.0.26200.10251
App: WinMedic v1.0.0.0
"os_build": "10.0.22631.4317", "app_version": "1.1.0.0"
"#;

        let cleaned = sanitize_for_debug_bundle_with_env(
            sample,
            r"C:\Users\AliceSmith",
            "AliceSmith",
            "DESKTOP-ALICE99",
        );

        assert!(!cleaned.contains("AliceSmith"));
        assert!(!cleaned.contains("DESKTOP-ALICE99"));
        assert!(!cleaned.contains("192.168.1.42"));
        assert!(!cleaned.contains("8.8.8.8"));
        assert!(!cleaned.contains("super_secret_token_123"));
        assert!(!cleaned.contains("my_private_key_999"));

        assert!(cleaned.contains(r"C:\Users\<USER>\AppData\Local\Temp\foo.tmp"));
        assert!(cleaned.contains("<HOST>"));
        assert!(cleaned.contains("127.0.0.1:10808"));
        assert!(cleaned.contains("<IP>"));
        assert!(cleaned.contains("<REDACTED>"));
        assert!(cleaned.contains("OS Error 32"));
        assert!(cleaned.contains("10.0.26200.10251"));
        assert!(cleaned.contains("v1.0.0.0"));
        assert!(cleaned.contains("10.0.22631.4317"));
    }

    #[test]
    fn test_build_ai_debug_bundle_formats() {
        let hub = DebugHub::new();
        hub.record_ipc("scan_space_lens", "C:\\".to_string(), 120, true, None);
        hub.record_profile(ScanProfileEntry {
            scanner: "core_health".to_string(),
            step: "wevtapi".to_string(),
            duration_ms: 14,
            items_found: 3,
            thread_name: "worker-1".to_string(),
            timestamp: "2026-12-19T00:00:00Z".to_string(),
        });
        let snap = hub.snapshot();
        let md = build_ai_debug_bundle_from_snapshot(&snap, "markdown", None).unwrap();
        assert!(md.contains("# WinMedic AI Debug Bundle"));
        assert!(md.contains("scan_space_lens"));
        assert!(md.contains("core_health::wevtapi"));

        let js = build_ai_debug_bundle_from_snapshot(&snap, "json", None).unwrap();
        let parsed: Value = serde_json::from_str(&js).unwrap();
        assert_eq!(parsed["app"], "WinMedic");
        assert!(build_ai_debug_bundle_from_snapshot(&snap, "xml", None).is_err());
    }

    #[test]
    fn test_sanitize_utf8_persian_and_turkish_i_and_version_context() {
        // (a) Multi-byte Persian text ahead of IPv4 must not panic at char boundary and must redact IP
        let persian_ip = "سلامسلامسلامسلامسلامسلامسلام 192.168.1.55";
        let out_a = sanitize_for_debug_bundle_with_env(persian_ip, "", "", "");
        assert!(!out_a.contains("192.168.1.55"));
        assert!(out_a.contains("<IP>"));
        assert!(out_a.contains("سلام"));

        // (b) Prose containing "build server" / "build host" must redact IPv4, while explicit Build/version preserves it
        let prose_and_ver = "Checking build server 192.168.1.44 failed; build host 10.20.30.40 down; Windows 11 Pro (Build 10.0.26200.10251) App v1.1.0.0";
        let out_b = sanitize_for_debug_bundle_with_env(prose_and_ver, "", "", "");
        assert!(!out_b.contains("192.168.1.44"));
        assert!(!out_b.contains("10.20.30.40"));
        assert!(out_b.contains("Checking build server <IP> failed"));
        assert!(out_b.contains("build host <IP> down"));
        assert!(out_b.contains("10.0.26200.10251"));
        assert!(out_b.contains("v1.1.0.0"));

        // Also test dotted-quad with all octets <= 255 in both prose and explicit version markers
        let low_octets = "Checking build server 10.0.1.44 failed; os_build=\"10.0.190.1\" version: 1.2.3.4 ver=2.3.4.5";
        let out_b2 = sanitize_for_debug_bundle_with_env(low_octets, "", "", "");
        assert!(!out_b2.contains("10.0.1.44"));
        assert!(out_b2.contains("10.0.190.1"));
        assert!(out_b2.contains("1.2.3.4"));
        assert!(out_b2.contains("2.3.4.5"));

        // (c) Secrets and user paths alongside Turkish 'İ' (where .to_lowercase() changes byte length) and Persian text
        let mixed = "İ کاربر سلام C:\\Users\\İhsan\\Desktop token=my_secret_xyz Authorization: Bearer top_secret_abc";
        let out_c = sanitize_for_debug_bundle_with_env(
            mixed,
            r"C:\Users\İhsan",
            "İhsan",
            "DESKTOP-TEST",
        );
        assert!(!out_c.contains("my_secret_xyz"));
        assert!(!out_c.contains("top_secret_abc"));
        assert!(!out_c.contains(r"C:\Users\İhsan"));
        assert!(out_c.contains(r"C:\Users\<USER>\Desktop"));
        assert!(out_c.contains("<REDACTED>"));
        assert!(out_c.contains("کاربر سلام"));
    }
}
