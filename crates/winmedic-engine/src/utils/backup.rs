use crate::models::{ActionLogEntry, BackupEntry, RestorePointInfo};
use crate::utils::cmd_utils::run_silent;
use crate::utils::debug_log::DebugHub;
use crate::utils::fs_utils::app_data_dir;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use uuid::Uuid;
use wmi::{Variant, WMIConnection};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegistryView {
    Auto,
    Reg64,
    Reg32,
}

/// Resolves the explicit `reg.exe` `/reg:64` or `/reg:32` flag without double-redirecting
/// paths that already contain `WOW6432Node`.
pub fn resolve_reg_view_flag(subkey: &str, view: RegistryView) -> &'static str {
    let has_wow64 = subkey.to_lowercase().contains("wow6432node");
    match view {
        RegistryView::Reg32 if !has_wow64 => "/reg:32",
        RegistryView::Auto | RegistryView::Reg64 | RegistryView::Reg32 => "/reg:64",
    }
}

fn decode_reg_bytes(bytes: &[u8]) -> String {
    if let Some(rest) = bytes.strip_prefix(&[0xFF, 0xFE]) {
        let u16s: Vec<u16> = rest
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes(*c))
            .collect();
        String::from_utf16_lossy(&u16s)
    } else if let Some(rest) = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]) {
        String::from_utf8_lossy(rest).into_owned()
    } else {
        // Also detect BOM-less UTF-16LE (alternating NUL high bytes on ASCII headers)
        let sample_len = bytes.len().min(32);
        let odd_zeros = bytes[..sample_len]
            .iter()
            .skip(1)
            .step_by(2)
            .filter(|&&b| b == 0)
            .count();
        if odd_zeros * 3 >= sample_len {
            let u16s: Vec<u16> = bytes
                .as_chunks::<2>()
                .0
                .iter()
                .map(|c| u16::from_le_bytes(*c))
                .collect();
            String::from_utf16_lossy(&u16s)
        } else {
            String::from_utf8_lossy(bytes).into_owned()
        }
    }
}

/// Validates that an exported `.reg` file is non-empty, contains a valid Windows Registry Editor
/// (`Windows Registry Editor Version 5.00` or `REGEDIT4`) header, and includes at least one `[HKEY_` key section.
pub fn validate_reg_file(path: &Path) -> Result<(), String> {
    let bytes = fs::read(path)
        .map_err(|e| format!("Failed reading .reg backup '{}': {e}", path.display()))?;
    if bytes.len() < 16 {
        return Err(format!(
            "Exported .reg backup '{}' is empty or truncated ({} bytes).",
            path.display(),
            bytes.len()
        ));
    }

    let text = decode_reg_bytes(&bytes);

    let first_line = text
        .lines()
        .map(|l| l.trim().trim_start_matches('\u{feff}'))
        .find(|l| !l.is_empty())
        .unwrap_or("");
    let valid_header = first_line.starts_with("Windows Registry Editor")
        || first_line.eq_ignore_ascii_case("REGEDIT4");
    if !valid_header {
        return Err(format!(
            "Invalid .reg backup header in '{}': expected Windows Registry Editor or REGEDIT4.",
            path.display()
        ));
    }

    let has_hive_section = text.lines().any(|l| {
        let t = l.trim();
        t.starts_with("[HKEY_") && t.ends_with(']')
    });
    if !has_hive_section {
        return Err(format!(
            "Exported .reg backup '{}' does not contain any [HKEY_*] registry section.",
            path.display()
        ));
    }

    Ok(())
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct AppSettings {
    pub eventlog_baseline_at: Option<String>,
    #[serde(default)]
    pub verbose_debug: bool,
}

fn settings_path() -> PathBuf {
    app_data_dir().join("settings.json")
}

pub fn load_eventlog_baseline() -> Option<String> {
    let data = fs::read_to_string(settings_path()).ok()?;
    let s: AppSettings = serde_json::from_str(&data).ok()?;
    s.eventlog_baseline_at
}

fn update_eventlog_baseline_in_settings(value: Option<String>) {
    let path = settings_path();
    let mut obj = fs::read_to_string(&path)
        .ok()
        .and_then(|s| serde_json::from_str::<Value>(&s).ok())
        .and_then(|v| v.as_object().cloned())
        .unwrap_or_default();
    match value {
        Some(ts) => {
            obj.insert("eventlog_baseline_at".to_string(), Value::String(ts));
        }
        None => {
            obj.insert("eventlog_baseline_at".to_string(), Value::Null);
        }
    }
    if let Ok(json) = serde_json::to_string_pretty(&Value::Object(obj)) {
        let _ = fs::write(path, json);
    }
}

pub fn set_eventlog_baseline_now() -> String {
    let now = Utc::now().to_rfc3339();
    update_eventlog_baseline_in_settings(Some(now.clone()));
    append_action_log(ActionLogEntry {
        id: Uuid::new_v4().to_string(),
        timestamp: now.clone(),
        action_type: "baseline".to_string(),
        summary_en: "Set Event Log baseline to now (future scans will only flag newly occurring errors).".to_string(),
        summary_fa: "مبنای زمانی Event Log روی اکنون تنظیم شد (اسکن‌های بعدی فقط خطاهای جدید را نشان می‌دهند).".to_string(),
        success: true,
        freed_bytes: 0,
        items_affected: 0,
        details: now.clone(),
    });
    now
}

pub fn clear_eventlog_baseline() {
    update_eventlog_baseline_in_settings(None);
}

/// Safely archives Windows Event Logs (.evtx) to backups dir BEFORE clearing them via wevtutil.
pub fn archive_and_clear_event_logs(logs: &[String]) -> Result<(Vec<String>, String), String> {
    let stamp = Utc::now().format("%Y%m%d_%H%M%S");
    let mut backup_ids = Vec::new();
    let mut output_lines = Vec::new();

    for log_name in logs {
        let safe_name = match log_name.as_str() {
            "System" | "Application" => log_name.as_str(),
            _ => continue,
        };
        let id = Uuid::new_v4().to_string();
        let short_id = &id[..8];
        let file_name = format!("evtx_{stamp}_{safe_name}_{short_id}.evtx");
        let file_path = backups_dir().join(&file_name);

        // 1. Export .evtx archive FIRST
        let exp = run_silent(
            "wevtutil.exe",
            &[
                "epl",
                safe_name,
                file_path.to_string_lossy().as_ref(),
                "/ow:true",
            ],
        )?;
        if !exp.success || !file_path.exists() {
            return Err(format!(
                "Aborted clearing '{safe_name}': failed to export .evtx backup (Admin privileges required): {} {}",
                exp.stdout.trim(),
                exp.stderr.trim()
            ));
        }

        // 2. Clear the log after successful archive
        let clr = run_silent("wevtutil.exe", &["cl", safe_name])?;
        if !clr.success {
            return Err(format!(
                "Archived '{safe_name}' to {}, but failed to clear log (Admin required): {} {}",
                file_path.display(),
                clr.stdout.trim(),
                clr.stderr.trim()
            ));
        }

        let entry = BackupEntry {
            id: id.clone(),
            created_at: Utc::now().to_rfc3339(),
            kind: "eventlog".to_string(),
            hive: "EventLog".to_string(),
            subkey: safe_name.to_string(),
            file_path: file_path.to_string_lossy().to_string(),
            description_en: format!("Archived Windows {safe_name} Event Log (.evtx)"),
            description_fa: format!("آرشیو بکاپ لاگ {safe_name} ویندوز (.evtx)"),
            item_count: 1,
            restored_at: None,
        };
        let mut all = load_backups();
        all.insert(0, entry);
        save_backups(&all);
        backup_ids.push(id);
        output_lines.push(format!(
            "[OK] Archived {safe_name} -> {} and cleared active log.",
            file_path.display()
        ));
    }

    // Also advance baseline to now
    set_eventlog_baseline_now();

    Ok((backup_ids, output_lines.join("\n")))
}

pub fn backups_dir() -> PathBuf {
    backups_dir_in(&app_data_dir())
}

fn backups_dir_in(base_dir: &Path) -> PathBuf {
    let dir = base_dir.join("backups");
    let _ = fs::create_dir_all(&dir);
    dir
}

fn backups_index_path() -> PathBuf {
    app_data_dir().join("backups.json")
}

fn backups_index_path_in(base_dir: &Path) -> PathBuf {
    base_dir.join("backups.json")
}

fn action_log_path() -> PathBuf {
    app_data_dir().join("action_logs.json")
}

fn action_log_path_in(base_dir: &Path) -> PathBuf {
    base_dir.join("action_logs.json")
}

fn load_backups_from(path: &Path) -> Vec<BackupEntry> {
    let Ok(data) = fs::read_to_string(path) else {
        return Vec::new();
    };
    serde_json::from_str(&data).unwrap_or_default()
}

fn save_backups_to(path: &Path, entries: &[BackupEntry]) {
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    if let Ok(json) = serde_json::to_string_pretty(entries) {
        let tmp = path.with_file_name(format!("backups.json.tmp.{}", Uuid::new_v4()));
        if fs::write(&tmp, &json).is_ok() && fs::rename(&tmp, path).is_err() {
            let _ = fs::write(path, &json);
            let _ = fs::remove_file(&tmp);
        }
    }
}

pub fn load_backups() -> Vec<BackupEntry> {
    load_backups_from(&backups_index_path())
}

pub fn save_backups(entries: &[BackupEntry]) {
    save_backups_to(&backups_index_path(), entries);
}

fn load_action_logs_from(path: &Path) -> Vec<ActionLogEntry> {
    let Ok(data) = fs::read_to_string(path) else {
        return Vec::new();
    };
    serde_json::from_str(&data).unwrap_or_default()
}

fn append_action_log_to(path: &Path, entry: ActionLogEntry) {
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let mut logs = load_action_logs_from(path);
    logs.insert(0, entry);
    if logs.len() > 250 {
        logs.truncate(250);
    }
    if let Ok(json) = serde_json::to_string_pretty(&logs) {
        let tmp = path.with_file_name(format!("action_logs.json.tmp.{}", Uuid::new_v4()));
        if fs::write(&tmp, &json).is_ok() && fs::rename(&tmp, path).is_err() {
            let _ = fs::write(path, &json);
            let _ = fs::remove_file(&tmp);
        }
    }
}

pub fn load_action_logs() -> Vec<ActionLogEntry> {
    load_action_logs_from(&action_log_path())
}

pub fn append_action_log(entry: ActionLogEntry) {
    append_action_log_to(&action_log_path(), entry);
}

/// Exports a Windows registry key via `reg.exe export` to a `.reg` backup file BEFORE modifying it.
pub fn backup_registry_key(
    hive: &str,
    subkey: &str,
    item_count: usize,
    description_en: &str,
    description_fa: &str,
) -> Result<BackupEntry, String> {
    backup_registry_key_with_view(
        hive,
        subkey,
        item_count,
        description_en,
        description_fa,
        RegistryView::Auto,
    )
}

/// Exports a Windows registry key with an explicit WOW64 view (`/reg:64` or `/reg:32`),
/// validates the generated `.reg` file header/content, and records it in `backups.json`.
pub fn backup_registry_key_with_view(
    hive: &str,
    subkey: &str,
    item_count: usize,
    description_en: &str,
    description_fa: &str,
    view: RegistryView,
) -> Result<BackupEntry, String> {
    backup_registry_key_in_dir(
        &app_data_dir(),
        hive,
        subkey,
        item_count,
        description_en,
        description_fa,
        view,
    )
}

fn backup_registry_key_in_dir(
    base_dir: &Path,
    hive: &str,
    subkey: &str,
    item_count: usize,
    description_en: &str,
    description_fa: &str,
    view: RegistryView,
) -> Result<BackupEntry, String> {
    let id = Uuid::new_v4().to_string();
    let short_id = &id[..8];
    let stamp = Utc::now().format("%Y%m%d_%H%M%S");
    let file_name = format!("reg_{stamp}_{short_id}.reg");
    let file_path = backups_dir_in(base_dir).join(&file_name);
    let full_key = format!("{hive}\\{subkey}");
    let reg_flag = resolve_reg_view_flag(subkey, view);

    let res = run_silent(
        "reg.exe",
        &[
            "export",
            &full_key,
            file_path.to_string_lossy().as_ref(),
            "/y",
            reg_flag,
        ],
    )?;

    if !res.success || !file_path.exists() {
        let _ = fs::remove_file(&file_path);
        let msg = format!(
            "Failed to export registry backup for {full_key}: {} {}",
            res.stdout.trim(),
            res.stderr.trim()
        );
        DebugHub::global().log_line("WARN", "Backup", &msg);
        return Err(msg);
    }

    if let Err(validation_err) = validate_reg_file(&file_path) {
        let _ = fs::remove_file(&file_path);
        DebugHub::global().log_line("WARN", "Backup", &validation_err);
        return Err(validation_err);
    }

    let entry = BackupEntry {
        id: id.clone(),
        created_at: Utc::now().to_rfc3339(),
        kind: "registry".to_string(),
        hive: hive.to_string(),
        subkey: subkey.to_string(),
        file_path: file_path.to_string_lossy().to_string(),
        description_en: description_en.to_string(),
        description_fa: description_fa.to_string(),
        item_count,
        restored_at: None,
    };

    let idx_path = backups_index_path_in(base_dir);
    let mut all = load_backups_from(&idx_path);
    all.insert(0, entry.clone());
    save_backups_to(&idx_path, &all);

    Ok(entry)
}

/// Restores a previously exported `.reg` backup using `reg.exe import` with explicit WOW64 view.
/// Explicitly rejects non-`"registry"` entries (such as `"eventlog"` `.evtx` archives).
pub fn restore_registry_backup(backup_id: &str) -> Result<BackupEntry, String> {
    restore_registry_backup_in_dir(&app_data_dir(), backup_id)
}

fn restore_registry_backup_in_dir(
    base_dir: &Path,
    backup_id: &str,
) -> Result<BackupEntry, String> {
    let idx_path = backups_index_path_in(base_dir);
    let mut all = load_backups_from(&idx_path);
    let idx = all
        .iter()
        .position(|b| b.id == backup_id)
        .ok_or_else(|| "Backup entry not found".to_string())?;

    if !all[idx].kind.eq_ignore_ascii_case("registry") {
        return Err(format!(
            "Backup '{}' has kind '{}' and cannot be restored via Registry import. Event Log (.evtx) archives are read-only backups that can be opened in Windows Event Viewer.",
            all[idx].subkey, all[idx].kind
        ));
    }

    let path = all[idx].file_path.clone();
    let path_buf = PathBuf::from(&path);
    if !path_buf.exists() {
        return Err(format!("Backup file no longer exists on disk: {path}"));
    }

    validate_reg_file(&path_buf)?;

    let reg_flag = resolve_reg_view_flag(&all[idx].subkey, RegistryView::Auto);
    let res = run_silent("reg.exe", &["import", &path, reg_flag])?;
    if !res.success {
        return Err(format!(
            "Registry import failed (Administrator privileges may be required for HKLM): {} {}",
            res.stdout.trim(),
            res.stderr.trim()
        ));
    }

    all[idx].restored_at = Some(Utc::now().to_rfc3339());
    let updated = all[idx].clone();
    save_backups_to(&idx_path, &all);

    append_action_log_to(
        &action_log_path_in(base_dir),
        ActionLogEntry {
            id: Uuid::new_v4().to_string(),
            timestamp: Utc::now().to_rfc3339(),
            action_type: "restore".to_string(),
            summary_en: format!("Restored registry backup: {}\\{}", updated.hive, updated.subkey),
            summary_fa: format!("بازیابی بکاپ رجیستری: {}\\{}", updated.hive, updated.subkey),
            success: true,
            freed_bytes: 0,
            items_affected: updated.item_count,
            details: path,
        },
    );

    Ok(updated)
}

/// Safely reads a human-readable preview of a `.reg` backup file (UTF-16LE or UTF-8),
/// capped to `max_lines` lines (and a 2 MB byte read cap) for UI inspection.
pub fn read_reg_backup_preview(backup_id: &str, max_lines: usize) -> Result<String, String> {
    read_reg_backup_preview_in_dir(&app_data_dir(), backup_id, max_lines)
}

fn read_reg_backup_preview_in_dir(
    base_dir: &Path,
    backup_id: &str,
    max_lines: usize,
) -> Result<String, String> {
    use std::io::Read;

    let idx_path = backups_index_path_in(base_dir);
    let all = load_backups_from(&idx_path);
    let entry = all
        .iter()
        .find(|b| b.id == backup_id)
        .ok_or_else(|| "Backup entry not found".to_string())?;

    if !entry.kind.eq_ignore_ascii_case("registry") {
        return Err(format!(
            "Preview is only available for registry (.reg) backups (got '{}').",
            entry.kind
        ));
    }

    let path = PathBuf::from(&entry.file_path);
    if !path.exists() {
        return Err(format!(
            "Backup file no longer exists on disk: {}",
            entry.file_path
        ));
    }

    const MAX_PREVIEW_BYTES: u64 = 2 * 1024 * 1024;
    let file = fs::File::open(&path)
        .map_err(|e| format!("Failed opening .reg backup '{}': {e}", path.display()))?;
    let mut bytes = Vec::new();
    let mut handle = file.take(MAX_PREVIEW_BYTES);
    handle
        .read_to_end(&mut bytes)
        .map_err(|e| format!("Failed reading .reg backup '{}': {e}", path.display()))?;

    let text = decode_reg_bytes(&bytes);
    let line_limit = if max_lines == 0 { 200 } else { max_lines };
    let mut lines: Vec<&str> = Vec::with_capacity(line_limit.min(512));
    let mut extra_lines = 0usize;
    for (idx, line) in text.lines().enumerate() {
        if idx < line_limit {
            lines.push(line.trim_start_matches('\u{feff}'));
        } else {
            extra_lines += 1;
        }
    }

    let mut out = lines.join("\n");
    if extra_lines > 0 {
        out.push_str(&format!("\n... (+{extra_lines} more lines)"));
    }
    Ok(out)
}

pub fn delete_backup_entry(backup_id: &str) -> Result<(), String> {
    delete_backup_entry_in_dir(&app_data_dir(), backup_id)
}

fn delete_backup_entry_in_dir(base_dir: &Path, backup_id: &str) -> Result<(), String> {
    let idx_path = backups_index_path_in(base_dir);
    let mut all = load_backups_from(&idx_path);
    if let Some(pos) = all.iter().position(|b| b.id == backup_id) {
        let removed = all.remove(pos);
        let _ = fs::remove_file(&removed.file_path);
        save_backups_to(&idx_path, &all);
        Ok(())
    } else {
        Err("Backup not found".to_string())
    }
}

// Microsoft SDK `srrestoreptapi.h` uses `#pragma pack(1)` for both structs!
#[repr(C, packed)]
struct RestorePointInfoW {
    dw_event_type: u32,
    dw_restore_pt_type: u32,
    ll_sequence_number: i64,
    sz_description: [u16; 256],
}

#[repr(C, packed)]
struct StateMgrStatus {
    n_status: u32,
    ll_sequence_number: i64,
}

type SrSetRestorePointWFn =
    unsafe extern "system" fn(*const RestorePointInfoW, *mut StateMgrStatus) -> i32;

/// Creates a Windows System Restore Point natively via Win32 `srclient.dll::SRSetRestorePointW`
/// — zero PowerShell subprocess! Returns `(created_bool, en_msg, fa_msg)`.
pub fn create_system_restore_point(description: &str) -> (bool, String, String) {
    let caps = winmedic_platform::detect_windows_capabilities();
    if !caps.has_restore_points {
        return (
            false,
            "System Restore Points are not available on Windows Server editions.".to_string(),
            "ساخت نقطه بازیابی (System Restore) در نسخه‌های Windows Server توسط مایکروسافت پشتیبانی نمی‌شود.".to_string(),
        );
    }

    use windows::core::{s, w};
    use windows::Win32::Foundation::FreeLibrary;
    use windows::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};

    const BEGIN_SYSTEM_CHANGE: u32 = 100;
    const END_SYSTEM_CHANGE: u32 = 101;
    const MODIFY_SETTINGS: u32 = 12;
    const ERROR_SUCCESS: u32 = 0;

    let safe_desc = description.trim().chars().take(240).collect::<String>();
    let mut wide_desc = [0u16; 256];
    for (i, unit) in safe_desc.encode_utf16().take(255).enumerate() {
        wide_desc[i] = unit;
    }

    let hmod = match unsafe { LoadLibraryW(w!("srclient.dll")) } {
        Ok(h) => h,
        Err(e) => {
            return (
                false,
                format!("System Restore client (srclient.dll) unavailable: {e}"),
                format!("کتابخانه بازیابی سیستم (srclient.dll) در دسترس نیست: {e}"),
            );
        }
    };

    let proc_opt = unsafe { GetProcAddress(hmod, s!("SRSetRestorePointW")) };
    let Some(proc_ptr) = proc_opt else {
        unsafe {
            let _ = FreeLibrary(hmod);
        }
        return (
            false,
            "SRSetRestorePointW entry point not found in srclient.dll.".to_string(),
            "تابع SRSetRestorePointW در srclient.dll یافت نشد.".to_string(),
        );
    };
    let sr_set: SrSetRestorePointWFn = unsafe { std::mem::transmute(proc_ptr) };

    let mut begin_info = RestorePointInfoW {
        dw_event_type: BEGIN_SYSTEM_CHANGE,
        dw_restore_pt_type: MODIFY_SETTINGS,
        ll_sequence_number: 0,
        sz_description: wide_desc,
    };
    let mut status = StateMgrStatus {
        n_status: 0,
        ll_sequence_number: 0,
    };

    let ok_begin = unsafe { sr_set(&begin_info, &mut status) } != 0;
    let status_code = { status.n_status };
    let seq_num = { status.ll_sequence_number };
    if ok_begin && status_code == ERROR_SUCCESS {
        begin_info.dw_event_type = END_SYSTEM_CHANGE;
        begin_info.ll_sequence_number = seq_num;
        let mut end_status = StateMgrStatus {
            n_status: 0,
            ll_sequence_number: seq_num,
        };
        let _ = unsafe { sr_set(&begin_info, &mut end_status) };
        unsafe {
            let _ = FreeLibrary(hmod);
        }
        append_action_log(ActionLogEntry {
            id: Uuid::new_v4().to_string(),
            timestamp: Utc::now().to_rfc3339(),
            action_type: "restore_point".to_string(),
            summary_en: format!("Created Windows System Restore Point: {safe_desc}"),
            summary_fa: format!("نقطه بازیابی ویندوز ایجاد شد: {safe_desc}"),
            success: true,
            freed_bytes: 0,
            items_affected: 1,
            details: format!("SRSetRestorePointW seq={seq_num}"),
        });
        (
            true,
            "System Restore Point created successfully.".to_string(),
            "نقطه بازیابی (System Restore Point) با موفقیت ایجاد شد.".to_string(),
        )
    } else {
        let code = status_code;
        unsafe {
            let _ = FreeLibrary(hmod);
        }
        if code == 1058 || code == 1115 {
            (
                false,
                "System Protection is disabled or System Restore service is stopped (requires Admin & System Protection enabled).".to_string(),
                "حفاظت سیستم (System Protection) غیرفعال است یا دسترسی مدیر وجود ندارد.".to_string(),
            )
        } else {
            (
                false,
                format!("Could not create System Restore Point (Win32 status {code}; requires Administrator & System Protection enabled)."),
                format!("ایجاد نقطه بازیابی انجام نشد (کد {code}؛ نیازمند دسترسی مدیر و فعال بودن System Protection است)."),
            )
        }
    }
}

fn format_cim_datetime(raw: &str) -> String {
    // CIM_DATETIME: YYYYMMDDHHMMSS.ffffff+zzz -> YYYY-MM-DD HH:MM:SS
    if raw.len() >= 14 && raw.chars().take(14).all(|c| c.is_ascii_digit()) {
        format!(
            "{}-{}-{} {}:{}:{}",
            &raw[0..4],
            &raw[4..6],
            &raw[6..8],
            &raw[8..10],
            &raw[10..12],
            &raw[12..14]
        )
    } else {
        raw.to_string()
    }
}

/// Lists existing Windows System Restore Points natively via Rust WMI (`ROOT\DEFAULT` -> `SystemRestore`)
/// — zero PowerShell subprocess!
pub fn list_restore_points() -> Vec<RestorePointInfo> {
    let Ok(wmi_def) = WMIConnection::with_namespace_path(r"ROOT\DEFAULT") else {
        return Vec::new();
    };
    let Ok(rows) = wmi_def.raw_query::<HashMap<String, Variant>>(
        "SELECT SequenceNumber, Description, CreationTime, RestorePointType FROM SystemRestore",
    ) else {
        return Vec::new();
    };

    let mut out: Vec<RestorePointInfo> = rows
        .into_iter()
        .map(|row| {
            let seq = match row.get("SequenceNumber") {
                Some(Variant::UI4(v)) => *v,
                Some(Variant::I4(v)) if *v >= 0 => *v as u32,
                _ => 0,
            };
            let desc = match row.get("Description") {
                Some(Variant::String(s)) => s.clone(),
                _ => String::new(),
            };
            let created = match row.get("CreationTime") {
                Some(Variant::String(s)) => format_cim_datetime(s),
                _ => String::new(),
            };
            let rp_type = match row.get("RestorePointType") {
                Some(Variant::UI4(0)) => "APPLICATION_INSTALL".to_string(),
                Some(Variant::UI4(1)) => "APPLICATION_UNINSTALL".to_string(),
                Some(Variant::UI4(10)) => "DEVICE_DRIVER_INSTALL".to_string(),
                Some(Variant::UI4(12)) => "MODIFY_SETTINGS".to_string(),
                Some(Variant::UI4(v)) => format!("TYPE_{v}"),
                Some(Variant::String(s)) => s.clone(),
                _ => "SYSTEM".to_string(),
            };
            RestorePointInfo {
                sequence_number: seq,
                description: desc,
                creation_time: created,
                restore_point_type: rp_type,
            }
        })
        .collect();
    out.sort_by_key(|a| std::cmp::Reverse(a.sequence_number));
    out.truncate(20);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use winreg::enums::{HKEY_CURRENT_USER, KEY_READ, KEY_WRITE};
    use winreg::RegKey;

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

    struct TestHkcuSubkey(String);
    impl Drop for TestHkcuSubkey {
        fn drop(&mut self) {
            let hkcu = RegKey::predef(HKEY_CURRENT_USER);
            let _ = hkcu.delete_subkey_all(&self.0);
        }
    }

    #[test]
    fn test_registry_backup_delete_and_restore_roundtrip() {
        let tmp = TestTempDir::new("winmedic_reg_backup_ut");
        let test_subkey = format!(r"Software\WinMedic_UnitTest_{}", &Uuid::new_v4().to_string()[..8]);
        let _key_guard = TestHkcuSubkey(test_subkey.clone());

        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        let (key, _) = hkcu.create_subkey(&test_subkey).expect("create test reg key");
        key.set_value("TestStaleEntry", &"C:\\NonExistent\\ghost.exe")
            .expect("set value");

        // 1. Export .reg backup into isolated temp dir (never touches %LOCALAPPDATA%\WinMedic!)
        let entry = backup_registry_key_in_dir(
            &tmp.0,
            "HKCU",
            &test_subkey,
            1,
            "Unit test backup",
            "بکاپ تست واحد",
            RegistryView::Reg64,
        )
        .expect("reg export backup");
        assert!(PathBuf::from(&entry.file_path).starts_with(&tmp.0));
        assert!(PathBuf::from(&entry.file_path).exists());
        validate_reg_file(Path::new(&entry.file_path)).expect("exported .reg must be valid");

        // 2. Delete the test value
        let wkey = hkcu
            .open_subkey_with_flags(&test_subkey, KEY_WRITE)
            .expect("open writable");
        wkey.delete_value("TestStaleEntry").expect("delete value");
        let rkey = hkcu
            .open_subkey_with_flags(&test_subkey, KEY_READ)
            .expect("open readable");
        assert!(rkey.get_value::<String, _>("TestStaleEntry").is_err());

        // 3. Restore via .reg import in isolated dir
        let restored = restore_registry_backup_in_dir(&tmp.0, &entry.id).expect("restore backup");
        assert!(restored.restored_at.is_some());
        let val: String = rkey
            .get_value("TestStaleEntry")
            .expect("restored value should exist");
        assert_eq!(val, "C:\\NonExistent\\ghost.exe");

        // 4. Clean up backup record inside isolated temp dir
        delete_backup_entry_in_dir(&tmp.0, &entry.id).expect("delete backup entry");
        assert!(!PathBuf::from(&entry.file_path).exists());
    }

    #[test]
    fn test_validate_reg_file_accepts_valid_and_rejects_corrupt_or_evtx() {
        let tmp = TestTempDir::new("winmedic_reg_val_ut");

        // Valid UTF-16LE Windows Registry Editor v5.00
        let v5_path = tmp.0.join("valid_v5.reg");
        let mut utf16_bytes = vec![0xFFu8, 0xFEu8];
        let content = "Windows Registry Editor Version 5.00\r\n\r\n[HKEY_CURRENT_USER\\Software\\Demo]\r\n\"A\"=\"B\"\r\n";
        for u in content.encode_utf16() {
            utf16_bytes.extend_from_slice(&u.to_le_bytes());
        }
        fs::write(&v5_path, utf16_bytes).unwrap();
        assert!(validate_reg_file(&v5_path).is_ok());

        // Valid ASCII REGEDIT4
        let v4_path = tmp.0.join("valid_v4.reg");
        fs::write(&v4_path, "REGEDIT4\r\n\r\n[HKEY_CURRENT_USER\\Software\\Demo]\r\n").unwrap();
        assert!(validate_reg_file(&v4_path).is_ok());

        // Empty file rejected
        let empty_path = tmp.0.join("empty.reg");
        fs::write(&empty_path, b"").unwrap();
        assert!(validate_reg_file(&empty_path).is_err());

        // Binary .evtx file rejected
        let evtx_path = tmp.0.join("System.evtx");
        fs::write(&evtx_path, b"ElfFile\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0").unwrap();
        assert!(validate_reg_file(&evtx_path).is_err());

        // Header-only .reg without any [HKEY_*] section rejected
        let header_only = tmp.0.join("header_only.reg");
        fs::write(&header_only, "Windows Registry Editor Version 5.00\r\n\r\n").unwrap();
        assert!(validate_reg_file(&header_only).is_err());
    }

    #[test]
    fn test_restore_rejects_non_registry_eventlog_backup() {
        let tmp = TestTempDir::new("winmedic_evtx_reject_ut");
        let evtx_path = backups_dir_in(&tmp.0).join("evtx_sample.evtx");
        fs::write(&evtx_path, b"ElfFile\0\0\0\0\0\0\0\0\0\0\0\0").unwrap();

        let entry = BackupEntry {
            id: "evtx_1".to_string(),
            created_at: Utc::now().to_rfc3339(),
            kind: "eventlog".to_string(),
            hive: "EventLog".to_string(),
            subkey: "System".to_string(),
            file_path: evtx_path.to_string_lossy().to_string(),
            description_en: "Archived System Event Log".to_string(),
            description_fa: "آرشیو".to_string(),
            item_count: 1,
            restored_at: None,
        };
        save_backups_to(&backups_index_path_in(&tmp.0), &[entry]);

        let err = restore_registry_backup_in_dir(&tmp.0, "evtx_1")
            .expect_err("must reject restoring .evtx via reg.exe import");
        assert!(err.contains("eventlog"));
        assert!(err.contains("Event Viewer"));
    }

    #[test]
    fn test_resolve_reg_view_flag_prevents_wow64_double_redirection() {
        assert_eq!(
            resolve_reg_view_flag(r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", RegistryView::Auto),
            "/reg:64"
        );
        assert_eq!(
            resolve_reg_view_flag(r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", RegistryView::Reg32),
            "/reg:32"
        );
        assert_eq!(
            resolve_reg_view_flag(
                r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\App",
                RegistryView::Reg32
            ),
            "/reg:64"
        );
    }

    #[test]
    fn test_srrestoreptapi_packed_struct_abi_sizes() {
        // Microsoft SDK srrestoreptapi.h uses #pragma pack(1):
        // RESTOREPOINTINFOW = 4 + 4 + 8 + 256*2 = 528 bytes
        // STATEMGRSTATUS    = 4 + 8             = 12 bytes (NOT 16!)
        assert_eq!(std::mem::size_of::<RestorePointInfoW>(), 528);
        assert_eq!(std::mem::size_of::<StateMgrStatus>(), 12);
        assert_eq!(format_cim_datetime("20261226094115.000000+000"), "2026-12-26 09:41:15");
    }

    #[test]
    fn test_read_reg_backup_preview_decodes_utf16_truncates_and_rejects_evtx() {
        let tmp = TestTempDir::new("winmedic_reg_preview_ut");
        let reg_path = backups_dir_in(&tmp.0).join("sample_preview.reg");
        let content = "Windows Registry Editor Version 5.00\r\n\r\n[HKEY_CURRENT_USER\\Software\\Demo]\r\n\"A\"=\"1\"\r\n\"B\"=\"2\"\r\n\"C\"=\"3\"\r\n";
        let mut utf16_bytes = vec![0xFFu8, 0xFEu8];
        for u in content.encode_utf16() {
            utf16_bytes.extend_from_slice(&u.to_le_bytes());
        }
        fs::write(&reg_path, utf16_bytes).unwrap();

        let evtx_path = backups_dir_in(&tmp.0).join("sample.evtx");
        fs::write(&evtx_path, b"ElfFile\0\0\0\0").unwrap();

        let entries = vec![
            BackupEntry {
                id: "reg_prev_1".to_string(),
                created_at: Utc::now().to_rfc3339(),
                kind: "registry".to_string(),
                hive: "HKCU".to_string(),
                subkey: r"Software\Demo".to_string(),
                file_path: reg_path.to_string_lossy().to_string(),
                description_en: "Demo".to_string(),
                description_fa: "دمو".to_string(),
                item_count: 3,
                restored_at: None,
            },
            BackupEntry {
                id: "evtx_prev_1".to_string(),
                created_at: Utc::now().to_rfc3339(),
                kind: "eventlog".to_string(),
                hive: "EventLog".to_string(),
                subkey: "System".to_string(),
                file_path: evtx_path.to_string_lossy().to_string(),
                description_en: "Log".to_string(),
                description_fa: "لاگ".to_string(),
                item_count: 1,
                restored_at: None,
            },
        ];
        save_backups_to(&backups_index_path_in(&tmp.0), &entries);

        let preview = read_reg_backup_preview_in_dir(&tmp.0, "reg_prev_1", 4)
            .expect("preview should succeed");
        assert!(preview.contains("Windows Registry Editor Version 5.00"));
        assert!(preview.contains("[HKEY_CURRENT_USER\\Software\\Demo]"));
        assert!(preview.contains("+2 more lines"));

        let err = read_reg_backup_preview_in_dir(&tmp.0, "evtx_prev_1", 10)
            .expect_err("must reject non-registry backup preview");
        assert!(err.contains("eventlog"));
    }
}

