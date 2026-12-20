use crate::models::{ActionLogEntry, BackupEntry, RestorePointInfo};
use crate::utils::cmd_utils::{run_powershell, run_silent};
use crate::utils::debug_log::DebugHub;
use crate::utils::fs_utils::app_data_dir;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::fs;
use std::path::PathBuf;
use uuid::Uuid;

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
    let dir = app_data_dir().join("backups");
    let _ = fs::create_dir_all(&dir);
    dir
}

fn backups_index_path() -> PathBuf {
    app_data_dir().join("backups.json")
}

fn action_log_path() -> PathBuf {
    app_data_dir().join("action_logs.json")
}

pub fn load_backups() -> Vec<BackupEntry> {
    let path = backups_index_path();
    let Ok(data) = fs::read_to_string(path) else {
        return Vec::new();
    };
    serde_json::from_str(&data).unwrap_or_default()
}

pub fn save_backups(entries: &[BackupEntry]) {
    let path = backups_index_path();
    if let Ok(json) = serde_json::to_string_pretty(entries) {
        let _ = fs::write(path, json);
    }
}

pub fn load_action_logs() -> Vec<ActionLogEntry> {
    let path = action_log_path();
    let Ok(data) = fs::read_to_string(path) else {
        return Vec::new();
    };
    serde_json::from_str(&data).unwrap_or_default()
}

pub fn append_action_log(entry: ActionLogEntry) {
    let mut logs = load_action_logs();
    logs.insert(0, entry);
    if logs.len() > 250 {
        logs.truncate(250);
    }
    if let Ok(json) = serde_json::to_string_pretty(&logs) {
        let _ = fs::write(action_log_path(), json);
    }
}

/// Exports a Windows registry key via `reg.exe export` to a `.reg` backup file BEFORE modifying it.
pub fn backup_registry_key(
    hive: &str,
    subkey: &str,
    item_count: usize,
    description_en: &str,
    description_fa: &str,
) -> Result<BackupEntry, String> {
    let id = Uuid::new_v4().to_string();
    let short_id = &id[..8];
    let stamp = Utc::now().format("%Y%m%d_%H%M%S");
    let file_name = format!("reg_{stamp}_{short_id}.reg");
    let file_path = backups_dir().join(&file_name);
    let full_key = format!("{hive}\\{subkey}");

    let res = run_silent(
        "reg.exe",
        &[
            "export",
            &full_key,
            file_path.to_string_lossy().as_ref(),
            "/y",
        ],
    )?;

    if !res.success || !file_path.exists() {
        let msg = format!(
            "Failed to export registry backup for {full_key}: {} {}",
            res.stdout.trim(),
            res.stderr.trim()
        );
        DebugHub::global().log_line("WARN", "Backup", &msg);
        return Err(msg);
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

    let mut all = load_backups();
    all.insert(0, entry.clone());
    save_backups(&all);

    Ok(entry)
}

/// Restores a previously exported `.reg` backup using `reg.exe import`.
pub fn restore_registry_backup(backup_id: &str) -> Result<BackupEntry, String> {
    let mut all = load_backups();
    let idx = all
        .iter()
        .position(|b| b.id == backup_id)
        .ok_or_else(|| "Backup entry not found".to_string())?;

    let path = all[idx].file_path.clone();
    if !PathBuf::from(&path).exists() {
        return Err(format!("Backup file no longer exists on disk: {path}"));
    }

    let res = run_silent("reg.exe", &["import", &path])?;
    if !res.success {
        return Err(format!(
            "Registry import failed (Administrator privileges may be required for HKLM): {} {}",
            res.stdout.trim(),
            res.stderr.trim()
        ));
    }

    all[idx].restored_at = Some(Utc::now().to_rfc3339());
    let updated = all[idx].clone();
    save_backups(&all);

    append_action_log(ActionLogEntry {
        id: Uuid::new_v4().to_string(),
        timestamp: Utc::now().to_rfc3339(),
        action_type: "restore".to_string(),
        summary_en: format!("Restored registry backup: {}\\{}", updated.hive, updated.subkey),
        summary_fa: format!("بازیابی بکاپ رجیستری: {}\\{}", updated.hive, updated.subkey),
        success: true,
        freed_bytes: 0,
        items_affected: updated.item_count,
        details: path,
    });

    Ok(updated)
}

pub fn delete_backup_entry(backup_id: &str) -> Result<(), String> {
    let mut all = load_backups();
    if let Some(pos) = all.iter().position(|b| b.id == backup_id) {
        let removed = all.remove(pos);
        let _ = fs::remove_file(&removed.file_path);
        save_backups(&all);
        Ok(())
    } else {
        Err("Backup not found".to_string())
    }
}

/// Creates a Windows System Restore Point via `Checkpoint-Computer`.
/// Returns `(created_bool, en_msg, fa_msg)`.
pub fn create_system_restore_point(description: &str) -> (bool, String, String) {
    let safe_desc = description.replace('\'', "");
    let script = format!(
        "try {{ Enable-ComputerRestore -Drive 'C:\\' -ErrorAction SilentlyContinue; Checkpoint-Computer -Description '{}' -RestorePointType 'MODIFY_SETTINGS' -ErrorAction Stop; Write-Output 'OK' }} catch {{ Write-Output ('ERR:' + $_.Exception.Message) }}",
        safe_desc
    );

    match run_powershell(&script) {
        Ok(res) => {
            let out = format!("{} {}", res.stdout.trim(), res.stderr.trim());
            if out.contains("OK") {
                append_action_log(ActionLogEntry {
                    id: Uuid::new_v4().to_string(),
                    timestamp: Utc::now().to_rfc3339(),
                    action_type: "restore_point".to_string(),
                    summary_en: format!("Created Windows System Restore Point: {safe_desc}"),
                    summary_fa: format!("نقطه بازیابی ویندوز ایجاد شد: {safe_desc}"),
                    success: true,
                    freed_bytes: 0,
                    items_affected: 1,
                    details: out.clone(),
                });
                (
                    true,
                    "System Restore Point created successfully.".to_string(),
                    "نقطه بازیابی (System Restore Point) با موفقیت ایجاد شد.".to_string(),
                )
            } else if out.to_lowercase().contains("1440")
                || out.to_lowercase().contains("frequency")
                || out.to_lowercase().contains("already been created")
            {
                (
                    false,
                    "Windows already has a recent restore point created within the last 24 hours (Windows rate limit).".to_string(),
                    "ویندوز در ۲۴ ساعت گذشته یک نقطه بازیابی ثبت کرده است (محدودیت پیش‌فرض ویندوز برای جلوگیری از تکراری شدن).".to_string(),
                )
            } else {
                (
                    false,
                    format!("Could not create System Restore Point (requires Administrator & System Protection enabled): {}", out.trim()),
                    format!("ایجاد نقطه بازیابی انجام نشد (نیازمند دسترسی مدیر و فعال بودن System Protection است): {}", out.trim()),
                )
            }
        }
        Err(e) => (
            false,
            format!("Failed to invoke Restore Point creation: {e}"),
            format!("خطا در اجرای دستور ایجاد نقطه بازیابی: {e}"),
        ),
    }
}

/// Lists existing Windows System Restore Points (requires Admin).
pub fn list_restore_points() -> Vec<RestorePointInfo> {
    let script = r#"
try {
    $pts = Get-ComputerRestorePoint -ErrorAction Stop | Select-Object -Last 20 | ForEach-Object {
        $dt = try { [System.Management.ManagementDateTimeConverter]::ToDateTime($_.CreationTime).ToString('o') } catch { $_.CreationTime }
        [PSCustomObject]@{
            sequence_number = [uint32]$_.SequenceNumber
            description = [string]$_.Description
            creation_time = [string]$dt
            restore_point_type = [string]$_.RestorePointType
        }
    }
    if ($pts) { ConvertTo-Json -InputObject @($pts) -Compress } else { '[]' }
} catch { '[]' }
"#;
    match run_powershell(script) {
        Ok(res) => serde_json::from_str::<Vec<RestorePointInfo>>(res.stdout.trim()).unwrap_or_default(),
        Err(_) => Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use winreg::enums::{HKEY_CURRENT_USER, KEY_READ, KEY_WRITE};
    use winreg::RegKey;

    #[test]
    fn test_registry_backup_delete_and_restore_roundtrip() {
        let test_subkey = r"Software\WinMedic_UnitTest_Roundtrip";
        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        let (key, _) = hkcu.create_subkey(test_subkey).expect("create test reg key");
        key.set_value("TestStaleEntry", &"C:\\NonExistent\\ghost.exe")
            .expect("set value");

        // 1. Export .reg backup
        let entry = backup_registry_key(
            "HKCU",
            test_subkey,
            1,
            "Unit test backup",
            "بکاپ تست واحد",
        )
        .expect("reg export backup");
        assert!(PathBuf::from(&entry.file_path).exists());

        // 2. Delete the test value
        let wkey = hkcu
            .open_subkey_with_flags(test_subkey, KEY_WRITE)
            .expect("open writable");
        wkey.delete_value("TestStaleEntry").expect("delete value");
        let rkey = hkcu
            .open_subkey_with_flags(test_subkey, KEY_READ)
            .expect("open readable");
        assert!(rkey.get_value::<String, _>("TestStaleEntry").is_err());

        // 3. Restore via .reg import
        let restored = restore_registry_backup(&entry.id).expect("restore backup");
        assert!(restored.restored_at.is_some());
        let val: String = rkey
            .get_value("TestStaleEntry")
            .expect("restored value should exist");
        assert_eq!(val, "C:\\NonExistent\\ghost.exe");

        // 4. Clean up temporary test key and backup record
        let _ = delete_backup_entry(&entry.id);
        let _ = hkcu.delete_subkey_all(test_subkey);
    }
}

