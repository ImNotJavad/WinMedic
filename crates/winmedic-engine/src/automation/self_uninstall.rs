use crate::automation::scheduler::set_explorer_context_menu;
use crate::utils::cmd_utils::run_silent_with_timeout;
use crate::utils::fs_utils::app_data_dir;
use serde::{Deserialize, Serialize};
use std::fs;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SelfUninstallReport {
    pub removed_tasks: Vec<String>,
    pub removed_context_menu: bool,
    pub removed_index_and_cache: bool,
    pub message_en: String,
    pub message_fa: String,
}

/// Clean Self-Uninstaller (Purge `Uninstall Purge...` principle):
/// Removes every background trace WinMedic created (Task Scheduler entries, Explorer context menu,
/// and optionally SQLite index/settings while leaving `.reg` safety backups intact unless removed manually).
pub fn clean_self_uninstall(remove_cache_and_index: bool) -> SelfUninstallReport {
    let mut removed_tasks = Vec::new();
    for task in ["WinMedicAutoClean", "WinMedicLowSpaceCheck"] {
        if let Ok(res) = run_silent_with_timeout("schtasks.exe", &["/Delete", "/TN", task, "/F"], 3000) {
            if res.success {
                removed_tasks.push(task.to_string());
            }
        }
    }

    let hkcu = winreg::RegKey::predef(winreg::enums::HKEY_CURRENT_USER);
    let had_context_menu = hkcu
        .open_subkey_with_flags(
            r"Software\Classes\Directory\shell\WinMedicInspect",
            winreg::enums::KEY_READ,
        )
        .is_ok();
    let removed_context_menu = had_context_menu && set_explorer_context_menu(false).is_ok();
    let mut removed_index_and_cache = false;

    if remove_cache_and_index {
        let data = app_data_dir();
        for fname in [
            "disk_index.sqlite",
            "disk_index.sqlite-wal",
            "disk_index.sqlite-shm",
            "growth.sqlite",
            "growth.sqlite-wal",
            "growth.sqlite-shm",
            "v2_settings.json",
            "yearly_stats.json",
            "cleanup_ledger.json",
            "action_log.json",
            "ignore_rules.json",
        ] {
            let p = data.join(fname);
            if p.exists() && fs::remove_file(&p).is_ok() {
                removed_index_and_cache = true;
            }
        }
    }

    SelfUninstallReport {
        removed_tasks,
        removed_context_menu,
        removed_index_and_cache,
        message_en: "Cleaned WinMedic background tasks, Explorer menu integration, and local indexes. Your .reg safety backups were preserved.".to_string(),
        message_fa: "تمام تسک‌های پس‌زمینه، منوی راست‌کلیک Explorer و ایندکس‌های محلی WinMedic با تمیزی پاک شدند (بکاپ‌های ایمنی .reg حفظ شدند).".to_string(),
    }
}
