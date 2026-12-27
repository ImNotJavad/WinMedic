use crate::automation::settings::WinMedicSettings;
use crate::safety::execute_cleanup_queue;
use crate::safety::verdict::{BatchExecuteResult, CleanupQueueItem, DeletionMode, SafetyVerdict};
use crate::scanners::project_artifacts::{scan_project_artifacts, ProjectArtifactItem};
use crate::utils::cmd_utils::run_silent_with_timeout;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use winreg::enums::{HKEY_CURRENT_USER, KEY_WRITE};
use winreg::RegKey;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AutoCleanDryRunReport {
    pub matched_items: Vec<ProjectArtifactItem>,
    pub total_reclaimable_bytes: u64,
    pub dry_run: bool,
}

/// Evaluates enabled Auto-Clean rules in pure Dry-Run mode (Ballast/Purge preview-first requirement).
/// Only matches artifacts that are `SafetyVerdict::Safe`, NOT active, and older than `min_age_days`.
pub fn preview_auto_clean(settings: &WinMedicSettings) -> AutoCleanDryRunReport {
    let enabled_rules: Vec<_> = settings
        .auto_clean_rules
        .iter()
        .filter(|r| r.enabled)
        .collect();
    if enabled_rules.is_empty() {
        return AutoCleanDryRunReport {
            matched_items: vec![],
            total_reclaimable_bytes: 0,
            dry_run: true,
        };
    }

    let extra: Vec<PathBuf> = settings.project_roots.iter().map(PathBuf::from).collect();
    let (all_artifacts, _) = scan_project_artifacts(&extra);

    let matched: Vec<ProjectArtifactItem> = all_artifacts
        .into_iter()
        .filter(|art| {
            if art.is_active_project || !matches!(art.verdict, SafetyVerdict::Safe) {
                return false;
            }
            enabled_rules.iter().any(|rule| {
                rule.artifact_kind_id == art.kind_id && art.project_age_days >= rule.min_age_days
            })
        })
        .collect();

    let total_reclaimable_bytes = matched.iter().map(|m| m.size_bytes).sum();
    AutoCleanDryRunReport {
        matched_items: matched,
        total_reclaimable_bytes,
        dry_run: true,
    }
}

/// Executes matched Auto-Clean items safely through Recycle Bin + Cleanup Ledger (`Put Back`).
pub fn execute_auto_clean_now(settings: &WinMedicSettings) -> BatchExecuteResult {
    let preview = preview_auto_clean(settings);
    let queue: Vec<CleanupQueueItem> = preview
        .matched_items
        .into_iter()
        .map(|art| CleanupQueueItem {
            id: art.id,
            path: art.artifact_path,
            label: format!("{} ({})", art.project_name, art.kind_label),
            size_bytes: art.size_bytes,
            category: "dev_ai".to_string(),
            verdict: art.verdict,
            knowledge_id: art.knowledge_id,
            deletion_mode: DeletionMode::RecycleBin,
            native_command: None,
            is_dir: true,
            source_tab: "dev_ai".to_string(),
            row_note_en: None,
            row_note_fa: None,
        })
        .collect();
    execute_cleanup_queue(&queue)
}

/// Registers or removes Windows Task Scheduler tasks for Scheduled Safe Cleaning and Low-Space Alerts.
pub fn sync_scheduled_tasks(settings: &WinMedicSettings) -> Result<String, String> {
    let exe = std::env::current_exe()
        .map_err(|e| format!("Cannot locate current executable: {e}"))?
        .to_string_lossy()
        .to_string();

    let mut warnings: Vec<String> = Vec::new();

    if settings.scheduled_clean_enabled {
        let sched = if settings.scheduled_clean_cadence == "monthly" {
            "MONTHLY"
        } else {
            "WEEKLY"
        };
        let tr = format!("\"{exe}\" --auto-clean");
        let res = run_silent_with_timeout(
            "schtasks.exe",
            &[
                "/Create",
                "/TN",
                "WinMedicAutoClean",
                "/TR",
                &tr,
                "/SC",
                sched,
                "/F",
            ],
            5000,
        )?;
        if !res.success {
            warnings.push(format!(
                "WinMedicAutoClean create failed: {} {}",
                res.stdout.trim(),
                res.stderr.trim()
            ));
        }
    } else {
        let _ = run_silent_with_timeout(
            "schtasks.exe",
            &["/Delete", "/TN", "WinMedicAutoClean", "/F"],
            3000,
        );
    }

    if settings.low_space_alert_enabled {
        let tr = format!(
            "\"{exe}\" --check-space --threshold-gb {}",
            settings.low_space_threshold_gb.max(2)
        );
        let res = run_silent_with_timeout(
            "schtasks.exe",
            &[
                "/Create",
                "/TN",
                "WinMedicLowSpaceCheck",
                "/TR",
                &tr,
                "/SC",
                "HOURLY",
                "/F",
            ],
            5000,
        )?;
        if !res.success {
            warnings.push(format!(
                "WinMedicLowSpaceCheck create failed: {} {}",
                res.stdout.trim(),
                res.stderr.trim()
            ));
        }
    } else {
        let _ = run_silent_with_timeout(
            "schtasks.exe",
            &["/Delete", "/TN", "WinMedicLowSpaceCheck", "/F"],
            3000,
        );
    }

    if !warnings.is_empty() {
        return Err(warnings.join("; "));
    }

    Ok("Synchronized Windows Task Scheduler settings.".to_string())
}

/// Adds or removes the opt-in Windows Explorer folder right-click menu entry
/// (`Inspect / Clean with WinMedic`) under `HKCU\Software\Classes` (zero Admin required!).
pub fn set_explorer_context_menu(enabled: bool) -> Result<(), String> {
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let base_key = r"Software\Classes\Directory\shell\WinMedicInspect";
    if enabled {
        let exe = std::env::current_exe()
            .map_err(|e| format!("Cannot locate executable: {e}"))?
            .to_string_lossy()
            .to_string();
        let (k, _) = hkcu
            .create_subkey(base_key)
            .map_err(|e| format!("Failed creating Explorer menu key: {e}"))?;
        k.set_value("", &"Inspect with WinMedic")
            .map_err(|e| format!("Failed setting Explorer menu label: {e}"))?;
        k.set_value("Icon", &format!("\"{exe}\",0"))
            .map_err(|e| format!("Failed setting Explorer menu icon: {e}"))?;
        let (cmd, _) = hkcu
            .create_subkey(format!(r"{base_key}\command"))
            .map_err(|e| format!("Failed creating Explorer command key: {e}"))?;
        cmd.set_value("", &format!("\"{exe}\" --inspect \"%1\""))
            .map_err(|e| format!("Failed setting Explorer command value: {e}"))?;
    } else if let Ok(shell) =
        hkcu.open_subkey_with_flags(r"Software\Classes\Directory\shell", KEY_WRITE)
    {
        if let Err(e) = shell.delete_subkey_all("WinMedicInspect") {
            if e.kind() != std::io::ErrorKind::NotFound {
                return Err(format!("Failed removing Explorer menu key: {e}"));
            }
        }
    }
    Ok(())
}
