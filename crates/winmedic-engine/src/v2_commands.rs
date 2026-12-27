use crate::automation::scheduler::{
    execute_auto_clean_now, preview_auto_clean, set_explorer_context_menu, sync_scheduled_tasks,
    AutoCleanDryRunReport,
};
use crate::automation::self_uninstall::{clean_self_uninstall, SelfUninstallReport};
use crate::automation::settings::{
    build_fresh_win11_preset, export_profile_to_path, import_profile_from_path, load_settings,
    save_settings, WinMedicProfileBundle, WinMedicSettings,
};
use crate::models::IgnoreTargetKind;
use crate::utils::elevation::{is_elevated, run_elevated_operation};
use crate::utils::ignore_list::{
    add_ignore_rule, default_ignore_list_path, load_ignore_rules, save_ignore_rules_to,
};
use crate::index::everything_else::{build_everything_else_buckets, EverythingElseBucket};
use crate::index::growth::{
    compare_snapshots, compute_growth_report, delete_disk_snapshot, list_disk_snapshots,
    take_manual_snapshot_from_index, DiskSnapshotInfo, GrowthReport, SnapshotDiffReport,
};
use crate::index::store::{
    browse_explorer_node, build_disk_index, export_explorer_view, invalidate_path_in_index,
    list_volumes_with_history, search_disk_index, ExplorerNodeReport, IndexBuildStats,
    IndexedEntry, VolumeInfo,
};
use crate::index::system_data::invalidate_system_data_cache;
use crate::index::{compute_disk_overview_breakdown, DiskOverviewBreakdown};
use crate::models::{ActionLogEntry, FixItemResult, ProgressEvent};
use crate::safety::execute_cleanup_queue;
use crate::safety::guard::evaluate_path_verdict;
use crate::safety::knowledge::{all_entries, KnowledgeEntry};
use crate::safety::ledger::{
    load_ledger, load_lifetime_freed_bytes, load_yearly_recap, put_back_batch,
    record_yearly_recap, save_share_card_svg,
};
use crate::safety::process_control::{request_graceful_quit, GracefulQuitResult};
use crate::safety::verdict::{
    BatchExecuteResult, CleanupBatchRecord, CleanupQueueItem, DeletionMode, PutBackResult,
    YearlyRecapStats,
};
use crate::scanners::ai_storage::{
    scan_ai_agent_storage, scan_local_ai_models, AiAgentStorageItem, LocalAiModelItem,
};
use crate::scanners::app_caches::{
    compact_sqlite_database, scan_app_caches, AppCachesScanReport,
};
use crate::scanners::app_uninstaller::{
    scan_installed_apps, uninstall_app_and_leftovers, InstalledAppRecord,
};
use crate::scanners::cli_tools::{run_cli_package_action, scan_cli_tools, CliToolPackage};
use crate::scanners::containers_wsl::{
    compact_wsl_vhdx, scan_docker_summary, scan_wsl_disks, DockerSummary, WslDistroDisk,
};
use crate::scanners::context_menu::{
    delete_context_menu_entry, scan_context_menu_entries, set_context_menu_enabled,
    ContextMenuEntry, ContextMenuScanReport,
};
use crate::scanners::core_health::clean_superseded_driver_packages;
use crate::scanners::debloat_privacy::{
    apply_debloat_tweaks, restart_file_explorer_safe, restore_debloat_tweaks, scan_debloat_tweaks,
    DebloatActionResult, DebloatScanReport,
};
use crate::scanners::duplicates::{scan_duplicates, DuplicatesScanReport};
use crate::scanners::file_locksmith::{
    inspect_file_locks, take_ownership_safe, unlock_locking_process, FileLocksmithReport,
    TakeOwnershipResult, UnlockResult,
};
use crate::scanners::git_worktrees::{scan_git_worktrees, GitWorktreeItem};
use crate::scanners::large_files::{
    move_file_verified, offload_onedrive_file, scan_large_files, LargeFilesReport,
};
use crate::scanners::project_artifacts::{scan_project_artifacts, ProjectArtifactItem};
use crate::scanners::ram_optimizer::{
    control_single_service, load_saved_session, optimize_ram, restore_ram_session,
    run_auto_ram_guard_pass, scan_ram_optimizer, RamOptimizeRequest, RamOptimizeResult,
    RamOptimizerSession, RamRestoreResult, RamScanReport,
};
use crate::scanners::security_posture::{
    run_osv_vulnerability_audit, scan_security_posture, OsvAuditReport, SecurityPostureReport,
};
use crate::scanners::system_monitor::{sample_system_monitor, SystemMonitorSnapshot};
use crate::utils::backup::append_action_log;
use crate::utils::cmd_utils::{run_command_streaming, run_silent_with_timeout};
use crate::utils::fs_utils::{
    clean_path_safe, get_drive_space, is_reparse_point, scan_directory_safe,
    strip_extended_path_prefix,
};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;
use uuid::Uuid;

fn sys_drive_letter() -> char {
    std::env::var("SystemDrive")
        .ok()
        .and_then(|s| s.trim().chars().next())
        .filter(|c| c.is_ascii_alphabetic())
        .map(|c| c.to_ascii_uppercase())
        .unwrap_or('C')
}

fn sys_root_path() -> PathBuf {
    std::env::var("SystemRoot")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(format!("{}:\\Windows", sys_drive_letter())))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DevAiScanReport {
    pub project_artifacts: Vec<ProjectArtifactItem>,
    pub dev_caches: Vec<crate::models::DiagnosticIssue>,
    pub ai_agents: Vec<AiAgentStorageItem>,
    pub local_ai_models: Vec<LocalAiModelItem>,
    pub git_worktrees: Vec<GitWorktreeItem>,
    pub docker: DockerSummary,
    pub wsl_disks: Vec<WslDistroDisk>,
    pub scanned_roots: Vec<String>,
    pub duration_ms: u64,
}

pub fn get_knowledge_base() -> Vec<KnowledgeEntry> {
    all_entries().to_vec()
}

pub async fn inspect_dropped_paths(paths: Vec<String>) -> Result<Vec<CleanupQueueItem>, String> {
    tokio::task::spawn_blocking(move || {
        let mut out = Vec::new();
        for raw in paths {
            let clean = strip_extended_path_prefix(Path::new(&raw));
            if !clean.exists() {
                continue;
            }
            let is_dir = clean.is_dir();
            let size_bytes = if is_dir {
                scan_directory_safe(&clean, Some(4), 1).total_bytes
            } else {
                fs::metadata(&clean).map(|m| m.len()).unwrap_or(0)
            };
            let label = clean
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_else(|| clean.to_string_lossy().to_string());
            let verdict = evaluate_path_verdict(&clean);
            out.push(CleanupQueueItem {
                id: format!("drop_{}", Uuid::new_v4()),
                path: clean.to_string_lossy().to_string(),
                label,
                size_bytes,
                category: "drag_drop".to_string(),
                verdict,
                knowledge_id: None,
                deletion_mode: DeletionMode::RecycleBin,
                native_command: None,
                is_dir,
                source_tab: "drag_drop".to_string(),
                row_note_en: Some("Added via drag & drop — moves to Recycle Bin.".to_string()),
                row_note_fa: Some("از طریق کشیدن و رها کردن اضافه شد — به سطل بازیافت منتقل می‌شود.".to_string()),
            });
        }
        out
    })
    .await
    .map_err(|e| format!("Inspect dropped paths failed: {e}"))
}

pub async fn execute_cleanup_queue_cmd(
    items: Vec<CleanupQueueItem>,
) -> Result<BatchExecuteResult, String> {
    tokio::task::spawn_blocking(move || {
        let res = execute_cleanup_queue(&items);
        for msg in &res.messages {
            if msg.ok {
                invalidate_path_in_index(&msg.path);
            }
        }
        if res.succeeded_count > 0 {
            invalidate_system_data_cache();
        }
        res
    })
    .await
    .map_err(|e| format!("Cleanup execution failed: {e}"))
}

pub fn list_cleanup_ledger() -> Vec<CleanupBatchRecord> {
    load_ledger()
}

pub async fn put_back_cleanup_batch(batch_id: String) -> Result<PutBackResult, String> {
    tokio::task::spawn_blocking(move || put_back_batch(&batch_id))
        .await
        .map_err(|e| format!("Put Back failed: {e}"))?
}

pub fn get_yearly_recap() -> YearlyRecapStats {
    load_yearly_recap()
}

pub async fn graceful_quit_app(
    app_name: String,
    process_names: Vec<String>,
    pids: Vec<u32>,
) -> Result<GracefulQuitResult, String> {
    tokio::task::spawn_blocking(move || request_graceful_quit(&app_name, &process_names, &pids))
        .await
        .map_err(|e| format!("Graceful quit failed: {e}"))
}

pub async fn list_volumes() -> Result<Vec<VolumeInfo>, String> {
    tokio::task::spawn_blocking(list_volumes_with_history)
        .await
        .map_err(|e| format!("Volume listing failed: {e}"))
}

pub async fn get_disk_overview_breakdown(
    drive_root: Option<String>,
) -> Result<DiskOverviewBreakdown, String> {
    let cached = crate::get_cached_scan_report();
    let root = drive_root.unwrap_or_else(|| r"C:\".to_string());
    tokio::task::spawn_blocking(move || compute_disk_overview_breakdown(&root, cached.as_ref()))
        .await
        .map_err(|e| format!("Disk breakdown failed: {e}"))
}

pub async fn build_disk_index_cmd(drive_root: String) -> Result<IndexBuildStats, String> {
    tokio::task::spawn_blocking(move || build_disk_index(&drive_root))
        .await
        .map_err(|e| format!("Index build failed: {e}"))?
}

pub async fn browse_explorer_node_cmd(
    drive_root: String,
    target_path: Option<String>,
) -> Result<ExplorerNodeReport, String> {
    tokio::task::spawn_blocking(move || browse_explorer_node(&drive_root, target_path.as_deref()))
        .await
        .map_err(|e| format!("Explorer browse failed: {e}"))?
}

pub async fn search_disk_index_cmd(
    drive_root: String,
    query: String,
    limit: Option<usize>,
) -> Result<Vec<IndexedEntry>, String> {
    tokio::task::spawn_blocking(move || {
        search_disk_index(&drive_root, &query, limit.unwrap_or(60))
    })
    .await
    .map_err(|e| format!("Index search failed: {e}"))?
}

pub async fn get_everything_else_buckets(
    drive_root: String,
) -> Result<Vec<EverythingElseBucket>, String> {
    tokio::task::spawn_blocking(move || build_everything_else_buckets(&drive_root))
        .await
        .map_err(|e| format!("Everything Else failed: {e}"))
}

pub async fn get_growth_report(
    drive_root: String,
    window_days: u32,
) -> Result<GrowthReport, String> {
    tokio::task::spawn_blocking(move || compute_growth_report(&drive_root, window_days))
        .await
        .map_err(|e| format!("Growth report failed: {e}"))?
}

pub async fn export_explorer_view_cmd(
    drive_root: String,
    target_path: Option<String>,
    format: String,
) -> Result<String, String> {
    tokio::task::spawn_blocking(move || {
        export_explorer_view(&drive_root, target_path.as_deref(), &format)
    })
    .await
    .map_err(|e| format!("Export explorer view failed: {e}"))?
}

pub async fn run_dism_component_cleanup() -> Result<FixItemResult, String> {
    tokio::task::spawn_blocking(|| {
        if !is_elevated() {
            return Ok(FixItemResult {
                issue_id: "sys_winsxs_cleanup".to_string(),
                title_en: "DISM Component Store Cleanup".to_string(),
                title_fa: "پاکسازی مخزن کامپوننت‌های ویندوز (DISM)".to_string(),
                success: false,
                partial: false,
                message_en: "Administrator privileges are required to run DISM /StartComponentCleanup.".to_string(),
                message_fa: "برای اجرای DISM /StartComponentCleanup دسترسی مدیر (Administrator) لازم است.".to_string(),
                freed_bytes: 0,
                items_fixed: 0,
                items_skipped: 1,
                backup_ids: vec![],
                raw_output: None,
            });
        }

        let drv_root = format!("{}:\\", sys_drive_letter());
        let (_, free_before) = get_drive_space(&drv_root);
        let mut last_pct: u8 = 5;

        let res = run_command_streaming(
            "dism.exe",
            &["/Online", "/Cleanup-Image", "/StartComponentCleanup"],
            |line, pct| {
                if let Some(p) = pct {
                    last_pct = p.max(last_pct);
                }
                let _ = crate::progress_sender().send(ProgressEvent {
                    operation: "fix".to_string(),
                    stage: "dism_cleanup".to_string(),
                    percent: last_pct,
                    message_en: if let Some(p) = pct {
                        format!("Cleaning WinSxS Component Store (DISM): {p}%")
                    } else {
                        "Running DISM /Online /Cleanup-Image /StartComponentCleanup...".to_string()
                    },
                    message_fa: if let Some(p) = pct {
                        format!("در حال پاکسازی مخزن WinSxS با DISM: {p}٪")
                    } else {
                        "در حال اجرای DISM /StartComponentCleanup...".to_string()
                    },
                    log_line: Some(line.to_string()),
                });
            },
        )?;

        let (_, free_after) = get_drive_space(&drv_root);
        let freed_bytes = free_after.saturating_sub(free_before);
        invalidate_system_data_cache();

        let err_detail = if !res.stderr.trim().is_empty() {
            res.stderr.trim()
        } else {
            res.stdout.trim()
        };
        let item_res = FixItemResult {
            issue_id: "sys_winsxs_cleanup".to_string(),
            title_en: "DISM Component Store Cleanup".to_string(),
            title_fa: "پاکسازی مخزن کامپوننت‌های ویندوز (DISM)".to_string(),
            success: res.success,
            partial: false,
            message_en: if res.success {
                format!(
                    "Windows Component Store (WinSxS) cleaned via DISM ({:.1} MB freed).",
                    freed_bytes as f64 / (1024.0 * 1024.0)
                )
            } else {
                format!("DISM failed (exit {}): {}", res.exit_code, err_detail.chars().take(220).collect::<String>())
            },
            message_fa: if res.success {
                format!(
                    "مخزن WinSxS ویندوز با DISM پاکسازی شد ({:.1} مگابایت فضا آزاد شد).",
                    freed_bytes as f64 / (1024.0 * 1024.0)
                )
            } else {
                format!("اجرای DISM با کد خطای {} ناموفق بود.", res.exit_code)
            },
            freed_bytes,
            items_fixed: usize::from(res.success),
            items_skipped: usize::from(!res.success),
            backup_ids: vec![],
            raw_output: Some(format!("{}\n{}", res.stdout.trim(), res.stderr.trim())),
        };

        if item_res.success && freed_bytes > 0 {
            record_yearly_recap("system_slimming", freed_bytes, 1);
        }
        append_action_log(ActionLogEntry {
            id: Uuid::new_v4().to_string(),
            timestamp: Utc::now().to_rfc3339(),
            action_type: "fix".to_string(),
            summary_en: item_res.message_en.clone(),
            summary_fa: item_res.message_fa.clone(),
            success: item_res.success,
            freed_bytes,
            items_affected: item_res.items_fixed,
            details: item_res.raw_output.clone().unwrap_or_default(),
        });
        Ok(item_res)
    })
    .await
    .map_err(|e| format!("DISM cleanup failed: {e}"))?
}

/// Launches official Windows Disk Cleanup (`cleanmgr.exe`) for safely removing `Windows.old`.
pub async fn clean_windows_old_cmd() -> Result<FixItemResult, String> {
    tokio::task::spawn_blocking(|| {
        let drv = sys_drive_letter().to_string();
        let ok = std::process::Command::new("cleanmgr.exe")
            .args(["/d", &drv])
            .spawn()
            .is_ok();
        Ok(FixItemResult {
            issue_id: "sys_windows_old".to_string(),
            title_en: "Clean Previous Windows Installation (Windows.old)".to_string(),
            title_fa: "پاکسازی نسخه قبلی ویندوز (Windows.old)".to_string(),
            success: ok,
            partial: false,
            message_en: if ok {
                format!("Launched Windows Disk Cleanup (cleanmgr /d {drv}). Select 'Clean up system files' -> 'Previous Windows installation(s)'.")
            } else {
                "Failed to launch cleanmgr.exe.".to_string()
            },
            message_fa: if ok {
                "ابزار رسمی Disk Cleanup باز شد. گزینه Clean up system files و سپس Previous Windows installation(s) را انتخاب کنید.".to_string()
            } else {
                "اجرای ابزار cleanmgr.exe ناموفق بود.".to_string()
            },
            freed_bytes: 0,
            items_fixed: usize::from(ok),
            items_skipped: usize::from(!ok),
            backup_ids: vec![],
            raw_output: None,
        })
    })
    .await
    .map_err(|e| format!("Clean Windows.old failed: {e}"))?
}

/// Safely cleans Windows Delivery Optimization Cache contents (requires Administrator).
pub async fn clean_delivery_opt_cmd() -> Result<FixItemResult, String> {
    tokio::task::spawn_blocking(|| {
        if !is_elevated() {
            return Ok(FixItemResult {
                issue_id: "sys_delivery_opt".to_string(),
                title_en: "Clean Delivery Optimization Cache".to_string(),
                title_fa: "پاکسازی کش Delivery Optimization".to_string(),
                success: false,
                partial: false,
                message_en: "Administrator privileges are required to clear Delivery Optimization Cache.".to_string(),
                message_fa: "برای پاکسازی کش Delivery Optimization دسترسی مدیر لازم است.".to_string(),
                freed_bytes: 0,
                items_fixed: 0,
                items_skipped: 1,
                backup_ids: vec![],
                raw_output: None,
            });
        }
        let _ = run_silent_with_timeout("net.exe", &["stop", "dosvc"], 10_000);
        let do_dir = sys_root_path().join(
            r"ServiceProfiles\NetworkService\AppData\Local\Microsoft\Windows\DeliveryOptimization\Cache",
        );
        let outcome = clean_path_safe(&do_dir, true);
        let _ = run_silent_with_timeout("net.exe", &["start", "dosvc"], 10_000);
        invalidate_system_data_cache();

        let ok = outcome.errors.is_empty() && !(outcome.removed_count == 0 && outcome.skipped_count > 0);
        let res = FixItemResult {
            issue_id: "sys_delivery_opt".to_string(),
            title_en: "Clean Delivery Optimization Cache".to_string(),
            title_fa: "پاکسازی کش Delivery Optimization".to_string(),
            success: ok,
            partial: outcome.removed_count > 0 && outcome.skipped_count > 0,
            message_en: format!(
                "Cleared {} Delivery Optimization file(s) ({:.1} MB freed, {} skipped).",
                outcome.removed_count,
                outcome.freed_bytes as f64 / (1024.0 * 1024.0),
                outcome.skipped_count
            ),
            message_fa: format!(
                "{} فایل کش Delivery Optimization پاکسازی شد ({:.1} مگابایت آزاد شد).",
                outcome.removed_count,
                outcome.freed_bytes as f64 / (1024.0 * 1024.0)
            ),
            freed_bytes: outcome.freed_bytes,
            items_fixed: outcome.removed_count,
            items_skipped: outcome.skipped_count,
            backup_ids: vec![],
            raw_output: if outcome.errors.is_empty() { None } else { Some(outcome.errors.join("\n")) },
        };
        if res.success && res.freed_bytes > 0 {
            record_yearly_recap("system_slimming", res.freed_bytes, res.items_fixed);
        }
        append_action_log(ActionLogEntry {
            id: Uuid::new_v4().to_string(),
            timestamp: Utc::now().to_rfc3339(),
            action_type: "fix".to_string(),
            summary_en: res.message_en.clone(),
            summary_fa: res.message_fa.clone(),
            success: res.success,
            freed_bytes: res.freed_bytes,
            items_affected: res.items_fixed,
            details: do_dir.to_string_lossy().to_string(),
        });
        Ok(res)
    })
    .await
    .map_err(|e| format!("Delivery Optimization cleanup failed: {e}"))?
}

/// Safely cleans Windows Kernel Crash Dumps (`MEMORY.DMP`, `Minidump`, `LiveKernelReports`).
pub async fn clean_crash_dumps_cmd() -> Result<FixItemResult, String> {
    tokio::task::spawn_blocking(|| {
        if !is_elevated() {
            return Ok(FixItemResult {
                issue_id: "sys_crash_dumps".to_string(),
                title_en: "Clean Kernel Crash Dumps".to_string(),
                title_fa: "پاکسازی دامپ‌های کرش کرنل".to_string(),
                success: false,
                partial: false,
                message_en: "Administrator privileges are required to remove Windows crash dumps.".to_string(),
                message_fa: "برای پاکسازی فایل‌های دامپ کرش دسترسی مدیر لازم است.".to_string(),
                freed_bytes: 0,
                items_fixed: 0,
                items_skipped: 1,
                backup_ids: vec![],
                raw_output: None,
            });
        }
        let win_root = sys_root_path();
        let mut freed = 0u64;
        let mut removed = 0usize;
        let mut skipped = 0usize;
        let mut errs = Vec::new();

        let mem_dmp = win_root.join("MEMORY.DMP");
        if mem_dmp.is_file() && !is_reparse_point(&mem_dmp) {
            let out = clean_path_safe(&mem_dmp, false);
            freed = freed.saturating_add(out.freed_bytes);
            removed += out.removed_count;
            skipped += out.skipped_count;
            errs.extend(out.errors);
        }
        for sub in ["Minidump", "LiveKernelReports"] {
            let dir = win_root.join(sub);
            if dir.is_dir() && !is_reparse_point(&dir) {
                let out = clean_path_safe(&dir, true);
                freed = freed.saturating_add(out.freed_bytes);
                removed += out.removed_count;
                skipped += out.skipped_count;
                errs.extend(out.errors);
            }
        }
        invalidate_system_data_cache();

        let ok = errs.is_empty() && !(removed == 0 && skipped > 0);
        let res = FixItemResult {
            issue_id: "sys_crash_dumps".to_string(),
            title_en: "Clean Kernel Crash Dumps".to_string(),
            title_fa: "پاکسازی دامپ‌های کرش کرنل".to_string(),
            success: ok,
            partial: removed > 0 && skipped > 0,
            message_en: format!(
                "Removed {removed} crash dump file(s) ({:.1} MB freed, {skipped} skipped).",
                freed as f64 / (1024.0 * 1024.0)
            ),
            message_fa: format!(
                "{removed} فایل دامپ کرش پاکسازی شد ({:.1} مگابایت آزاد شد).",
                freed as f64 / (1024.0 * 1024.0)
            ),
            freed_bytes: freed,
            items_fixed: removed,
            items_skipped: skipped,
            backup_ids: vec![],
            raw_output: if errs.is_empty() { None } else { Some(errs.join("\n")) },
        };
        if res.success && freed > 0 {
            record_yearly_recap("system_slimming", freed, removed);
        }
        append_action_log(ActionLogEntry {
            id: Uuid::new_v4().to_string(),
            timestamp: Utc::now().to_rfc3339(),
            action_type: "fix".to_string(),
            summary_en: res.message_en.clone(),
            summary_fa: res.message_fa.clone(),
            success: res.success,
            freed_bytes: freed,
            items_affected: removed,
            details: "MEMORY.DMP; Minidump; LiveKernelReports".to_string(),
        });
        Ok(res)
    })
    .await
    .map_err(|e| format!("Crash dump cleanup failed: {e}"))?
}

/// Safely removes verified unbound superseded third-party drivers via `pnputil /delete-driver`.
pub async fn clean_superseded_drivers_cmd() -> Result<FixItemResult, String> {
    tokio::task::spawn_blocking(|| {
        let res = clean_superseded_driver_packages();
        if res.success && res.freed_bytes > 0 {
            record_yearly_recap("system_slimming", res.freed_bytes, res.items_fixed);
        }
        append_action_log(ActionLogEntry {
            id: Uuid::new_v4().to_string(),
            timestamp: Utc::now().to_rfc3339(),
            action_type: "fix".to_string(),
            summary_en: res.message_en.clone(),
            summary_fa: res.message_fa.clone(),
            success: res.success,
            freed_bytes: res.freed_bytes,
            items_affected: res.items_fixed,
            details: res.raw_output.clone().unwrap_or_default(),
        });
        Ok(res)
    })
    .await
    .map_err(|e| format!("Superseded driver cleanup failed: {e}"))?
}

/// Shrinks `hiberfil.sys` safely by ~40% while preserving Windows Fast Startup (`powercfg /h /type reduced`).
pub async fn reduce_hibernation_cmd() -> Result<FixItemResult, String> {
    tokio::task::spawn_blocking(|| {
        if !is_elevated() {
            return Ok(FixItemResult {
                issue_id: "sys_hiberfil".to_string(),
                title_en: "Reduce Hibernation File Size".to_string(),
                title_fa: "کاهش حجم فایل Hibernation".to_string(),
                success: false,
                partial: false,
                message_en: "Administrator privileges are required to run `powercfg /h /type reduced`.".to_string(),
                message_fa: "برای اجرای `powercfg /h /type reduced` دسترسی مدیر لازم است.".to_string(),
                freed_bytes: 0,
                items_fixed: 0,
                items_skipped: 1,
                backup_ids: vec![],
                raw_output: None,
            });
        }
        let hiber = PathBuf::from(format!("{}:\\hiberfil.sys", sys_drive_letter()));
        let before = fs::metadata(&hiber).map(|m| m.len()).unwrap_or(0);
        let run = run_silent_with_timeout("powercfg.exe", &["/h", "/type", "reduced"], 10_000)?;
        let after = fs::metadata(&hiber).map(|m| m.len()).unwrap_or(before);
        let freed = before.saturating_sub(after);
        invalidate_system_data_cache();

        let res = FixItemResult {
            issue_id: "sys_hiberfil".to_string(),
            title_en: "Reduce Hibernation File Size".to_string(),
            title_fa: "کاهش حجم فایل Hibernation".to_string(),
            success: run.success,
            partial: false,
            message_en: if run.success {
                format!(
                    "Switched hibernation to reduced mode (Fast Startup kept) — freed {:.1} MB.",
                    freed as f64 / (1024.0 * 1024.0)
                )
            } else {
                format!("powercfg failed (exit {}): {} {}", run.exit_code, run.stdout.trim(), run.stderr.trim())
            },
            message_fa: if run.success {
                format!(
                    "فایل Hibernation با حفظ Fast Startup به حالت کم‌حجم تغییر یافت ({:.1} مگابایت آزاد شد).",
                    freed as f64 / (1024.0 * 1024.0)
                )
            } else {
                format!("اجرای powercfg با خطا مواجه شد (کد {}).", run.exit_code)
            },
            freed_bytes: freed,
            items_fixed: usize::from(run.success),
            items_skipped: usize::from(!run.success),
            backup_ids: vec![],
            raw_output: Some(format!("{}\n{}", run.stdout.trim(), run.stderr.trim())),
        };
        if res.success && freed > 0 {
            record_yearly_recap("system_slimming", freed, 1);
        }
        append_action_log(ActionLogEntry {
            id: Uuid::new_v4().to_string(),
            timestamp: Utc::now().to_rfc3339(),
            action_type: "fix".to_string(),
            summary_en: res.message_en.clone(),
            summary_fa: res.message_fa.clone(),
            success: res.success,
            freed_bytes: freed,
            items_affected: res.items_fixed,
            details: "powercfg /h /type reduced".to_string(),
        });
        Ok(res)
    })
    .await
    .map_err(|e| format!("Reduce hibernation failed: {e}"))?
}

pub async fn scan_app_caches_v2() -> Result<AppCachesScanReport, String> {
    tokio::task::spawn_blocking(scan_app_caches)
        .await
        .map_err(|e| format!("App caches scan failed: {e}"))
}

pub async fn compact_sqlite_db_cmd(db_path: String) -> Result<(u64, u64), String> {
    tokio::task::spawn_blocking(move || compact_sqlite_database(Path::new(&db_path)))
        .await
        .map_err(|e| format!("SQLite compaction failed: {e}"))?
}

pub async fn scan_dev_ai_suite(
    extra_project_roots: Option<Vec<String>>,
) -> Result<DevAiScanReport, String> {
    tokio::task::spawn_blocking(move || {
        let start = Instant::now();
        let settings = load_settings();
        let mut extra: Vec<PathBuf> = settings.project_roots.into_iter().map(PathBuf::from).collect();
        if let Some(more) = extra_project_roots {
            extra.extend(more.into_iter().map(PathBuf::from));
        }

        // Run project_artifacts IN PARALLEL with independent scanners; only git_worktrees waits on scanned_roots
        let (
            (project_artifacts, scanned_roots),
            dev_caches,
            ai_agents,
            local_ai_models,
            docker,
            wsl_disks,
        ) = std::thread::scope(|s| {
            let h_art = s.spawn(|| scan_project_artifacts(&extra));
            let h0 = s.spawn(crate::scanners::dev_cache::scan_dev_caches);
            let h1 = s.spawn(scan_ai_agent_storage);
            let h2 = s.spawn(scan_local_ai_models);
            let h4 = s.spawn(scan_docker_summary);
            let h5 = s.spawn(scan_wsl_disks);
            (
                h_art.join().unwrap_or_default(),
                h0.join().unwrap_or_default(),
                h1.join().unwrap_or_default(),
                h2.join().unwrap_or_default(),
                h4.join().unwrap_or(DockerSummary {
                    available: false,
                    images_reclaimable_bytes: 0,
                    build_cache_reclaimable_bytes: 0,
                    containers_reclaimable_bytes: 0,
                    total_reclaimable_bytes: 0,
                    note_en: String::new(),
                    note_fa: String::new(),
                }),
                h5.join().unwrap_or_default(),
            )
        });
        let root_bufs: Vec<PathBuf> = scanned_roots.iter().map(PathBuf::from).collect();
        let git_worktrees = scan_git_worktrees(&root_bufs);

        DevAiScanReport {
            project_artifacts,
            dev_caches,
            ai_agents,
            local_ai_models,
            git_worktrees,
            docker,
            wsl_disks,
            scanned_roots,
            duration_ms: start.elapsed().as_millis() as u64,
        }
    })
    .await
    .map_err(|e| format!("Dev & AI scan failed: {e}"))
}

pub async fn compact_wsl_vhdx_cmd(vhdx_path: String) -> Result<(u64, u64, String), String> {
    tokio::task::spawn_blocking(move || {
        if is_elevated() {
            compact_wsl_vhdx(&vhdx_path)
        } else {
            let before = fs::metadata(&vhdx_path).map(|m| m.len()).unwrap_or(0);
            let res = run_elevated_operation("compact_wsl", Some(&vhdx_path))?;
            if res.success {
                Ok((before, res.freed_bytes, res.message_en))
            } else {
                Err(res.message_en)
            }
        }
    })
    .await
    .map_err(|e| format!("WSL2/Docker VHDX compaction failed: {e}"))?
}

pub async fn scan_large_files_cmd(
    min_mb: u64,
    extra_folders: Option<Vec<String>>,
) -> Result<LargeFilesReport, String> {
    tokio::task::spawn_blocking(move || {
        let settings = load_settings();
        let mut folders: Vec<PathBuf> = settings
            .extra_scan_folders
            .into_iter()
            .map(PathBuf::from)
            .collect();
        if let Some(more) = extra_folders {
            folders.extend(more.into_iter().map(PathBuf::from));
        }
        scan_large_files(min_mb, &folders)
    })
    .await
    .map_err(|e| format!("Large files scan failed: {e}"))
}

pub async fn scan_duplicates_cmd(
    min_mb: u64,
    extra_folders: Option<Vec<String>>,
) -> Result<DuplicatesScanReport, String> {
    tokio::task::spawn_blocking(move || {
        let settings = load_settings();
        let mut folders: Vec<PathBuf> = settings
            .extra_scan_folders
            .into_iter()
            .map(PathBuf::from)
            .collect();
        if let Some(more) = extra_folders {
            folders.extend(more.into_iter().map(PathBuf::from));
        }
        scan_duplicates(min_mb, &folders)
    })
    .await
    .map_err(|e| format!("Duplicates scan failed: {e}"))
}

pub async fn move_file_verified_cmd(
    src_path: String,
    dest_dir: String,
) -> Result<(String, u64, String), String> {
    tokio::task::spawn_blocking(move || {
        let res = move_file_verified(Path::new(&src_path), Path::new(&dest_dir), true)?;
        invalidate_path_in_index(&src_path);
        Ok(res)
    })
    .await
    .map_err(|e| format!("Verified move failed: {e}"))?
}

pub async fn offload_onedrive_file_cmd(path: String) -> Result<(String, String), String> {
    tokio::task::spawn_blocking(move || offload_onedrive_file(Path::new(&path)))
        .await
        .map_err(|e| format!("OneDrive offload failed: {e}"))?
}

pub async fn scan_installed_apps_cmd() -> Result<Vec<InstalledAppRecord>, String> {
    tokio::task::spawn_blocking(scan_installed_apps)
        .await
        .map_err(|e| format!("Installed apps scan failed: {e}"))
}

pub async fn uninstall_app_cmd(
    app: InstalledAppRecord,
    leftover_paths: Vec<String>,
) -> Result<(String, String), String> {
    tokio::task::spawn_blocking(move || uninstall_app_and_leftovers(&app, &leftover_paths))
        .await
        .map_err(|e| format!("App uninstall failed: {e}"))?
}

pub async fn scan_cli_tools_cmd() -> Result<Vec<CliToolPackage>, String> {
    tokio::task::spawn_blocking(scan_cli_tools)
        .await
        .map_err(|e| format!("CLI tools scan failed: {e}"))
}

pub async fn run_cli_package_action_cmd(
    manager: String,
    name: String,
    action: String,
) -> Result<(String, String), String> {
    tokio::task::spawn_blocking(move || run_cli_package_action(&manager, &name, &action))
        .await
        .map_err(|e| format!("CLI package action failed: {e}"))?
}

pub async fn scan_security_posture_cmd() -> Result<SecurityPostureReport, String> {
    tokio::task::spawn_blocking(scan_security_posture)
        .await
        .map_err(|e| format!("Security posture scan failed: {e}"))
}

pub async fn run_osv_audit_cmd() -> Result<OsvAuditReport, String> {
    tokio::task::spawn_blocking(run_osv_vulnerability_audit)
        .await
        .map_err(|e| format!("OSV audit failed: {e}"))?
}

pub async fn sample_system_monitor_cmd() -> Result<SystemMonitorSnapshot, String> {
    tokio::task::spawn_blocking(sample_system_monitor)
        .await
        .map_err(|e| format!("System monitor sample failed: {e}"))
}

pub fn get_v2_settings() -> WinMedicSettings {
    load_settings()
}

pub async fn save_v2_settings(settings: WinMedicSettings) -> Result<WinMedicSettings, String> {
    tokio::task::spawn_blocking(move || {
        save_settings(&settings)?;
        let mut errs = Vec::new();
        if let Err(e) = sync_scheduled_tasks(&settings) {
            errs.push(format!("Scheduled task sync: {e}"));
        }
        if let Err(e) = set_explorer_context_menu(settings.explorer_context_menu) {
            errs.push(format!("Explorer context menu: {e}"));
        }
        if !errs.is_empty() {
            return Err(format!(
                "Settings saved, but Windows integration failed: {}",
                errs.join(" | ")
            ));
        }
        Ok(settings)
    })
    .await
    .map_err(|e| format!("Save settings failed: {e}"))?
}

pub async fn preview_auto_clean_cmd() -> Result<AutoCleanDryRunReport, String> {
    tokio::task::spawn_blocking(|| {
        let settings = load_settings();
        preview_auto_clean(&settings)
    })
    .await
    .map_err(|e| format!("Auto-clean preview failed: {e}"))
}

pub async fn execute_auto_clean_cmd() -> Result<BatchExecuteResult, String> {
    tokio::task::spawn_blocking(|| {
        let settings = load_settings();
        execute_auto_clean_now(&settings)
    })
    .await
    .map_err(|e| format!("Auto-clean run failed: {e}"))
}

pub async fn clean_self_uninstall_cmd(
    remove_cache_and_index: bool,
) -> Result<SelfUninstallReport, String> {
    tokio::task::spawn_blocking(move || clean_self_uninstall(remove_cache_and_index))
        .await
        .map_err(|e| format!("Self-uninstall cleanup failed: {e}"))
}

// ============================================================================
// RAM & Background Services Optimizer Commands
// ============================================================================

pub async fn scan_ram_optimizer_cmd() -> Result<RamScanReport, String> {
    tokio::task::spawn_blocking(|| {
        let keep = load_settings().ram_keep_running;
        scan_ram_optimizer(&keep)
    })
    .await
    .map_err(|e| format!("RAM optimizer scan failed: {e}"))
}

pub async fn optimize_ram_cmd(req: RamOptimizeRequest) -> Result<RamOptimizeResult, String> {
    tokio::task::spawn_blocking(move || {
        let keep = load_settings().ram_keep_running;
        optimize_ram(req, &keep)
    })
    .await
    .map_err(|e| format!("RAM optimization failed: {e}"))
}

pub async fn load_ram_session_cmd() -> Result<Option<RamOptimizerSession>, String> {
    tokio::task::spawn_blocking(load_saved_session)
        .await
        .map_err(|e| format!("Load RAM session failed: {e}"))
}

pub async fn restore_ram_session_cmd() -> Result<RamRestoreResult, String> {
    tokio::task::spawn_blocking(restore_ram_session)
        .await
        .map_err(|e| format!("Restore RAM session failed: {e}"))?
}

pub async fn control_single_service_cmd(
    service_name: String,
    action: String,
) -> Result<String, String> {
    tokio::task::spawn_blocking(move || control_single_service(&service_name, &action))
        .await
        .map_err(|e| format!("Service control failed: {e}"))?
}

pub async fn toggle_ram_keep_running_cmd(app_key: String) -> Result<WinMedicSettings, String> {
    tokio::task::spawn_blocking(move || {
        let key = app_key.trim().to_string();
        if key.is_empty() {
            return Err("Empty app key.".to_string());
        }
        let mut settings = load_settings();
        let low = key.to_lowercase();
        if let Some(pos) = settings
            .ram_keep_running
            .iter()
            .position(|k| k.trim().to_lowercase() == low)
        {
            settings.ram_keep_running.remove(pos);
        } else {
            settings.ram_keep_running.push(key);
        }
        save_settings(&settings)?;
        Ok(settings)
    })
    .await
    .map_err(|e| format!("Toggle keep-running failed: {e}"))?
}

pub async fn run_auto_ram_guard_now_cmd(
    force: bool,
    threshold_pct: u8,
    flush_standby: bool,
) -> Result<Option<RamOptimizeResult>, String> {
    tokio::task::spawn_blocking(move || {
        if force {
            let req = RamOptimizeRequest {
                app_ids: Vec::new(),
                service_names: Vec::new(),
                stop_linked_services: false,
                set_services_manual: false,
                force_close_headless: false,
                flush_standby_cache: flush_standby && is_elevated(),
                trim_background_working_sets: true,
            };
            Some(optimize_ram(req, &[]))
        } else {
            run_auto_ram_guard_pass(threshold_pct, flush_standby)
        }
    })
    .await
    .map_err(|e| format!("Auto RAM Guard failed: {e}"))
}

// ============================================================================
// Pack 2 Commands: File Locksmith, Debloat & Privacy, Context Menu, Time Machine
// ============================================================================

pub async fn inspect_file_locks_cmd(path: String) -> Result<FileLocksmithReport, String> {
    tokio::task::spawn_blocking(move || inspect_file_locks(&path))
        .await
        .map_err(|e| format!("File Locksmith failed: {e}"))?
}

pub async fn unlock_locking_process_cmd(pid: u32, force: bool) -> Result<UnlockResult, String> {
    tokio::task::spawn_blocking(move || unlock_locking_process(pid, force))
        .await
        .map_err(|e| format!("Unlock process failed: {e}"))?
}

pub async fn trash_unlocked_path_cmd(path: String) -> Result<BatchExecuteResult, String> {
    tokio::task::spawn_blocking(move || {
        let trimmed = path.trim().trim_matches('"').to_string();
        let p = Path::new(&trimmed);
        if trimmed.is_empty() || !p.exists() {
            return Err("Path does not exist.".to_string());
        }
        let is_dir = p.is_dir();
        let size_bytes = if is_dir {
            scan_directory_safe(p, Some(4), 0).total_bytes
        } else {
            fs::metadata(p).map(|m| m.len()).unwrap_or(0)
        };
        let label = p
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| trimmed.clone());
        let verdict = evaluate_path_verdict(p);
        let item = CleanupQueueItem {
            id: format!("locksmith_{}", uuid::Uuid::new_v4()),
            path: trimmed,
            label,
            size_bytes,
            category: "file_locksmith".to_string(),
            verdict,
            knowledge_id: None,
            deletion_mode: DeletionMode::RecycleBin,
            native_command: None,
            is_dir,
            source_tab: "disk_explorer".to_string(),
            row_note_en: None,
            row_note_fa: None,
        };
        Ok(execute_cleanup_queue(&[item]))
    })
    .await
    .map_err(|e| format!("Move to Recycle Bin failed: {e}"))?
}

pub async fn scan_debloat_tweaks_cmd() -> Result<DebloatScanReport, String> {
    tokio::task::spawn_blocking(scan_debloat_tweaks)
        .await
        .map_err(|e| format!("Debloat scan failed: {e}"))
}

pub async fn apply_debloat_tweaks_cmd(ids: Vec<String>) -> Result<DebloatActionResult, String> {
    tokio::task::spawn_blocking(move || apply_debloat_tweaks(&ids))
        .await
        .map_err(|e| format!("Debloat apply failed: {e}"))
}

pub async fn restore_debloat_tweaks_cmd(ids: Vec<String>) -> Result<DebloatActionResult, String> {
    tokio::task::spawn_blocking(move || restore_debloat_tweaks(&ids))
        .await
        .map_err(|e| format!("Debloat restore failed: {e}"))
}

pub async fn scan_context_menu_cmd() -> Result<ContextMenuScanReport, String> {
    tokio::task::spawn_blocking(scan_context_menu_entries)
        .await
        .map_err(|e| format!("Context menu scan failed: {e}"))
}

pub async fn toggle_context_menu_cmd(
    entry: ContextMenuEntry,
    enabled: bool,
) -> Result<String, String> {
    tokio::task::spawn_blocking(move || set_context_menu_enabled(&entry, enabled))
        .await
        .map_err(|e| format!("Context menu toggle failed: {e}"))?
}

pub async fn delete_context_menu_cmd(entry: ContextMenuEntry) -> Result<String, String> {
    tokio::task::spawn_blocking(move || delete_context_menu_entry(&entry))
        .await
        .map_err(|e| format!("Context menu delete failed: {e}"))?
}

pub async fn list_disk_snapshots_cmd(drive_root: String) -> Result<Vec<DiskSnapshotInfo>, String> {
    tokio::task::spawn_blocking(move || list_disk_snapshots(&drive_root))
        .await
        .map_err(|e| format!("List snapshots failed: {e}"))?
}

pub async fn take_disk_snapshot_cmd(
    drive_root: String,
    label: Option<String>,
) -> Result<DiskSnapshotInfo, String> {
    tokio::task::spawn_blocking(move || {
        take_manual_snapshot_from_index(&drive_root, label.as_deref())
    })
    .await
    .map_err(|e| format!("Take snapshot failed: {e}"))?
}

pub async fn compare_disk_snapshots_cmd(
    drive_root: String,
    before_id: String,
    after_id: String,
) -> Result<SnapshotDiffReport, String> {
    tokio::task::spawn_blocking(move || compare_snapshots(&drive_root, &before_id, &after_id))
        .await
        .map_err(|e| format!("Compare snapshots failed: {e}"))?
}

pub async fn delete_disk_snapshot_cmd(drive_root: String, snap_id: String) -> Result<(), String> {
    tokio::task::spawn_blocking(move || delete_disk_snapshot(&drive_root, &snap_id))
        .await
        .map_err(|e| format!("Delete snapshot failed: {e}"))?
}

// ============================================================================
// v2.1 Commands: Take Ownership, Restart Explorer, On-Demand UAC, Whitelist & Profiles
// ============================================================================

pub async fn take_ownership_cmd(path: String) -> Result<TakeOwnershipResult, String> {
    tokio::task::spawn_blocking(move || {
        if is_elevated() {
            take_ownership_safe(&path)
        } else {
            let res = run_elevated_operation("take_ownership", Some(&path))?;
            if res.success {
                Ok(TakeOwnershipResult {
                    target_path: res.details,
                    is_dir: Path::new(&path).is_dir(),
                    success: true,
                    message_en: res.message_en,
                    message_fa: res.message_fa,
                })
            } else {
                Err(res.message_en)
            }
        }
    })
    .await
    .map_err(|e| format!("Take ownership failed: {e}"))?
}

pub async fn restart_file_explorer_cmd() -> Result<String, String> {
    tokio::task::spawn_blocking(restart_file_explorer_safe)
        .await
        .map_err(|e| format!("Restart Explorer failed: {e}"))?
}

pub async fn flush_standby_elevated_cmd() -> Result<(bool, u64, String, String), String> {
    tokio::task::spawn_blocking(|| {
        if is_elevated() {
            let req = RamOptimizeRequest {
                app_ids: Vec::new(),
                service_names: Vec::new(),
                stop_linked_services: false,
                set_services_manual: false,
                force_close_headless: false,
                flush_standby_cache: true,
                trim_background_working_sets: true,
            };
            let res = optimize_ram(req, &[]);
            Ok((
                res.standby_flushed || res.freed_bytes > 0,
                res.freed_bytes,
                if res.standby_flushed {
                    "Standby cache flushed and background working sets trimmed.".to_string()
                } else {
                    format!("Trimmed {} background process(es).", res.trimmed_processes)
                },
                if res.standby_flushed {
                    "کش Standby رم تخلیه و حافظه پردازش‌های پس‌زمینه فشرده شد.".to_string()
                } else {
                    format!("حافظه {} پردازش پس‌زمینه فشرده شد.", res.trimmed_processes)
                },
            ))
        } else {
            let res = run_elevated_operation("flush_standby", None)?;
            Ok((res.success, res.freed_bytes, res.message_en, res.message_fa))
        }
    })
    .await
    .map_err(|e| format!("Standby flush failed: {e}"))?
}

pub async fn apply_debloat_tweaks_smart_cmd(
    ids: Vec<String>,
) -> Result<DebloatActionResult, String> {
    tokio::task::spawn_blocking(move || {
        if is_elevated() {
            return apply_debloat_tweaks(&ids);
        }
        let (admin_ids, user_ids): (Vec<String>, Vec<String>) = ids
            .into_iter()
            .partition(|id| id == "telemetry_basic");
        let mut combined = if !user_ids.is_empty() {
            apply_debloat_tweaks(&user_ids)
        } else {
            DebloatActionResult {
                succeeded: vec![],
                skipped: vec![],
                errors: vec![],
                backup_ids: vec![],
            }
        };
        if !admin_ids.is_empty() {
            let joined = admin_ids.join(",");
            match run_elevated_operation("apply_debloat_admin", Some(&joined)) {
                Ok(res) if res.success => combined.succeeded.extend(admin_ids),
                Ok(res) => combined.errors.push(res.message_en),
                Err(e) => combined.errors.push(e),
            }
        }
        combined
    })
    .await
    .map_err(|e| format!("Debloat apply failed: {e}"))
}

pub async fn whitelist_leftover_path_cmd(path: String, label: String) -> Result<(), String> {
    tokio::task::spawn_blocking(move || {
        add_ignore_rule(IgnoreTargetKind::Path, path, label)?;
        Ok(())
    })
    .await
    .map_err(|e| format!("Whitelist failed: {e}"))?
}

pub async fn export_profile_cmd(path: String) -> Result<(), String> {
    tokio::task::spawn_blocking(move || {
        let settings = load_settings();
        let rules = load_ignore_rules();
        let applied_debloat: Vec<String> = scan_debloat_tweaks()
            .tweaks
            .into_iter()
            .filter(|t| t.is_applied && !t.requires_admin)
            .map(|t| t.id)
            .collect();
        export_profile_to_path(Path::new(&path), &settings, &rules, &applied_debloat)
    })
    .await
    .map_err(|e| format!("Export profile failed: {e}"))?
}

pub async fn import_profile_cmd(path: String) -> Result<WinMedicProfileBundle, String> {
    tokio::task::spawn_blocking(move || {
        let bundle = import_profile_from_path(Path::new(&path))?;
        save_settings(&bundle.settings)?;
        if !bundle.ignore_rules.is_empty() {
            save_ignore_rules_to(&default_ignore_list_path(), &bundle.ignore_rules)?;
        }
        if !bundle.applied_debloat_ids.is_empty() {
            let safe_ids: Vec<String> = bundle
                .applied_debloat_ids
                .iter()
                .filter(|id| id.as_str() != "telemetry_basic")
                .cloned()
                .collect();
            if !safe_ids.is_empty() {
                let _ = apply_debloat_tweaks(&safe_ids);
            }
        }
        Ok(bundle)
    })
    .await
    .map_err(|e| format!("Import profile failed: {e}"))?
}

pub async fn apply_fresh_win11_preset_cmd() -> Result<(WinMedicSettings, DebloatActionResult), String> {
    tokio::task::spawn_blocking(|| {
        let cur = load_settings();
        let (next, ids) = build_fresh_win11_preset(&cur);
        save_settings(&next)?;
        let deb = apply_debloat_tweaks(&ids);
        Ok((next, deb))
    })
    .await
    .map_err(|e| format!("Fresh Win11 preset failed: {e}"))?
}

// ============================================================================
// v2.2 Commands: Steam Unplayed Games, Hibernation Control, Clipboard,
// Lifetime Stats, Share Card SVG, Snooze Reminders, Manual Update Check
// ============================================================================

pub async fn scan_unplayed_steam_games_cmd(
    min_age_days: u64,
    min_bytes: u64,
) -> Result<crate::scanners::steam_games::SteamGamesReport, String> {
    tokio::task::spawn_blocking(move || {
        crate::scanners::steam_games::scan_unplayed_steam_games(min_age_days, min_bytes)
    })
    .await
    .map_err(|e| format!("Steam games scan failed: {e}"))
}

pub async fn launch_steam_uninstall_cmd(app_id: String) -> Result<(), String> {
    tokio::task::spawn_blocking(move || {
        crate::scanners::steam_games::launch_steam_uninstall(&app_id)
    })
    .await
    .map_err(|e| format!("Steam uninstall launch failed: {e}"))?
}

pub async fn query_hibernation_status_cmd() -> Result<crate::utils::hibernation::HibernationStatus, String> {
    tokio::task::spawn_blocking(crate::utils::hibernation::query_hibernation_status)
        .await
        .map_err(|e| format!("Hibernation probe failed: {e}"))
}

pub async fn set_hibernation_mode_cmd(mode: String) -> Result<(String, String), String> {
    tokio::task::spawn_blocking(move || {
        if is_elevated() {
            crate::utils::hibernation::set_hibernation_mode(&mode)
        } else {
            let res = run_elevated_operation("hibernation_mode", Some(&mode))?;
            if res.success {
                Ok((res.message_en, res.message_fa))
            } else {
                Err(res.message_en)
            }
        }
    })
    .await
    .map_err(|e| format!("Hibernation mode change failed: {e}"))?
}

pub async fn copy_text_to_clipboard_cmd(text: String) -> Result<(), String> {
    tokio::task::spawn_blocking(move || crate::utils::safe_fs::copy_text_to_clipboard(&text))
        .await
        .map_err(|e| format!("Clipboard copy failed: {e}"))?
}

pub async fn load_lifetime_freed_bytes_cmd() -> Result<u64, String> {
    tokio::task::spawn_blocking(load_lifetime_freed_bytes)
        .await
        .map_err(|e| format!("Load lifetime stats failed: {e}"))
}

pub async fn save_share_card_svg_cmd(
    path: String,
    freed_bytes: u64,
    cleaned_count: usize,
    is_fa: bool,
) -> Result<String, String> {
    tokio::task::spawn_blocking(move || {
        save_share_card_svg(Path::new(&path), freed_bytes, cleaned_count, is_fa)
    })
    .await
    .map_err(|e| format!("Save share card failed: {e}"))?
}

pub async fn snooze_reminders_24h_cmd() -> Result<WinMedicSettings, String> {
    tokio::task::spawn_blocking(|| {
        let mut s = load_settings();
        s.reminders_snoozed_until =
            Some(crate::automation::idle_power::snooze_until_iso(Utc::now(), 24));
        save_settings(&s)?;
        Ok(s)
    })
    .await
    .map_err(|e| format!("Snooze reminders failed: {e}"))?
}

pub async fn check_for_updates_cmd() -> Result<crate::utils::update_check::UpdateCheckResult, String> {
    tokio::task::spawn_blocking(crate::utils::update_check::check_latest_github_release)
        .await
        .map_err(|e| format!("Update check failed: {e}"))
}

pub fn open_external_url_cmd(url: String) -> Result<(), String> {
    winmedic_platform::open_external_url(&url)
}
