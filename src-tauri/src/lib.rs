pub mod models;
pub mod scanners;
pub mod utils;

use crate::models::{
    ActionLogEntry, BackupEntry, DebugSnapshot, DiagnosticIssue, FixActionKind, FixBatchRequest,
    FixBatchResult, FixItemResult, FixSelection, HardwareHealthReport, IgnoreRule,
    IgnoreTargetKind, IssueCategory, NetworkDiagnosticReport, ProgressEvent, RestorePointInfo,
    RiskLevel, ScanReport, Severity, SpaceLensReport, StartupItem, SystemOverview,
};
use crate::scanners::{
    core_health, hardware_health, network_doctor, run_fixes, run_scan, space_lens, startup_manager,
    system_info,
};
use crate::utils::backup::{
    append_action_log, backups_dir, clear_eventlog_baseline, create_system_restore_point,
    delete_backup_entry, list_restore_points, load_action_logs, load_backups,
    restore_registry_backup, set_eventlog_baseline_now,
};
use crate::utils::cmd_utils::run_silent;
use crate::utils::debug_log::{build_ai_debug_bundle as build_bundle_from_hub, DebugHub};
use crate::utils::elevation::{is_elevated, relaunch_as_admin};
use crate::utils::fs_utils::{
    app_data_dir, is_reparse_point, is_safe_cleanup_path, move_to_recycle_bin,
    open_in_explorer as open_path_in_explorer, scan_directory_safe,
};
use crate::utils::ignore_list::{
    add_ignore_rule as add_ignore_rule_store, apply_ignore_rules_to_report, load_ignore_rules,
    remove_ignore_rule as remove_ignore_rule_store,
};
use chrono::Utc;
use std::fs;
use std::path::Path;
use std::sync::Mutex;
use std::time::Instant;
use tauri::{AppHandle, Emitter, State};
use uuid::Uuid;

pub struct AppState {
    pub last_report: Mutex<Option<ScanReport>>,
}

fn record_ipc_result<T>(
    command: &str,
    input_summary: String,
    start: Instant,
    res: &Result<T, String>,
) {
    let duration_ms = start.elapsed().as_millis() as u64;
    match res {
        Ok(_) => DebugHub::global().record_ipc(command, input_summary, duration_ms, true, None),
        Err(e) => DebugHub::global().record_ipc(
            command,
            input_summary,
            duration_ms,
            false,
            Some(e.clone()),
        ),
    }
}

fn category_order_idx(cat: &IssueCategory) -> usize {
    match cat {
        IssueCategory::CoreHealth => 0,
        IssueCategory::Registry => 1,
        IssueCategory::TempFiles => 2,
        IssueCategory::DeletedLeftovers => 3,
        IssueCategory::DevCaches => 4,
    }
}

fn merge_scan_reports(
    prev: Option<ScanReport>,
    new_report: ScanReport,
    scanned_categories: &[IssueCategory],
) -> ScanReport {
    let is_full_scan = scanned_categories.is_empty() || scanned_categories.len() >= 5;
    if is_full_scan {
        return new_report;
    }
    let Some(mut base) = prev else {
        return new_report;
    };

    // Keep issues from untouched categories, replace issues for newly scanned categories
    base.issues
        .retain(|iss| !scanned_categories.contains(&iss.category));
    base.issues.extend(new_report.issues);
    base.issues
        .sort_by_key(|iss| category_order_idx(&iss.category));

    for cat in scanned_categories {
        if !base.categories_scanned.contains(cat) {
            base.categories_scanned.push(cat.clone());
        }
    }
    base.categories_scanned.sort_by_key(category_order_idx);

    let scanned_stage_names: Vec<&str> = scanned_categories
        .iter()
        .map(|c| match c {
            IssueCategory::CoreHealth => "core_health",
            IssueCategory::Registry => "registry",
            IssueCategory::TempFiles => "temp_files",
            IssueCategory::DeletedLeftovers => "deleted_leftovers",
            IssueCategory::DevCaches => "dev_caches",
        })
        .collect();
    base.scanner_timings
        .retain(|t| !scanned_stage_names.contains(&t.scanner.as_str()));
    base.scanner_timings.extend(new_report.scanner_timings);
    base.scanner_timings
        .sort_by(|a, b| b.duration_ms.cmp(&a.duration_ms));

    base.scan_id = new_report.scan_id;
    base.scanned_at = new_report.scanned_at;
    base.duration_ms = new_report.duration_ms;
    base.system_overview = new_report.system_overview;
    base.ignored_count = new_report.ignored_count;
    base.total_reclaimable_bytes = base.issues.iter().map(|i| i.reclaimable_bytes).sum();
    base.health_score = scanners::calculate_health_score(&base.issues);
    base
}

#[tauri::command]
async fn get_system_overview(state: State<'_, AppState>) -> Result<SystemOverview, String> {
    let start = Instant::now();
    let last_scan_at = state
        .last_report
        .lock()
        .ok()
        .and_then(|g| g.as_ref().map(|r| r.scanned_at.clone()));
    let res = tokio::task::spawn_blocking(move || system_info::collect_system_overview(last_scan_at))
        .await
        .map_err(|e| format!("Task join error: {e}"));
    record_ipc_result("get_system_overview", String::new(), start, &res);
    res
}

#[tauri::command]
async fn run_diagnostic_scan(
    app: AppHandle,
    state: State<'_, AppState>,
    categories: Vec<IssueCategory>,
    deep_system_check: bool,
) -> Result<ScanReport, String> {
    let start = Instant::now();
    let input_summary = format!("categories={:?}, deep={deep_system_check}", categories);
    let cats_for_merge = categories.clone();
    let app_clone = app.clone();

    let scan_res = tokio::task::spawn_blocking(move || {
        run_scan(categories, deep_system_check, |ev: ProgressEvent| {
            let _ = app_clone.emit("winmedic://progress", &ev);
        })
    })
    .await
    .map_err(|e| format!("Scan task failed: {e}"));

    let final_res = scan_res.map(|report| {
        if let Ok(mut guard) = state.last_report.lock() {
            let prev = guard.take();
            let merged = merge_scan_reports(prev, report, &cats_for_merge);
            *guard = Some(merged.clone());
            merged
        } else {
            report
        }
    });

    record_ipc_result("run_diagnostic_scan", input_summary, start, &final_res);
    final_res
}

#[tauri::command]
async fn apply_selected_fixes(
    app: AppHandle,
    state: State<'_, AppState>,
    request: FixBatchRequest,
) -> Result<FixBatchResult, String> {
    let start = Instant::now();
    let input_summary = format!(
        "selections={}, rp={}, reg_backup={}",
        request.selections.len(),
        request.create_restore_point,
        request.backup_registry
    );

    let cached_issues: Vec<DiagnosticIssue> = {
        let guard = state
            .last_report
            .lock()
            .map_err(|_| "State lock poisoned".to_string())?;
        guard
            .as_ref()
            .map(|r| r.issues.clone())
            .ok_or_else(|| "No scan results available. Please run a scan first.".to_string())?
    };

    let app_clone = app.clone();
    let req_clone = request.clone();
    let result = tokio::task::spawn_blocking(move || {
        run_fixes(&cached_issues, &req_clone, |ev: ProgressEvent| {
            let _ = app_clone.emit("winmedic://progress", &ev);
        })
    })
    .await
    .map_err(|e| format!("Fix task failed: {e}"));

    if let Ok(ref res_ok) = result {
        if let Ok(mut guard) = state.last_report.lock() {
            if let Some(report) = guard.as_mut() {
                for res in &res_ok.results {
                    if let Some(issue) = report.issues.iter_mut().find(|i| i.id == res.issue_id) {
                        if res.success && !res.partial {
                            issue.status = "fixed".to_string();
                        } else if res.partial {
                            issue.status = "partial".to_string();
                        } else {
                            issue.status = "failed".to_string();
                        }
                    }
                }
                report.health_score = scanners::calculate_health_score(&report.issues);
            }
        }
    }

    record_ipc_result("apply_selected_fixes", input_summary, start, &result);
    result
}

#[tauri::command]
async fn run_standalone_tool(
    app: AppHandle,
    tool_name: String,
    create_restore_point: bool,
) -> Result<FixItemResult, String> {
    let start = Instant::now();
    let input_summary = format!("tool={tool_name}, rp={create_restore_point}");
    let app_clone = app.clone();
    let tool_clone = tool_name.clone();

    let res = tokio::task::spawn_blocking(move || {
        let emit_progress = |ev: ProgressEvent| {
            let _ = app_clone.emit("winmedic://progress", &ev);
        };
        let emit = |stage: &str, pct: u8, en: &str, fa: &str, log: Option<String>| {
            emit_progress(ProgressEvent {
                operation: "fix".to_string(),
                stage: stage.to_string(),
                percent: pct,
                message_en: en.to_string(),
                message_fa: fa.to_string(),
                log_line: log,
            });
        };

        if create_restore_point {
            emit(
                "restore_point",
                10,
                "Creating System Restore Point before running repair tool...",
                "در حال ایجاد نقطه بازیابی قبل از اجرای ابزار ترمیم...",
                Some("[SAFETY] Creating Restore Point".to_string()),
            );
            let (_, rp_en, rp_fa) =
                create_system_restore_point(&format!("WinMedic Tool: {tool_clone}"));
            emit(
                "restore_point",
                25,
                &rp_en,
                &rp_fa,
                Some(format!("[SAFETY] {rp_en}")),
            );
        }

        let synthetic = |id: &str, title_en: &str, title_fa: &str, action: FixActionKind| DiagnosticIssue {
            id: id.to_string(),
            category: IssueCategory::CoreHealth,
            severity: Severity::Info,
            risk_level: RiskLevel::Moderate,
            requires_admin: true,
            auto_fixable: true,
            title_en: title_en.to_string(),
            title_fa: title_fa.to_string(),
            summary_en: String::new(),
            summary_fa: String::new(),
            explanation_en: String::new(),
            explanation_fa: String::new(),
            fix_preview_en: String::new(),
            fix_preview_fa: String::new(),
            command_preview: None,
            reclaimable_bytes: 0,
            item_count: 1,
            affected_items: vec![],
            fix_action: action,
            status: "detected".to_string(),
            ignore_signature: None,
        };

        let result = match tool_clone.as_str() {
            "sfc_scannow" => {
                emit(
                    "sfc",
                    10,
                    "Running System File Checker (sfc /scannow) — streaming live progress...",
                    "در حال اجرای System File Checker (sfc /scannow)...",
                    Some("[TOOL] Running sfc /scannow".to_string()),
                );
                let issue = synthetic(
                    "tool_sfc",
                    "System File Checker (sfc /scannow)",
                    "بررسی و ترمیم فایل‌های سیستمی (sfc /scannow)",
                    FixActionKind::SfcScannow,
                );
                core_health::fix_core_action_with_progress(&issue, emit_progress)
            }
            "dism_restore" => {
                emit(
                    "dism",
                    10,
                    "Running DISM /Online /Cleanup-Image /RestoreHealth — streaming live progress...",
                    "در حال اجرای DISM /RestoreHealth برای ترمیم هسته ویندوز...",
                    Some("[TOOL] Running DISM /Online /Cleanup-Image /RestoreHealth".to_string()),
                );
                let issue = synthetic(
                    "tool_dism",
                    "DISM Image Repair (/RestoreHealth)",
                    "ترمیم تصویر سیستمی ویندوز (DISM /RestoreHealth)",
                    FixActionKind::DismRestoreHealth,
                );
                core_health::fix_core_action_with_progress(&issue, emit_progress)
            }
            "reset_wu" => {
                emit(
                    "wu",
                    40,
                    "Resetting Windows Update download cache and services...",
                    "در حال ریست کردن سرویس‌ها و کش آپدیت ویندوز...",
                    Some("[TOOL] Resetting Windows Update components".to_string()),
                );
                let issue = synthetic(
                    "tool_wu",
                    "Reset Windows Update Components",
                    "ریست سرویس‌ها و کش Windows Update",
                    FixActionKind::ResetWindowsUpdate,
                );
                core_health::fix_core_action_with_progress(&issue, emit_progress)
            }
            "disk_cleanup" => {
                let issue = synthetic(
                    "tool_cleanmgr",
                    "Windows Disk Cleanup",
                    "ابزار Disk Cleanup ویندوز",
                    FixActionKind::LaunchDiskCleanup,
                );
                scanners::deleted_clean::fix_launch_disk_cleanup(&issue)
            }
            "archive_clear_eventlogs" => {
                emit(
                    "eventlog",
                    40,
                    "Archiving System & Application Event Logs (.evtx) and clearing old entries...",
                    "در حال ذخیره بکاپ .evtx از Event Log و پاکسازی خطاهای قدیمی...",
                    Some("[TOOL] Archiving & clearing Event Logs".to_string()),
                );
                let issue = synthetic(
                    "tool_evtx_clear",
                    "Archive & Clear Windows Event Logs",
                    "آرشیو (.evtx) و پاکسازی Event Log ویندوز",
                    FixActionKind::ArchiveAndClearEventLogs {
                        logs: vec!["System".to_string(), "Application".to_string()],
                    },
                );
                core_health::fix_core_action_with_progress(&issue, emit_progress)
            }
            _ => FixItemResult {
                issue_id: tool_clone.clone(),
                title_en: "Unknown Tool".to_string(),
                title_fa: "ابزار نامشخص".to_string(),
                success: false,
                partial: false,
                message_en: format!("Unknown tool: {tool_clone}"),
                message_fa: format!("ابزار نامعتبر: {tool_clone}"),
                freed_bytes: 0,
                items_fixed: 0,
                items_skipped: 0,
                backup_ids: vec![],
                raw_output: None,
            },
        };

        emit(
            "done",
            100,
            &result.message_en,
            &result.message_fa,
            Some(format!("[DONE] {} -> {}", result.title_en, result.message_en)),
        );

        append_action_log(ActionLogEntry {
            id: Uuid::new_v4().to_string(),
            timestamp: Utc::now().to_rfc3339(),
            action_type: "fix".to_string(),
            summary_en: format!("Tool '{}': {}", result.title_en, result.message_en),
            summary_fa: format!("ابزار «{}»: {}", result.title_fa, result.message_fa),
            success: result.success,
            freed_bytes: result.freed_bytes,
            items_affected: result.items_fixed,
            details: result.raw_output.clone().unwrap_or_default(),
        });

        result
    })
    .await
    .map_err(|e| format!("Tool task failed: {e}"));

    record_ipc_result("run_standalone_tool", input_summary, start, &res);
    res
}

#[tauri::command]
fn relaunch_elevated(app: AppHandle) -> Result<(), String> {
    let start = Instant::now();
    let res = relaunch_as_admin();
    record_ipc_result("relaunch_elevated", String::new(), start, &res);
    res?;
    app.exit(0);
    Ok(())
}

#[tauri::command]
fn list_backups() -> Vec<BackupEntry> {
    let start = Instant::now();
    let res = load_backups();
    DebugHub::global().record_ipc(
        "list_backups",
        String::new(),
        start.elapsed().as_millis() as u64,
        true,
        None,
    );
    res
}

#[tauri::command]
async fn restore_backup(backup_id: String) -> Result<BackupEntry, String> {
    let start = Instant::now();
    let id_log = backup_id.clone();
    let res = tokio::task::spawn_blocking(move || restore_registry_backup(&backup_id))
        .await
        .map_err(|e| format!("Restore failed: {e}"))?;
    record_ipc_result("restore_backup", id_log, start, &res);
    res
}

#[tauri::command]
fn delete_backup(backup_id: String) -> Result<(), String> {
    let start = Instant::now();
    let res = delete_backup_entry(&backup_id);
    record_ipc_result("delete_backup", backup_id, start, &res);
    res
}

#[tauri::command]
fn open_backups_folder() -> Result<(), String> {
    let start = Instant::now();
    let dir = backups_dir();
    let _ = run_silent("explorer.exe", &[dir.to_string_lossy().as_ref()]);
    let res: Result<(), String> = Ok(());
    record_ipc_result("open_backups_folder", String::new(), start, &res);
    res
}

#[tauri::command]
async fn list_system_restore_points() -> Result<Vec<RestorePointInfo>, String> {
    let start = Instant::now();
    let res = tokio::task::spawn_blocking(list_restore_points)
        .await
        .map_err(|e| format!("Failed to list restore points: {e}"));
    record_ipc_result("list_system_restore_points", String::new(), start, &res);
    res
}

#[tauri::command]
async fn create_restore_point_now(description: String) -> Result<(bool, String, String), String> {
    let start = Instant::now();
    let desc_log = description.clone();
    let res = tokio::task::spawn_blocking(move || create_system_restore_point(&description))
        .await
        .map_err(|e| format!("Failed to create restore point: {e}"));
    record_ipc_result("create_restore_point_now", desc_log, start, &res);
    res
}

#[tauri::command]
fn list_action_logs() -> Vec<ActionLogEntry> {
    let start = Instant::now();
    let logs = load_action_logs();
    DebugHub::global().record_ipc(
        "list_action_logs",
        String::new(),
        start.elapsed().as_millis() as u64,
        true,
        None,
    );
    logs
}

#[tauri::command]
fn set_eventlog_baseline() -> String {
    let start = Instant::now();
    let ts = set_eventlog_baseline_now();
    DebugHub::global().record_ipc(
        "set_eventlog_baseline",
        String::new(),
        start.elapsed().as_millis() as u64,
        true,
        None,
    );
    ts
}

#[tauri::command]
fn reset_eventlog_baseline() {
    let start = Instant::now();
    clear_eventlog_baseline();
    DebugHub::global().record_ipc(
        "reset_eventlog_baseline",
        String::new(),
        start.elapsed().as_millis() as u64,
        true,
        None,
    );
}

#[tauri::command]
fn export_report_file(report_json: String) -> Result<String, String> {
    let start = Instant::now();
    let res = (|| {
        let dir = app_data_dir().join("reports");
        fs::create_dir_all(&dir).map_err(|e| format!("Cannot create reports directory: {e}"))?;
        let stamp = Utc::now().format("%Y%m%d_%H%M%S");
        let file_path = dir.join(format!("WinMedic_Report_{stamp}.json"));
        fs::write(&file_path, report_json).map_err(|e| format!("Failed to write report: {e}"))?;
        let _ = open_path_in_explorer(&file_path);
        Ok(file_path.to_string_lossy().to_string())
    })();
    record_ipc_result("export_report_file", "report_json".to_string(), start, &res);
    res
}

// --- Extended IPC Commands ---

#[tauri::command]
fn open_in_explorer(path: String) -> Result<(), String> {
    let start = Instant::now();
    let res = open_path_in_explorer(Path::new(&path));
    record_ipc_result("open_in_explorer", path, start, &res);
    res
}

#[tauri::command]
async fn run_safe_clean(
    app: AppHandle,
    state: State<'_, AppState>,
    create_restore_point: bool,
    backup_registry: bool,
) -> Result<FixBatchResult, String> {
    let start = Instant::now();
    let input_summary = format!("rp={create_restore_point}, reg_backup={backup_registry}");

    // Ensure we have a current ScanReport (filtered by Ignore List)
    let cached_issues: Vec<DiagnosticIssue> = {
        let existing = state
            .last_report
            .lock()
            .ok()
            .and_then(|g| g.as_ref().cloned());
        match existing {
            Some(r) => r.issues,
            None => {
                let app_scan = app.clone();
                let fresh = tokio::task::spawn_blocking(move || {
                    run_scan(vec![], false, |ev: ProgressEvent| {
                        let _ = app_scan.emit("winmedic://progress", &ev);
                    })
                })
                .await
                .map_err(|e| format!("Initial scan failed: {e}"))?;
                let issues = fresh.issues.clone();
                if let Ok(mut guard) = state.last_report.lock() {
                    *guard = Some(fresh);
                }
                issues
            }
        }
    };

    let elevated = is_elevated();
    let safe_issues: Vec<&DiagnosticIssue> = cached_issues
        .iter()
        .filter(|i| i.auto_fixable && i.risk_level == RiskLevel::Safe && i.status != "fixed")
        .collect();

    let mut selections: Vec<FixSelection> = Vec::new();
    let mut skipped_admin_results: Vec<FixItemResult> = Vec::new();

    for iss in safe_issues {
        if iss.requires_admin && !elevated {
            skipped_admin_results.push(FixItemResult {
                issue_id: iss.id.clone(),
                title_en: iss.title_en.clone(),
                title_fa: iss.title_fa.clone(),
                success: false,
                partial: false,
                message_en: "Skipped: Administrator privileges required for this Safe item."
                    .to_string(),
                message_fa: "رد شد: برای این مورد دسترسی مدیر (Administrator) لازم است."
                    .to_string(),
                freed_bytes: 0,
                items_fixed: 0,
                items_skipped: iss.item_count.max(1),
                backup_ids: vec![],
                raw_output: None,
            });
        } else {
            selections.push(FixSelection {
                issue_id: iss.id.clone(),
                selected_item_ids: None,
            });
        }
    }

    let req = FixBatchRequest {
        selections,
        create_restore_point,
        backup_registry,
    };

    let app_fix = app.clone();
    let mut batch_res = if req.selections.is_empty() {
        let now = Utc::now().to_rfc3339();
        FixBatchResult {
            run_id: Uuid::new_v4().to_string(),
            started_at: now.clone(),
            finished_at: now,
            restore_point_created: false,
            restore_point_message_en: "No runnable Safe items available at current privilege level."
                .to_string(),
            restore_point_message_fa: "مورد ایمن قابل اجرا در سطح دسترسی فعلی وجود نداشت."
                .to_string(),
            total_freed_bytes: 0,
            total_items_fixed: 0,
            results: Vec::new(),
        }
    } else {
        tokio::task::spawn_blocking(move || {
            run_fixes(&cached_issues, &req, |ev: ProgressEvent| {
                let _ = app_fix.emit("winmedic://progress", &ev);
            })
        })
        .await
        .map_err(|e| format!("Safe clean task failed: {e}"))?
    };

    batch_res.results.extend(skipped_admin_results);

    // Update cached report statuses
    if let Ok(mut guard) = state.last_report.lock() {
        if let Some(report) = guard.as_mut() {
            for res in &batch_res.results {
                if let Some(issue) = report.issues.iter_mut().find(|i| i.id == res.issue_id) {
                    if res.success && !res.partial {
                        issue.status = "fixed".to_string();
                    } else if res.partial {
                        issue.status = "partial".to_string();
                    } else if res.items_skipped > 0 && res.items_fixed == 0 {
                        issue.status = "detected".to_string();
                    } else {
                        issue.status = "failed".to_string();
                    }
                }
            }
            report.health_score = scanners::calculate_health_score(&report.issues);
        }
    }

    let unified_entry = ActionLogEntry {
        id: batch_res.run_id.clone(),
        timestamp: Utc::now().to_rfc3339(),
        action_type: "fix".to_string(),
        summary_en: format!(
            "1-Click Safe Clean: {} items fixed, {:.1} MB freed",
            batch_res.total_items_fixed,
            batch_res.total_freed_bytes as f64 / (1024.0 * 1024.0)
        ),
        summary_fa: format!(
            "پاکسازی ایمن تک‌کلیکی: {} مورد رفع شد، {:.1} مگابایت فضا آزاد شد",
            batch_res.total_items_fixed,
            batch_res.total_freed_bytes as f64 / (1024.0 * 1024.0)
        ),
        success: batch_res.results.iter().any(|r| r.success),
        freed_bytes: batch_res.total_freed_bytes,
        items_affected: batch_res.total_items_fixed,
        details: batch_res
            .results
            .iter()
            .map(|r| format!("{}: {}", r.title_en, r.message_en))
            .collect::<Vec<_>>()
            .join("\n"),
    };
    upsert_action_log_at(&app_data_dir().join("action_logs.json"), unified_entry);

    let ok_res = Ok(batch_res);
    record_ipc_result("run_safe_clean", input_summary, start, &ok_res);
    ok_res
}

#[tauri::command]
async fn scan_space_lens(drive_root: Option<String>) -> Result<SpaceLensReport, String> {
    let start = Instant::now();
    let input_summary = drive_root.clone().unwrap_or_else(|| r"C:\".to_string());
    let res = tokio::task::spawn_blocking(move || {
        space_lens::scan_space_lens(drive_root.as_deref())
    })
    .await
    .map_err(|e| format!("Space Lens task failed: {e}"))?;
    record_ipc_result("scan_space_lens", input_summary, start, &res);
    res
}

#[tauri::command]
async fn trash_space_lens_entry(path: String) -> Result<FixItemResult, String> {
    let start = Instant::now();
    let p_log = path.clone();

    let res = tokio::task::spawn_blocking(move || {
        let target = Path::new(&path);
        if !is_safe_cleanup_path(target) {
            return Err(format!(
                "Blocked unsafe Space Lens delete target: {}",
                target.display()
            ));
        }
        if is_reparse_point(target) {
            return Err(format!(
                "Blocked reparse point / junction: {}",
                target.display()
            ));
        }
        if !target.exists() {
            return Err(format!("Path does not exist: {}", target.display()));
        }

        let sz = if target.is_file() {
            fs::metadata(target).map(|m| m.len()).unwrap_or(0)
        } else {
            scan_directory_safe(target, None, 0).total_bytes
        };

        let item_res = match move_to_recycle_bin(target) {
            Ok(()) => FixItemResult {
                issue_id: "space_lens_trash".to_string(),
                title_en: "Move Space Lens Item to Recycle Bin".to_string(),
                title_fa: "انتقال مورد فضای دیسک به سطل بازیافت".to_string(),
                success: true,
                partial: false,
                message_en: format!("Moved '{}' to the Windows Recycle Bin.", target.display()),
                message_fa: format!("«{}» با موفقیت به سطل بازیافت ویندوز منتقل شد.", target.display()),
                freed_bytes: sz,
                items_fixed: 1,
                items_skipped: 0,
                backup_ids: vec![],
                raw_output: None,
            },
            Err((code, msg)) => {
                let code_str = code
                    .map(|c| format!("OS Error {c}"))
                    .unwrap_or_else(|| "Shell Error".to_string());
                FixItemResult {
                    issue_id: "space_lens_trash".to_string(),
                    title_en: "Move Space Lens Item to Recycle Bin".to_string(),
                    title_fa: "انتقال مورد فضای دیسک به سطل بازیافت".to_string(),
                    success: false,
                    partial: false,
                    message_en: format!("Failed to move '{}' to Recycle Bin ({code_str}): {msg}", target.display()),
                    message_fa: format!("انتقال «{}» به سطل بازیافت ناموفق بود ({code_str}).", target.display()),
                    freed_bytes: 0,
                    items_fixed: 0,
                    items_skipped: 1,
                    backup_ids: vec![],
                    raw_output: Some(msg),
                }
            }
        };

        append_action_log(ActionLogEntry {
            id: Uuid::new_v4().to_string(),
            timestamp: Utc::now().to_rfc3339(),
            action_type: "fix".to_string(),
            summary_en: format!("Space Lens Safe Trash: {}", item_res.message_en),
            summary_fa: format!("حذف ایمن Space Lens: {}", item_res.message_fa),
            success: item_res.success,
            freed_bytes: item_res.freed_bytes,
            items_affected: item_res.items_fixed,
            details: path,
        });

        Ok(item_res)
    })
    .await
    .map_err(|e| format!("Space Lens trash task failed: {e}"))?;

    record_ipc_result("trash_space_lens_entry", p_log, start, &res);
    res
}

#[tauri::command]
async fn get_network_diagnostics() -> Result<NetworkDiagnosticReport, String> {
    let start = Instant::now();
    let res = tokio::task::spawn_blocking(network_doctor::scan_network_diagnostics)
        .await
        .map_err(|e| format!("Network diagnostics failed: {e}"));
    record_ipc_result("get_network_diagnostics", String::new(), start, &res);
    res
}

#[tauri::command]
async fn reset_network_component(component: String) -> Result<FixItemResult, String> {
    let start = Instant::now();
    let comp_log = component.clone();
    let res = tokio::task::spawn_blocking(move || network_doctor::reset_network_component(&component))
        .await
        .map_err(|e| format!("Network reset task failed: {e}"))?;
    record_ipc_result("reset_network_component", comp_log, start, &res);
    res
}

#[tauri::command]
async fn scan_hardware_health() -> Result<HardwareHealthReport, String> {
    let start = Instant::now();
    let res = tokio::task::spawn_blocking(hardware_health::scan_hardware_health)
        .await
        .map_err(|e| format!("Hardware health scan failed: {e}"));
    record_ipc_result("scan_hardware_health", String::new(), start, &res);
    res
}

#[tauri::command]
async fn list_startup_items() -> Result<Vec<StartupItem>, String> {
    let start = Instant::now();
    let res = tokio::task::spawn_blocking(startup_manager::list_startup_items)
        .await
        .map_err(|e| format!("Startup items scan failed: {e}"))?;
    record_ipc_result("list_startup_items", String::new(), start, &res);
    res
}

#[tauri::command]
async fn toggle_startup_item(id: String, enabled: bool) -> Result<StartupItem, String> {
    let start = Instant::now();
    let input_summary = format!("id={id}, enabled={enabled}");
    let res = tokio::task::spawn_blocking(move || startup_manager::toggle_startup_item(&id, enabled))
        .await
        .map_err(|e| format!("Toggle startup task failed: {e}"))?;
    record_ipc_result("toggle_startup_item", input_summary, start, &res);
    res
}

#[tauri::command]
fn list_ignore_rules() -> Vec<IgnoreRule> {
    let start = Instant::now();
    let rules = load_ignore_rules();
    DebugHub::global().record_ipc(
        "list_ignore_rules",
        String::new(),
        start.elapsed().as_millis() as u64,
        true,
        None,
    );
    rules
}

#[tauri::command]
fn add_ignore_rule(
    state: State<'_, AppState>,
    kind: IgnoreTargetKind,
    pattern: String,
    label: String,
) -> Result<IgnoreRule, String> {
    let start = Instant::now();
    let summary = format!("kind={kind:?}, pattern={pattern}");
    let res = add_ignore_rule_store(kind, pattern, label);
    if res.is_ok() {
        let all_rules = load_ignore_rules();
        if let Ok(mut guard) = state.last_report.lock() {
            if let Some(report) = guard.as_mut() {
                apply_ignore_rules_to_report(report, &all_rules);
            }
        }
    }
    record_ipc_result("add_ignore_rule", summary, start, &res);
    res
}

#[tauri::command]
fn remove_ignore_rule(id: String) -> Result<(), String> {
    let start = Instant::now();
    let res = remove_ignore_rule_store(&id);
    record_ipc_result("remove_ignore_rule", id, start, &res);
    res
}

#[tauri::command]
fn get_debug_snapshot() -> DebugSnapshot {
    // Excluded from IPC stream emission in DebugHub to prevent polling render loops
    DebugHub::global().snapshot()
}

#[tauri::command]
fn clear_debug_buffers() {
    // Excluded from IPC stream emission in DebugHub
    DebugHub::global().clear_buffers();
}

#[tauri::command]
fn set_verbose_debug(enabled: bool) -> bool {
    let start = Instant::now();
    let out = DebugHub::global().set_verbose_debug(enabled);
    DebugHub::global().record_ipc(
        "set_verbose_debug",
        format!("enabled={enabled}"),
        start.elapsed().as_millis() as u64,
        true,
        None,
    );
    out
}

#[tauri::command]
async fn build_ai_debug_bundle(
    state: State<'_, AppState>,
    format: String,
) -> Result<String, String> {
    let start = Instant::now();
    let cached_overview = state
        .last_report
        .lock()
        .ok()
        .and_then(|g| g.as_ref().map(|r| r.system_overview.clone()));
    let fmt_log = format.clone();
    let res = tokio::task::spawn_blocking(move || {
        let ov = cached_overview
            .unwrap_or_else(|| system_info::collect_system_overview(None));
        build_bundle_from_hub(&format, Some(&ov))
    })
    .await
    .map_err(|e| format!("Failed to build AI debug bundle: {e}"))?;
    record_ipc_result("build_ai_debug_bundle", fmt_log, start, &res);
    res
}

#[tauri::command]
fn export_debug_bundle_file(content: String, ext: String) -> Result<String, String> {
    let start = Instant::now();
    let res = (|| {
        let safe_ext = match ext.trim().to_lowercase().as_str() {
            "json" => "json",
            _ => "md",
        };
        let dir = app_data_dir().join("reports");
        fs::create_dir_all(&dir).map_err(|e| format!("Cannot create reports directory: {e}"))?;
        let stamp = Utc::now().format("%Y%m%d_%H%M%S");
        let file_path = dir.join(format!("WinMedic_DebugBundle_{stamp}.{safe_ext}"));
        fs::write(&file_path, content)
            .map_err(|e| format!("Failed to write debug bundle: {e}"))?;
        let _ = open_path_in_explorer(&file_path);
        Ok(file_path.to_string_lossy().to_string())
    })();
    record_ipc_result("export_debug_bundle_file", format!("ext={ext}"), start, &res);
    res
}

fn upsert_action_log_at(log_path: &Path, entry: ActionLogEntry) {
    let mut logs: Vec<ActionLogEntry> = fs::read_to_string(log_path)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default();
    if let Some(pos) = logs.iter().position(|e| e.id == entry.id) {
        logs[pos] = entry;
    } else {
        logs.insert(0, entry);
        if logs.len() > 250 {
            logs.truncate(250);
        }
    }
    if let Some(parent) = log_path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    if let Ok(json) = serde_json::to_string_pretty(&logs) {
        let _ = fs::write(log_path, json);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_upsert_action_log_deduplicates_by_run_id() {
        let tmp_dir = std::env::temp_dir().join(format!("winmedic_log_test_{}", Uuid::new_v4()));
        fs::create_dir_all(&tmp_dir).unwrap();
        let log_path = tmp_dir.join("action_logs.json");

        let run_id = Uuid::new_v4().to_string();
        let first = ActionLogEntry {
            id: run_id.clone(),
            timestamp: Utc::now().to_rfc3339(),
            action_type: "fix".to_string(),
            summary_en: "Applied 1/1 fixes".to_string(),
            summary_fa: "اعمال ۱ از ۱".to_string(),
            success: true,
            freed_bytes: 100,
            items_affected: 1,
            details: "first".to_string(),
        };
        upsert_action_log_at(&log_path, first);

        let unified = ActionLogEntry {
            id: run_id.clone(),
            timestamp: Utc::now().to_rfc3339(),
            action_type: "fix".to_string(),
            summary_en: "1-Click Safe Clean: 1 items fixed, 0.0 MB freed".to_string(),
            summary_fa: "پاکسازی ایمن تک‌کلیکی".to_string(),
            success: true,
            freed_bytes: 100,
            items_affected: 1,
            details: "unified".to_string(),
        };
        upsert_action_log_at(&log_path, unified);

        let stored: Vec<ActionLogEntry> =
            serde_json::from_str(&fs::read_to_string(&log_path).unwrap()).unwrap();
        assert_eq!(stored.len(), 1);
        assert!(stored[0].summary_en.starts_with("1-Click Safe Clean:"));
        assert_eq!(stored[0].details, "unified");

        let _ = fs::remove_dir_all(&tmp_dir);
    }
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let data_dir = app_data_dir();
    DebugHub::global().enable_file_logging(data_dir.join("logs"));
    DebugHub::global().enable_settings_persistence(data_dir.join("settings.json"));
    DebugHub::global().log_line("INFO", "Startup", "WinMedic v1.0 backend initialized.");

    tauri::Builder::default()
        .setup(|app| {
            let app_handle = app.handle().clone();
            DebugHub::global().set_emitter(move |ev| {
                let _ = app_handle.emit("winmedic://debug", &ev);
            });
            Ok(())
        })
        .manage(AppState {
            last_report: Mutex::new(None),
        })
        .invoke_handler(tauri::generate_handler![
            get_system_overview,
            run_diagnostic_scan,
            apply_selected_fixes,
            run_standalone_tool,
            relaunch_elevated,
            list_backups,
            restore_backup,
            delete_backup,
            open_backups_folder,
            list_system_restore_points,
            create_restore_point_now,
            list_action_logs,
            set_eventlog_baseline,
            reset_eventlog_baseline,
            export_report_file,
            open_in_explorer,
            run_safe_clean,
            scan_space_lens,
            trash_space_lens_entry,
            get_network_diagnostics,
            reset_network_component,
            scan_hardware_health,
            list_startup_items,
            toggle_startup_item,
            list_ignore_rules,
            add_ignore_rule,
            remove_ignore_rule,
            get_debug_snapshot,
            clear_debug_buffers,
            set_verbose_debug,
            build_ai_debug_bundle,
            export_debug_bundle_file,
        ])
        .run(tauri::generate_context!())
        .expect("error while running WinMedic");
}
