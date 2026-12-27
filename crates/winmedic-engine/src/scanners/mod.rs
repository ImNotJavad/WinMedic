pub mod ai_storage;
pub mod app_caches;
pub mod app_uninstaller;
pub mod cli_tools;
pub mod containers_wsl;
pub mod context_menu;
pub mod core_health;
pub mod debloat_privacy;
pub mod deleted_clean;
pub mod dev_cache;
pub mod duplicates;
pub mod file_locksmith;
pub mod git_worktrees;
pub mod hardware_health;
pub mod large_files;
pub mod network_doctor;
pub mod project_artifacts;
pub mod ram_optimizer;
pub mod registry_clean;
pub mod security_posture;
pub mod space_lens;
pub mod startup_manager;
pub mod steam_games;
pub mod system_info;
pub mod system_monitor;
pub mod temp_clean;

use crate::models::{
    ActionLogEntry, DiagnosticIssue, FixActionKind, FixBatchRequest, FixBatchResult, FixItemResult,
    IssueCategory, ProgressEvent, ScanProfileEntry, ScanReport, Severity,
};
use crate::utils::backup::{append_action_log, create_system_restore_point};
use crate::utils::debug_log::DebugHub;
use crate::utils::ignore_list::{apply_ignore_rules_to_report, load_ignore_rules};
use chrono::Utc;
use std::collections::HashSet;
use std::sync::mpsc;
use std::time::Instant;
use uuid::Uuid;

/// Calibrated system health score (15..=100):
/// - Critical/Warning Core Health and Registry defects carry real weight.
/// - Benign reclaimable storage/cache categories (`TempFiles`, `DevCaches`, `DeletedLeftovers`)
///   are capped at a soft maximum of 15 penalty points combined so a healthy OS with normal
///   Cargo/NuGet/VS Code/Browser caches never drops to a critical score.
pub fn calculate_health_score(issues: &[DiagnosticIssue]) -> u8 {
    let mut core_penalty = 0i32;
    let mut reg_penalty = 0i32;
    let mut storage_penalty = 0i32;

    for issue in issues {
        if issue.status == "fixed" {
            continue;
        }
        // Informational advisories / read-only slimming audits should not penalize OS health
        if matches!(
            issue.id.as_str(),
            "core_admin_recommended"
                | "core_patchcache_audit"
                | "core_hiber_compact_diag"
                | "core_superseded_drivers"
        ) {
            continue;
        }
        match (&issue.category, &issue.severity) {
            (IssueCategory::CoreHealth, Severity::Critical) => core_penalty += 22,
            (IssueCategory::CoreHealth, Severity::Warning) => core_penalty += 10,
            (IssueCategory::CoreHealth, Severity::Info) => core_penalty += 2,
            (IssueCategory::Registry, Severity::Critical) => reg_penalty += 12,
            (IssueCategory::Registry, Severity::Warning) => reg_penalty += 6,
            (IssueCategory::Registry, Severity::Info) => reg_penalty += 2,
            (
                IssueCategory::TempFiles
                | IssueCategory::DevCaches
                | IssueCategory::DeletedLeftovers,
                Severity::Critical,
            ) => storage_penalty += 5,
            (
                IssueCategory::TempFiles
                | IssueCategory::DevCaches
                | IssueCategory::DeletedLeftovers,
                Severity::Warning,
            ) => storage_penalty += 3,
            (
                IssueCategory::TempFiles
                | IssueCategory::DevCaches
                | IssueCategory::DeletedLeftovers,
                Severity::Info,
            ) => storage_penalty += 1,
        }
    }

    let capped_reg = reg_penalty.min(20);
    let capped_storage = storage_penalty.min(15);
    let score = 100 - core_penalty - capped_reg - capped_storage;
    score.clamp(15, 100) as u8
}

/// Resolves the exact subset of paths to clean when `selected_item_ids` is specified on
/// `CleanPaths`, `CleanOldLogs`, or `DeepCleanTemp` (strictly honoring user sub-item checkboxes).
/// Returns `(effective_paths, effective_clean_contents_only)`.
pub fn resolve_selected_paths_for_fix(
    issue: &DiagnosticIssue,
    paths: &[String],
    selected_ids: Option<&[String]>,
    default_contents_only: bool,
) -> (Vec<String>, bool) {
    let Some(ids) = selected_ids else {
        return (paths.to_vec(), default_contents_only);
    };
    if ids.is_empty() {
        return (Vec::new(), default_contents_only);
    }
    if issue.affected_items.is_empty() {
        return (paths.to_vec(), default_contents_only);
    }

    let id_set: HashSet<&str> = ids.iter().map(|s| s.as_str()).collect();
    let selected_item_paths: Vec<String> = issue
        .affected_items
        .iter()
        .filter(|a| id_set.contains(a.id.as_str()) && !a.path_or_key.is_empty())
        .map(|a| a.path_or_key.clone())
        .collect();

    if selected_item_paths.is_empty() {
        return (Vec::new(), default_contents_only);
    }

    let norm = |p: &str| {
        p.trim()
            .replace('/', "\\")
            .trim_end_matches('\\')
            .to_lowercase()
    };
    let root_norms: Vec<String> = paths.iter().map(|p| norm(p)).collect();

    // Check if selected items match top-level `paths` directly (e.g. DevCaches / Temp folders)
    let matched_roots: Vec<String> = paths
        .iter()
        .filter(|p| {
            let pn = norm(p);
            selected_item_paths.iter().any(|sp| norm(sp) == pn)
        })
        .cloned()
        .collect();
    if !matched_roots.is_empty() {
        return (matched_roots, default_contents_only);
    }

    // Otherwise selected items are individual child files/dirs underneath `paths`
    let child_targets: Vec<String> = selected_item_paths
        .into_iter()
        .filter(|sp| {
            let sn = norm(sp);
            root_norms
                .iter()
                .any(|rn| sn == *rn || sn.starts_with(&format!("{rn}\\")))
        })
        .collect();
    (child_targets, false)
}

pub fn run_scan<F>(
    categories: Vec<IssueCategory>,
    deep_system_check: bool,
    mut emit: F,
) -> ScanReport
where
    F: FnMut(ProgressEvent),
{
    let start = Instant::now();
    let cats = if categories.is_empty() {
        vec![
            IssueCategory::CoreHealth,
            IssueCategory::Registry,
            IssueCategory::TempFiles,
            IssueCategory::DeletedLeftovers,
            IssueCategory::DevCaches,
        ]
    } else {
        categories
    };

    let total_cats = cats.len().max(1);
    let (tx, rx) = mpsc::channel::<ProgressEvent>();

    let (mut cat_results, mut scanner_timings, overview_opt) = std::thread::scope(|s| {
        let mut handles = Vec::with_capacity(cats.len());
        let mut inline_results: Vec<(IssueCategory, Vec<DiagnosticIssue>, ScanProfileEntry)> =
            Vec::new();

        // Collect system overview concurrently with diagnostic scanners
        let h_sys = std::thread::Builder::new()
            .name("scan-sysinfo".to_string())
            .spawn_scoped(s, || system_info::collect_system_overview(None))
            .ok();

        for cat in &cats {
            let cat_clone = cat.clone();
            let tx_worker = tx.clone();
            let thread_name = format!("scan-{cat_clone:?}").to_lowercase();
            let run_cat = move || {
                let t_cat = Instant::now();
                let (stage, msg_en, msg_fa) = match cat_clone {
                    IssueCategory::CoreHealth => (
                        "core_health",
                        "Auditing Windows Core Health (Services, DISM, CBS/SFC, Event Log, Windows Update)...",
                        "در حال بررسی سلامت هسته ویندوز (سرویس‌ها، DISM، SFC، Event Log و آپدیت ویندوز)...",
                    ),
                    IssueCategory::Registry => (
                        "registry",
                        "Scanning Windows Registry (Uninstallers, Startup Run, MUI Cache, App Paths, Shared DLLs, AppCompat)...",
                        "در حال اسکن ایمن رجیستری (استارتاپ، برنامه‌های حذف‌شده، MUI Cache، App Paths و Shared DLLs)...",
                    ),
                    IssueCategory::TempFiles => (
                        "temp_files",
                        "Scanning Temporary Files, Browser Caches, Shader Cache & Error Dumps...",
                        "در حال اسکن فایل‌های تمپ، کش مرورگرها، کش شیدر و گزارش‌های کرش...",
                    ),
                    IssueCategory::DeletedLeftovers => (
                        "deleted_leftovers",
                        "Inspecting Recycle Bin, Broken Shortcuts, Driver Leftovers & Orphaned App Folders...",
                        "در حال بررسی سطل بازیافت، میانبرهای خراب، درایورهای باقی‌مانده و پوشه‌های برنامه‌های حذف‌شده...",
                    ),
                    IssueCategory::DevCaches => (
                        "dev_caches",
                        "Scanning Developer Caches (npm, Cargo, NuGet, Gradle, pip, VS Code)...",
                        "در حال اسکن کش ابزارهای توسعه (npm، Cargo، NuGet، Gradle، pip و VS Code)...",
                    ),
                };

                let _ = tx_worker.send(ProgressEvent {
                    operation: "scan".to_string(),
                    stage: stage.to_string(),
                    percent: 15,
                    message_en: msg_en.to_string(),
                    message_fa: msg_fa.to_string(),
                    log_line: Some(format!("[SCAN] Starting {stage} (parallel)")),
                });

                let found = match cat_clone {
                    IssueCategory::CoreHealth => core_health::scan_core_health(deep_system_check),
                    IssueCategory::Registry => registry_clean::scan_registry_issues(),
                    IssueCategory::TempFiles => temp_clean::scan_temp_files(),
                    IssueCategory::DeletedLeftovers => deleted_clean::scan_deleted_and_leftovers(),
                    IssueCategory::DevCaches => dev_cache::scan_dev_caches(),
                };

                let duration_ms = t_cat.elapsed().as_millis() as u64;
                let items_found: usize = found.iter().map(|i| i.item_count).sum();
                let profile = ScanProfileEntry {
                    scanner: stage.to_string(),
                    step: "total".to_string(),
                    duration_ms,
                    items_found,
                    thread_name,
                    timestamp: Utc::now().to_rfc3339(),
                };
                DebugHub::global().record_profile(profile.clone());

                let _ = tx_worker.send(ProgressEvent {
                    operation: "scan".to_string(),
                    stage: stage.to_string(),
                    percent: 85,
                    message_en: format!("{stage} complete: {} finding(s) in {duration_ms}ms.", found.len()),
                    message_fa: format!("اسکن {stage} کامل شد: {} مورد در {duration_ms} میلی‌ثانیه.", found.len()),
                    log_line: Some(format!("[SCAN] {stage} -> {} findings ({duration_ms}ms)", found.len())),
                });

                (cat_clone, found, profile)
            };

            let spawn_name = format!("scan-{cat:?}").to_lowercase();
            match std::thread::Builder::new()
                .name(spawn_name)
                .spawn_scoped(s, run_cat)
            {
                Ok(handle) => handles.push(handle),
                Err(e) => {
                    DebugHub::global().log_line(
                        "WARN",
                        "Scanner",
                        &format!("Thread spawn failed for {cat:?} ({e}); running inline."),
                    );
                    // Re-run inline gracefully instead of panicking/aborting
                    let t_cat = Instant::now();
                    let found = match cat {
                        IssueCategory::CoreHealth => core_health::scan_core_health(deep_system_check),
                        IssueCategory::Registry => registry_clean::scan_registry_issues(),
                        IssueCategory::TempFiles => temp_clean::scan_temp_files(),
                        IssueCategory::DeletedLeftovers => deleted_clean::scan_deleted_and_leftovers(),
                        IssueCategory::DevCaches => dev_cache::scan_dev_caches(),
                    };
                    let prof = ScanProfileEntry {
                        scanner: format!("{cat:?}").to_lowercase(),
                        step: "total".to_string(),
                        duration_ms: t_cat.elapsed().as_millis() as u64,
                        items_found: found.iter().map(|i| i.item_count).sum(),
                        thread_name: "inline".to_string(),
                        timestamp: Utc::now().to_rfc3339(),
                    };
                    inline_results.push((cat.clone(), found, prof));
                }
            }
        }

        // Drop coordinator sender so `rx` closes once all worker threads finish
        drop(tx);

        let mut completed_steps = 0usize;
        for mut ev in rx {
            if ev.percent >= 80 {
                completed_steps += 1;
                ev.percent = ((completed_steps * 85) / total_cats).clamp(10, 95) as u8;
            }
            emit(ev);
        }

        let mut per_cat: Vec<(IssueCategory, Vec<DiagnosticIssue>)> =
            Vec::with_capacity(handles.len() + inline_results.len());
        let mut timings: Vec<ScanProfileEntry> =
            Vec::with_capacity(handles.len() + inline_results.len());
        for (cat, found, prof) in inline_results {
            per_cat.push((cat, found));
            timings.push(prof);
        }
        for h in handles {
            if let Ok((cat, found, prof)) = h.join() {
                per_cat.push((cat, found));
                timings.push(prof);
            }
        }
        let overview = h_sys.and_then(|h| h.join().ok());
        (per_cat, timings, overview)
    });

    // Preserve canonical category order from `cats`
    let mut all_issues: Vec<DiagnosticIssue> = Vec::new();
    for cat in &cats {
        if let Some((_, found)) = cat_results.iter_mut().find(|(c, _)| c == cat) {
            all_issues.append(found);
        }
    }
    scanner_timings.sort_by_key(|a| std::cmp::Reverse(a.duration_ms));

    let now = Utc::now().to_rfc3339();
    let mut system_overview =
        overview_opt.unwrap_or_else(|| system_info::collect_system_overview(Some(now.clone())));
    system_overview.last_scan_at = Some(now.clone());

    let mut report = ScanReport {
        scan_id: Uuid::new_v4().to_string(),
        scanned_at: now.clone(),
        duration_ms: start.elapsed().as_millis() as u64,
        categories_scanned: cats.clone(),
        health_score: 100,
        total_reclaimable_bytes: 0,
        issues: all_issues,
        system_overview,
        scanner_timings,
        ignored_count: 0,
    };

    // Apply Ignore List BEFORE computing calibrated final health_score & total_reclaimable_bytes
    let rules = load_ignore_rules();
    apply_ignore_rules_to_report(&mut report, &rules);
    report.health_score = calculate_health_score(&report.issues);

    emit(ProgressEvent {
        operation: "scan".to_string(),
        stage: "done".to_string(),
        percent: 100,
        message_en: format!(
            "Scan completed in {:.1}s — Health Score: {}/100.",
            start.elapsed().as_secs_f32(),
            report.health_score
        ),
        message_fa: format!(
            "اسکن در {:.1} ثانیه تکمیل شد — امتیاز سلامت سیستم: {} از ۱۰۰.",
            start.elapsed().as_secs_f32(),
            report.health_score
        ),
        log_line: Some(format!(
            "[DONE] Total findings: {}, Ignored: {}, Health Score: {}",
            report.issues.len(),
            report.ignored_count,
            report.health_score
        )),
    });

    append_action_log(ActionLogEntry {
        id: Uuid::new_v4().to_string(),
        timestamp: now,
        action_type: "scan".to_string(),
        summary_en: format!(
            "System scan finished: {} issues detected (Health {}/100, {:.1} MB reclaimable)",
            report.issues.len(),
            report.health_score,
            report.total_reclaimable_bytes as f64 / (1024.0 * 1024.0)
        ),
        summary_fa: format!(
            "اسکن سیستم پایان یافت: {} مورد شناسایی شد (امتیاز سلامت {}/100، {:.1} مگابایت قابل پاکسازی)",
            report.issues.len(),
            report.health_score,
            report.total_reclaimable_bytes as f64 / (1024.0 * 1024.0)
        ),
        success: true,
        freed_bytes: 0,
        items_affected: report.issues.len(),
        details: format!("Categories: {:?}", cats),
    });

    report
}

pub fn run_fixes<F>(
    cached_issues: &[DiagnosticIssue],
    request: &FixBatchRequest,
    mut emit: F,
) -> FixBatchResult
where
    F: FnMut(ProgressEvent),
{
    let started_at = Utc::now().to_rfc3339();
    let run_id = Uuid::new_v4().to_string();

    // 1. Optional System Restore Point before applying sensitive changes
    let (rp_created, rp_en, rp_fa) = if request.create_restore_point {
        emit(ProgressEvent {
            operation: "fix".to_string(),
            stage: "restore_point".to_string(),
            percent: 5,
            message_en: "Creating Windows System Restore Point before applying fixes...".to_string(),
            message_fa: "در حال ایجاد نقطه بازیابی ویندوز (Restore Point) قبل از اعمال تغییرات...".to_string(),
            log_line: Some("[SAFETY] Creating Windows System Restore Point...".to_string()),
        });
        let r = create_system_restore_point("WinMedic Pre-Fix Safety Backup");
        emit(ProgressEvent {
            operation: "fix".to_string(),
            stage: "restore_point".to_string(),
            percent: 15,
            message_en: r.1.clone(),
            message_fa: r.2.clone(),
            log_line: Some(format!("[SAFETY] {}", r.1)),
        });
        r
    } else {
        (
            false,
            "Restore point creation was not requested for this run.".to_string(),
            "ساخت نقطه بازیابی برای این عملیات انتخاب نشده بود.".to_string(),
        )
    };

    let mut results: Vec<FixItemResult> = Vec::new();
    let mut total_freed = 0u64;
    let mut total_fixed = 0usize;
    let total = request.selections.len().max(1);

    for (idx, sel) in request.selections.iter().enumerate() {
        let pct = 15 + (((idx + 1) * 80) / total) as u8;
        let Some(issue) = cached_issues.iter().find(|i| i.id == sel.issue_id) else {
            continue;
        };

        emit(ProgressEvent {
            operation: "fix".to_string(),
            stage: issue.id.clone(),
            percent: pct.saturating_sub(5),
            message_en: format!("Applying fix: {}...", issue.title_en),
            message_fa: format!("در حال رفع مشکل: {}...", issue.title_fa),
            log_line: Some(format!("[FIX] Starting {}", issue.title_en)),
        });

        let item_result = match &issue.fix_action {
            FixActionKind::RepairService { .. }
            | FixActionKind::RepairFirewallService
            | FixActionKind::ArchiveAndClearEventLogs { .. }
            | FixActionKind::SetEventLogBaselineNow
            | FixActionKind::DismRestoreHealth
            | FixActionKind::SfcScannow
            | FixActionKind::ResetWindowsUpdate
            | FixActionKind::ManualGuidanceOnly => {
                core_health::fix_core_action_with_progress(issue, &mut emit)
            }

            FixActionKind::CleanRegistryEntries { entries } => {
                registry_clean::fix_registry_entries(
                    issue,
                    entries,
                    sel.selected_item_ids.as_deref(),
                    request.backup_registry,
                )
            }

            FixActionKind::CleanPaths {
                paths,
                clean_contents_only,
                ..
            } => {
                let (selected_paths, eff_contents_only) = resolve_selected_paths_for_fix(
                    issue,
                    paths,
                    sel.selected_item_ids.as_deref(),
                    *clean_contents_only,
                );
                if selected_paths.is_empty() {
                    FixItemResult {
                        issue_id: issue.id.clone(),
                        title_en: issue.title_en.clone(),
                        title_fa: issue.title_fa.clone(),
                        success: true,
                        partial: false,
                        message_en: "No sub-items were selected for cleanup.".to_string(),
                        message_fa: "هیچ زیرموردی برای پاکسازی انتخاب نشده بود.".to_string(),
                        freed_bytes: 0,
                        items_fixed: 0,
                        items_skipped: 0,
                        backup_ids: vec![],
                        raw_output: None,
                    }
                } else {
                    temp_clean::fix_clean_paths(issue, &selected_paths, eff_contents_only)
                }
            }

            FixActionKind::CleanOldLogs { paths } => {
                let (selected_paths, _) = resolve_selected_paths_for_fix(
                    issue,
                    paths,
                    sel.selected_item_ids.as_deref(),
                    false,
                );
                if selected_paths.is_empty() {
                    FixItemResult {
                        issue_id: issue.id.clone(),
                        title_en: issue.title_en.clone(),
                        title_fa: issue.title_fa.clone(),
                        success: true,
                        partial: false,
                        message_en: "No log items were selected for cleanup.".to_string(),
                        message_fa: "هیچ فایل لاگی برای پاکسازی انتخاب نشده بود.".to_string(),
                        freed_bytes: 0,
                        items_fixed: 0,
                        items_skipped: 0,
                        backup_ids: vec![],
                        raw_output: None,
                    }
                } else {
                    temp_clean::fix_clean_paths(issue, &selected_paths, false)
                }
            }

            FixActionKind::EmptyRecycleBin => deleted_clean::fix_empty_recycle_bin(issue),

            FixActionKind::RemoveBrokenShortcuts { paths } => {
                deleted_clean::fix_remove_shortcuts(issue, paths, sel.selected_item_ids.as_deref())
            }

            FixActionKind::LaunchDiskCleanup => deleted_clean::fix_launch_disk_cleanup(issue),

            FixActionKind::MoveToRecycleBin { paths } => {
                deleted_clean::fix_move_to_recycle_bin(issue, paths, sel.selected_item_ids.as_deref())
            }

            FixActionKind::DeepCleanTemp {
                paths,
                schedule_reboot_if_locked,
            } => {
                let (selected_paths, _) = resolve_selected_paths_for_fix(
                    issue,
                    paths,
                    sel.selected_item_ids.as_deref(),
                    true,
                );
                if selected_paths.is_empty() {
                    FixItemResult {
                        issue_id: issue.id.clone(),
                        title_en: issue.title_en.clone(),
                        title_fa: issue.title_fa.clone(),
                        success: true,
                        partial: false,
                        message_en: "No temp items were selected for cleanup.".to_string(),
                        message_fa: "هیچ مورد موقتی برای پاکسازی انتخاب نشده بود.".to_string(),
                        freed_bytes: 0,
                        items_fixed: 0,
                        items_skipped: 0,
                        backup_ids: vec![],
                        raw_output: None,
                    }
                } else {
                    temp_clean::fix_deep_clean_temp(
                        issue,
                        &selected_paths,
                        *schedule_reboot_if_locked,
                    )
                }
            }
        };

        total_freed = total_freed.saturating_add(item_result.freed_bytes);
        total_fixed += item_result.items_fixed;

        emit(ProgressEvent {
            operation: "fix".to_string(),
            stage: issue.id.clone(),
            percent: pct,
            message_en: item_result.message_en.clone(),
            message_fa: item_result.message_fa.clone(),
            log_line: Some(format!(
                "[{}] {} — {}",
                if item_result.success { "OK" } else { "WARN" },
                issue.title_en,
                item_result.message_en
            )),
        });

        results.push(item_result);
    }

    let finished_at = Utc::now().to_rfc3339();
    let succeeded_count = results.iter().filter(|r| r.success).count();

    emit(ProgressEvent {
        operation: "fix".to_string(),
        stage: "done".to_string(),
        percent: 100,
        message_en: format!(
            "Completed {succeeded_count}/{} fix action(s). Freed {:.1} MB.",
            results.len(),
            total_freed as f64 / (1024.0 * 1024.0)
        ),
        message_fa: format!(
            "عملیات رفع مشکل پایان یافت ({succeeded_count} از {} موفق). {:.1} مگابایت فضا آزاد شد.",
            results.len(),
            total_freed as f64 / (1024.0 * 1024.0)
        ),
        log_line: Some(format!(
            "[DONE] Fixed {total_fixed} items, freed {} bytes",
            total_freed
        )),
    });

    append_action_log(ActionLogEntry {
        id: run_id.clone(),
        timestamp: finished_at.clone(),
        action_type: "fix".to_string(),
        summary_en: format!(
            "Applied {succeeded_count}/{} fixes ({total_fixed} items, {:.1} MB freed)",
            results.len(),
            total_freed as f64 / (1024.0 * 1024.0)
        ),
        summary_fa: format!(
            "اعمال {succeeded_count} از {} عملیات رفع مشکل ({total_fixed} مورد، {:.1} مگابایت آزادسازی فضا)",
            results.len(),
            total_freed as f64 / (1024.0 * 1024.0)
        ),
        success: succeeded_count == results.len(),
        freed_bytes: total_freed,
        items_affected: total_fixed,
        details: results
            .iter()
            .map(|r| format!("{}: {}", r.title_en, r.message_en))
            .collect::<Vec<_>>()
            .join("\n"),
    });

    FixBatchResult {
        run_id,
        started_at,
        finished_at,
        restore_point_created: rp_created,
        restore_point_message_en: rp_en,
        restore_point_message_fa: rp_fa,
        total_freed_bytes: total_freed,
        total_items_fixed: total_fixed,
        results,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{RiskLevel, Severity};

    fn sample_issue(cat: IssueCategory, sev: Severity, status: &str) -> DiagnosticIssue {
        DiagnosticIssue {
            id: "test".to_string(),
            category: cat,
            severity: sev,
            risk_level: RiskLevel::Safe,
            requires_admin: false,
            auto_fixable: true,
            title_en: "t".to_string(),
            title_fa: "ت".to_string(),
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
            fix_action: FixActionKind::ManualGuidanceOnly,
            status: status.to_string(),
            ignore_signature: None,
        }
    }

    #[test]
    fn test_health_score_penalties_and_fixed_recovery() {
        assert_eq!(calculate_health_score(&[]), 100);
        let issues = vec![
            sample_issue(IssueCategory::CoreHealth, Severity::Critical, "detected"),
            sample_issue(IssueCategory::Registry, Severity::Warning, "detected"),
            sample_issue(IssueCategory::TempFiles, Severity::Info, "fixed"),
        ];
        // 100 - 22 - 6 (fixed item doesn't penalize) = 72
        assert_eq!(calculate_health_score(&issues), 72);
    }

    #[test]
    fn test_health_score_benign_caches_soft_capped() {
        // 12 benign Temp/Dev/Leftover cache findings on an otherwise healthy OS must NOT drop below 85/100
        let benign: Vec<DiagnosticIssue> = (0..12)
            .map(|i| {
                let cat = match i % 3 {
                    0 => IssueCategory::TempFiles,
                    1 => IssueCategory::DevCaches,
                    _ => IssueCategory::DeletedLeftovers,
                };
                sample_issue(cat, Severity::Warning, "detected")
            })
            .collect();
        assert_eq!(calculate_health_score(&benign), 85);
    }

    #[test]
    fn test_resolve_selected_paths_honors_sub_item_ids() {
        use crate::models::AffectedItem;
        let mut issue = sample_issue(IssueCategory::DevCaches, Severity::Info, "detected");
        issue.affected_items = vec![
            AffectedItem {
                id: "dev_0".to_string(),
                label: "cache_a".to_string(),
                path_or_key: r"C:\Cache\A".to_string(),
                detail: String::new(),
                size_bytes: Some(100),
                selectable: true,
                registry_target: None,
                confidence: None,
                last_modified: None,
                can_open_explorer: true,
                locking_processes: vec![],
                scheduled_reboot: false,
            },
            AffectedItem {
                id: "dev_1".to_string(),
                label: "cache_b".to_string(),
                path_or_key: r"C:\Cache\B".to_string(),
                detail: String::new(),
                size_bytes: Some(200),
                selectable: true,
                registry_target: None,
                confidence: None,
                last_modified: None,
                can_open_explorer: true,
                locking_processes: vec![],
                scheduled_reboot: false,
            },
        ];
        let all_paths = vec![r"C:\Cache\A".to_string(), r"C:\Cache\B".to_string()];

        let (only_b, contents) = resolve_selected_paths_for_fix(
            &issue,
            &all_paths,
            Some(&["dev_1".to_string()]),
            true,
        );
        assert_eq!(only_b, vec![r"C:\Cache\B".to_string()]);
        assert!(contents);

        let (empty, _) = resolve_selected_paths_for_fix(&issue, &all_paths, Some(&[]), true);
        assert!(empty.is_empty());

        let (all, _) = resolve_selected_paths_for_fix(&issue, &all_paths, None, true);
        assert_eq!(all.len(), 2);
    }

    #[test]
    fn test_live_readonly_windows_diagnostics() {
        let sys = system_info::collect_system_overview(None);
        assert!(!sys.os_name.is_empty());
        assert!(sys.total_ram_bytes > 0);
        assert!(sys.system_drive_total_bytes > 0);

        let core = core_health::scan_core_health(false);
        let reg = registry_clean::scan_registry_issues();
        let tmp = temp_clean::scan_temp_files();
        let del = deleted_clean::scan_deleted_and_leftovers();

        println!(
            "[LIVE READ-ONLY SCAN] OS={} {} (Build {}), Admin={}, Core={}, Reg={}, Temp={}, Deleted={}",
            sys.os_name,
            sys.os_version,
            sys.os_build,
            sys.is_admin,
            core.len(),
            reg.len(),
            tmp.len(),
            del.len()
        );
        for iss in core.iter().chain(reg.iter()).chain(tmp.iter()).chain(del.iter()) {
            println!(
                "  - [{:?}] {} | items={} | bytes={} | admin={}",
                iss.category, iss.title_en, iss.item_count, iss.reclaimable_bytes, iss.requires_admin
            );
        }
    }
}

