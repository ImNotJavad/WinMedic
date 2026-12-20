pub mod core_health;
pub mod deleted_clean;
pub mod dev_cache;
pub mod hardware_health;
pub mod network_doctor;
pub mod registry_clean;
pub mod space_lens;
pub mod startup_manager;
pub mod system_info;
pub mod temp_clean;

use crate::models::{
    ActionLogEntry, DiagnosticIssue, FixActionKind, FixBatchRequest, FixBatchResult, FixItemResult,
    IssueCategory, ProgressEvent, ScanProfileEntry, ScanReport,
};
use crate::utils::backup::{append_action_log, create_system_restore_point};
use crate::utils::debug_log::DebugHub;
use crate::utils::ignore_list::{
    apply_ignore_rules_to_report, calculate_health_score_for_issues, load_ignore_rules,
};
use chrono::Utc;
use std::sync::mpsc;
use std::time::Instant;
use uuid::Uuid;

pub fn calculate_health_score(issues: &[DiagnosticIssue]) -> u8 {
    calculate_health_score_for_issues(issues)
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

    let (mut cat_results, mut scanner_timings) = std::thread::scope(|s| {
        let mut handles = Vec::with_capacity(cats.len());

        for cat in &cats {
            let cat_clone = cat.clone();
            let tx_worker = tx.clone();
            let thread_name = format!("scan-{cat_clone:?}").to_lowercase();
            let handle = std::thread::Builder::new()
                .name(thread_name.clone())
                .spawn_scoped(s, move || {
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
                })
                .expect("failed to spawn scanner thread");
            handles.push(handle);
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

        let mut per_cat: Vec<(IssueCategory, Vec<DiagnosticIssue>)> = Vec::with_capacity(handles.len());
        let mut timings: Vec<ScanProfileEntry> = Vec::with_capacity(handles.len());
        for h in handles {
            if let Ok((cat, found, prof)) = h.join() {
                per_cat.push((cat, found));
                timings.push(prof);
            }
        }
        (per_cat, timings)
    });

    // Preserve canonical category order from `cats`
    let mut all_issues: Vec<DiagnosticIssue> = Vec::new();
    for cat in &cats {
        if let Some((_, found)) = cat_results.iter_mut().find(|(c, _)| c == cat) {
            all_issues.append(found);
        }
    }
    scanner_timings.sort_by(|a, b| b.duration_ms.cmp(&a.duration_ms));

    let now = Utc::now().to_rfc3339();
    let system_overview = system_info::collect_system_overview(Some(now.clone()));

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

    // Apply Ignore List BEFORE computing final health_score & total_reclaimable_bytes
    let rules = load_ignore_rules();
    apply_ignore_rules_to_report(&mut report, &rules);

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
                core_health::fix_core_action_with_progress(issue, |ev| emit(ev))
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
            } => temp_clean::fix_clean_paths(issue, paths, *clean_contents_only),

            FixActionKind::CleanOldLogs { paths } => temp_clean::fix_clean_paths(issue, paths, false),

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
            } => temp_clean::fix_deep_clean_temp(issue, paths, *schedule_reboot_if_locked),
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

