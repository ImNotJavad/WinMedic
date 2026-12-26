use crate::models::{
    ActionLogEntry, AffectedItem, BackupEntry, DebugSnapshot, DiagnosticIssue, FixActionKind,
    HardwareHealthReport, IgnoreTargetKind, IssueCategory, LeftoverConfidence,
    NetworkDiagnosticReport, RestorePointInfo, RiskLevel, Severity, StartupItem, StartupSource,
};
use crate::safety::verdict::{CleanupQueueItem, DeletionMode, SafetyVerdict};
use crate::scanners::security_posture::{OsvAuditReport, SecurityPostureReport};
use crate::scanners::system_monitor::SystemMonitorSnapshot;
use crate::ui::format::{format_bytes, short_timestamp};
use crate::ui::icons::{Icon, IconKind};
use crate::ui::state::{
    use_app_ctx, FixConfirmItemSummary, FixConfirmKind, FixConfirmRequest, HealthSubTab, Lang,
};
use crate::ui::{open_backups_folder_async, open_path_async, trigger_category_scan};
use dioxus::prelude::*;
use std::collections::{HashMap, HashSet};
use uuid::Uuid;

fn localize_category(cat: &IssueCategory, lang: Lang) -> &'static str {
    match cat {
        IssueCategory::CoreHealth => lang.t("Core Health", "سلامت هسته"),
        IssueCategory::Registry => lang.t("Registry", "رجیستری"),
        IssueCategory::TempFiles => lang.t("Temp Files", "فایل‌های تمپ"),
        IssueCategory::DeletedLeftovers => lang.t("App Leftovers", "باقی‌مانده برنامه‌ها"),
        IssueCategory::DevCaches => lang.t("Dev Caches", "کش‌های توسعه"),
    }
}

fn localize_risk(level: &RiskLevel, lang: Lang) -> (&'static str, &'static str) {
    match level {
        RiskLevel::Safe => ("wm-badge wm-badge-safe", lang.t("Safe", "ایمن")),
        RiskLevel::Moderate => ("wm-badge wm-badge-check", lang.t("Moderate", "متوسط")),
        RiskLevel::Advanced => ("wm-badge wm-badge-danger", lang.t("Advanced", "پیشرفته")),
    }
}

fn localize_severity(sev: &Severity, lang: Lang) -> (&'static str, &'static str) {
    match sev {
        Severity::Critical => ("wm-badge wm-badge-danger", lang.t("Critical", "بحرانی")),
        Severity::Warning => ("wm-badge wm-badge-check", lang.t("Warning", "هشدار")),
        Severity::Info => ("wm-badge wm-badge-neutral", lang.t("Info", "اطلاع")),
    }
}

fn localize_confidence(conf: &LeftoverConfidence, lang: Lang) -> (&'static str, &'static str) {
    match conf {
        LeftoverConfidence::High => ("wm-badge wm-conf-high", lang.t("High confidence", "اطمینان بالا")),
        LeftoverConfidence::Medium => ("wm-badge wm-conf-medium", lang.t("Medium confidence", "اطمینان متوسط")),
        LeftoverConfidence::Low => ("wm-badge wm-conf-low", lang.t("Low confidence", "اطمینان پایین")),
    }
}

fn localize_startup_source(src: &StartupSource, lang: Lang) -> &'static str {
    match src {
        StartupSource::RegistryHkcu => lang.t("Registry (Current User)", "رجیستری (کاربر فعلی)"),
        StartupSource::RegistryHklm => lang.t("Registry (All Users)", "رجیستری (همه کاربران)"),
        StartupSource::StartupFolderUser => lang.t("Startup Folder (User)", "پوشه استارتاپ (کاربر)"),
        StartupSource::StartupFolderCommon => lang.t("Startup Folder (Common)", "پوشه استارتاپ (عمومی)"),
        StartupSource::TaskScheduler => lang.t("Task Scheduler", "زمان‌بند ویندوز"),
    }
}

fn startup_source_key(src: &StartupSource) -> &'static str {
    match src {
        StartupSource::RegistryHkcu => "hkcu",
        StartupSource::RegistryHklm => "hklm",
        StartupSource::StartupFolderUser => "folder_user",
        StartupSource::StartupFolderCommon => "folder_common",
        StartupSource::TaskScheduler => "task",
    }
}

fn localize_security_status(status: &str, lang: Lang) -> (&'static str, &'static str) {
    match status {
        "good" => ("wm-badge wm-badge-safe", lang.t("Protected", "ایمن")),
        "attention" => ("wm-badge wm-badge-check", lang.t("Attention", "نیازمند توجه")),
        _ => ("wm-badge wm-badge-neutral", lang.t("Unknown", "نامشخص")),
    }
}

fn localize_disk_health(status: &str, lang: Lang) -> (&'static str, &'static str) {
    match status.to_lowercase().as_str() {
        "healthy" | "ok" => ("wm-badge wm-badge-safe", lang.t("Healthy", "سالم")),
        "warning" => ("wm-badge wm-badge-check", lang.t("Warning", "هشدار")),
        "unhealthy" | "critical" | "error" => ("wm-badge wm-badge-danger", lang.t("Unhealthy", "ناسالم")),
        _ => ("wm-badge wm-badge-neutral", lang.t("Unknown", "نامشخص")),
    }
}

fn localize_action_type(kind: &str, lang: Lang) -> &'static str {
    match kind {
        "scan" => lang.t("Scan", "اسکن"),
        "fix" => lang.t("Repair / Clean", "ترمیم / پاک‌سازی"),
        "backup" => lang.t("Backup", "بکاپ"),
        "restore" => lang.t("Restore", "بازیابی"),
        "restore_point" => lang.t("Restore Point", "نقطه بازیابی"),
        "baseline" => lang.t("Baseline", "نقطه مبنا"),
        _ => lang.t("Action", "عملیات"),
    }
}

fn trigger_elevate_async(mut ctx: crate::ui::state::AppCtx) {
    spawn(async move {
        let res = tokio::task::spawn_blocking(crate::relaunch_elevated).await;
        match res {
            Ok(Err(e)) => ctx.push_toast("error", e),
            Err(e) => ctx.push_toast("error", format!("Elevation error: {e}")),
            Ok(Ok(())) => {}
        }
    });
}

fn ignore_issue_async(mut ctx: crate::ui::state::AppCtx, iss: DiagnosticIssue) {
    let cur_lang = *ctx.lang.peek();
    spawn(async move {
        let (kind, pattern, label) = if let Some(sig) = iss.ignore_signature.clone() {
            (IgnoreTargetKind::EventSignature, sig, iss.title_en.clone())
        } else {
            (IgnoreTargetKind::IssueId, iss.id.clone(), iss.title_en.clone())
        };
        let res = tokio::task::spawn_blocking(move || {
            crate::add_ignore_rule(kind, pattern, label)?;
            Ok::<_, String>(crate::get_cached_scan_report())
        })
        .await;
        match res {
            Ok(Ok(updated)) => {
                if let Some(rep) = updated {
                    ctx.scan_report.set(Some(rep));
                }
                ctx.push_toast(
                    "info",
                    cur_lang.t("Issue added to Ignore List.", "این مورد به فهرست نادیده‌گیری اضافه شد."),
                );
            }
            Ok(Err(e)) => ctx.push_toast("error", e),
            Err(e) => ctx.push_toast("error", format!("Ignore error: {e}")),
        }
    });
}

fn whitelist_leftover_item_async(
    mut ctx: crate::ui::state::AppCtx,
    iss: DiagnosticIssue,
    item: AffectedItem,
) {
    let cur_lang = *ctx.lang.peek();
    let path = item.path_or_key.clone();
    let label = item.label.clone();
    let item_id = item.id.clone();
    let iss_id = iss.id.clone();
    spawn(async move {
        let res = crate::v2_commands::whitelist_leftover_path_cmd(path.clone(), label.clone()).await;
        match res {
            Ok(()) => {
                // Immediately prune from cached scan_report in memory so UI updates without rescanning
                let refreshed = tokio::task::spawn_blocking(crate::get_cached_scan_report)
                    .await
                    .ok()
                    .flatten();
                if let Some(rep) = refreshed {
                    ctx.scan_report.set(Some(rep));
                } else {
                    let existing = ctx.scan_report.peek().clone();
                    if let Some(mut rep) = existing {
                        if let Some(target) = rep.issues.iter_mut().find(|i| i.id == iss_id) {
                            target.affected_items.retain(|a| a.id != item_id);
                            target.item_count = target.affected_items.len();
                            target.reclaimable_bytes = target
                                .affected_items
                                .iter()
                                .filter_map(|a| a.size_bytes)
                                .sum();
                        }
                        rep.issues.retain(|i| i.id != iss_id || !i.affected_items.is_empty());
                        rep.total_reclaimable_bytes = rep.issues.iter().map(|i| i.reclaimable_bytes).sum();
                        ctx.scan_report.set(Some(rep));
                    }
                }
                ctx.push_toast(
                    "success",
                    if cur_lang.is_fa() {
                        format!("«{label}» به لیست امن (برنامه فعال) اضافه شد و دیگر نمایش داده نمی‌شود.")
                    } else {
                        format!("Whitelisted `{label}` as an active app — it will no longer be flagged.")
                    },
                );
            }
            Err(e) => ctx.push_toast("error", e),
        }
    });
}

fn ignore_item_async(
    mut ctx: crate::ui::state::AppCtx,
    iss: DiagnosticIssue,
    item: AffectedItem,
) {
    let cur_lang = *ctx.lang.peek();
    spawn(async move {
        let (kind, pattern) = if item.registry_target.is_some() || iss.category == IssueCategory::Registry {
            (IgnoreTargetKind::RegistryKey, item.path_or_key.clone())
        } else {
            (IgnoreTargetKind::Path, item.path_or_key.clone())
        };
        let label = item.label.clone();
        let res = tokio::task::spawn_blocking(move || {
            crate::add_ignore_rule(kind, pattern, label)?;
            Ok::<_, String>(crate::get_cached_scan_report())
        })
        .await;
        match res {
            Ok(Ok(updated)) => {
                if let Some(rep) = updated {
                    ctx.scan_report.set(Some(rep));
                }
                ctx.push_toast(
                    "info",
                    cur_lang.t("Item added to Ignore List.", "این مسیر/کلید به فهرست نادیده‌گیری اضافه شد."),
                );
            }
            Ok(Err(e)) => ctx.push_toast("error", e),
            Err(e) => ctx.push_toast("error", format!("Ignore error: {e}")),
        }
    });
}

/// Returns true when an issue supports per-item checkbox selection (as opposed to whole-issue
/// actions like EmptyRecycleBin, LaunchDiskCleanup, DeepCleanTemp, or preview-only sample lists).
fn supports_sub_item_selection(issue: &DiagnosticIssue) -> bool {
    if issue.affected_items.is_empty() {
        return false;
    }
    match issue.fix_action {
        FixActionKind::MoveToRecycleBin { .. }
        | FixActionKind::RemoveBrokenShortcuts { .. }
        | FixActionKind::CleanRegistryEntries { .. } => true,
        FixActionKind::CleanPaths { .. } => issue.affected_items.iter().any(|a| a.selectable),
        _ => false,
    }
}

#[derive(Clone)]
struct IssueProp(DiagnosticIssue);

impl PartialEq for IssueProp {
    fn eq(&self, other: &Self) -> bool {
        self.0.id == other.0.id
            && self.0.status == other.0.status
            && self.0.item_count == other.0.item_count
            && self.0.reclaimable_bytes == other.0.reclaimable_bytes
            && self.0.affected_items.len() == other.0.affected_items.len()
    }
}

#[component]
fn IssueCardRow(
    issue: IssueProp,
    checked: bool,
    selected_sub_ids: HashSet<String>,
    elevated: bool,
    on_toggle_issue: EventHandler<String>,
    on_toggle_sub_item: EventHandler<(String, String)>,
    on_set_all_sub_items: EventHandler<(String, u8)>,
) -> Element {
    let issue = issue.0;
    let mut ctx = use_app_ctx();
    let lang = (ctx.lang)();
    let mut expanded = use_signal(|| false);

    let is_fixed = issue.status == "fixed";
    let total_sub = issue.affected_items.len();
    let sub_selectable = supports_sub_item_selection(&issue);
    let has_low_conf = issue.affected_items.iter().any(|a| !a.selectable);
    let is_trashable_folder_issue = matches!(
        issue.fix_action,
        FixActionKind::MoveToRecycleBin { .. } | FixActionKind::CleanPaths { .. }
    ) && sub_selectable;
    let (risk_cls, risk_lbl) = localize_risk(&issue.risk_level, lang);
    let (sev_cls, sev_lbl) = localize_severity(&issue.severity, lang);
    let cat_lbl = localize_category(&issue.category, lang);

    let iss_id = issue.id.clone();
    let iss_for_ignore = issue.clone();
    let iss_id_safe = issue.id.clone();
    let iss_id_all = issue.id.clone();
    let iss_id_none = issue.id.clone();
    let selected_sub_empty = selected_sub_ids.is_empty();
    let card_cls = format!(
        "wm-issue-card{}{}",
        if is_fixed { " fixed" } else { "" },
        if checked && !is_fixed { " selected" } else { "" }
    );

    rsx! {
        div { class: "{card_cls}",
            div { class: "wm-issue-header",
                if issue.auto_fixable && !is_fixed {
                    input {
                        r#type: "checkbox",
                        class: "wm-checkbox",
                        style: "margin-top: 3px;",
                        checked: checked,
                        title: if sub_selectable && selected_sub_empty {
                            lang.t(
                                "Expand to choose individual folders (Low-confidence items require manual opt-in).",
                                "برای انتخاب تکی پوشه‌ها باز کنید (موارد با اطمینان پایین نیازمند انتخاب دستی هستند).",
                            )
                        } else {
                            ""
                        },
                        onchange: move |_| {
                            if !checked && sub_selectable && selected_sub_empty {
                                expanded.set(true);
                            }
                            on_toggle_issue.call(iss_id.clone());
                        },
                    }
                } else if is_fixed {
                    Icon { kind: IconKind::CheckCircle, size: 16 }
                }

                div { class: "wm-grow wm-stack-sm", style: "gap: 4px;",
                    div { class: "wm-row-sm wm-wrap",
                        span { style: "font-weight: 600; font-size: 13.5px;", "{lang.t(&issue.title_en, &issue.title_fa)}" }
                        span { class: "wm-badge wm-badge-neutral", "{cat_lbl}" }
                        span { class: "{sev_cls}", "{sev_lbl}" }
                        span { class: "{risk_cls}", "{risk_lbl}" }
                        if issue.requires_admin {
                            span { class: "wm-badge wm-badge-quit",
                                Icon { kind: IconKind::ShieldAlert, size: 11 }
                                span { "{lang.t(\"Admin\", \"مدیر\")}" }
                            }
                        }
                        if issue.status == "fixed" {
                            span { class: "wm-badge wm-badge-safe", "{lang.t(\"Fixed\", \"رفع شد\")}" }
                        } else if issue.status == "partial" {
                            span { class: "wm-badge wm-badge-check", "{lang.t(\"Partial\", \"ناقص\")}" }
                        } else if issue.status == "failed" {
                            span { class: "wm-badge wm-badge-danger", "{lang.t(\"Failed\", \"ناموفق\")}" }
                        }
                    }

                    div { class: "wm-small", "{lang.t(&issue.summary_en, &issue.summary_fa)}" }

                    if issue.requires_admin && !elevated && !is_fixed {
                        div { class: "wm-banner wm-banner-warn wm-between wm-wrap", style: "padding: 8px 10px;",
                            span { class: "wm-xs", style: "color: inherit;",
                                "{lang.t(\"Administrator privileges required to apply this fix.\", \"برای اعمال این ترمیم، دسترسی مدیر (Administrator) لازم است.\")}"
                            }
                            button {
                                class: "wm-btn wm-btn-xs",
                                onclick: move |_| trigger_elevate_async(ctx),
                                "{lang.t(\"Run as Admin\", \"اجرا با دسترسی مدیر\")}"
                            }
                        }
                    }

                    div { class: "wm-between wm-wrap", style: "margin-top: 2px;",
                        div { class: "wm-row-sm wm-wrap",
                            if issue.reclaimable_bytes > 0 {
                                span { class: "wm-badge wm-badge-safe ltr-block wm-tabular", "{format_bytes(issue.reclaimable_bytes)}" }
                            }
                            span { class: "wm-xs wm-tabular",
                                "{issue.item_count} {lang.t(\"item(s)\", \"مورد\")}"
                            }
                            if sub_selectable && total_sub > 0 && !is_fixed && (!selected_sub_ids.is_empty() || checked) {
                                span { class: "wm-xs wm-tabular", style: "font-weight: 600;",
                                    "({selected_sub_ids.len()}/{total_sub} {lang.t(\"selected\", \"انتخاب‌شده\")})"
                                }
                            }
                        }

                        div { class: "wm-row-sm",
                            if !is_fixed {
                                button {
                                    class: "wm-btn wm-btn-ghost wm-btn-xs",
                                    title: "{lang.t(\"Add issue to Ignore List\", \"افزودن به فهرست نادیده‌گیری\")}",
                                    onclick: move |_| ignore_issue_async(ctx, iss_for_ignore.clone()),
                                    Icon { kind: IconKind::EyeOff, size: 12 }
                                    span { "{lang.t(\"Ignore\", \"نادیده بگیر\")}" }
                                }
                            }
                            button {
                                class: "wm-btn wm-btn-ghost wm-btn-xs",
                                aria_expanded: if expanded() { "true" } else { "false" },
                                onclick: move |_| expanded.set(!expanded()),
                                span {
                                    if expanded() {
                                        "{lang.t(\"Hide Details\", \"بستن جزئیات\")}"
                                    } else {
                                        "{lang.t(\"Inspect Details\", \"بررسی جزئیات\")}"
                                    }
                                }
                                Icon {
                                    kind: if expanded() { IconKind::ChevronDown } else { IconKind::ChevronRight },
                                    size: 13,
                                    class: if expanded() { "" } else { "wm-rtl-flip" },
                                }
                            }
                        }
                    }
                }
            }

            if expanded() {
                div { class: "wm-issue-body",
                    div { class: "wm-grid-2",
                        div { class: "wm-subcard wm-stack-sm", style: "gap: 4px;",
                            div { class: "wm-label", "{lang.t(\"Why this was flagged\", \"علت شناسایی\")}" }
                            div { class: "wm-xs", style: "color: var(--wm-text-primary);",
                                "{lang.t(&issue.explanation_en, &issue.explanation_fa)}"
                            }
                        }
                        div { class: "wm-subcard wm-stack-sm", style: "gap: 4px;",
                            div { class: "wm-label", "{lang.t(\"What the fix does\", \"عملیات ترمیم\")}" }
                            div { class: "wm-xs", style: "color: var(--wm-text-primary);",
                                "{lang.t(&issue.fix_preview_en, &issue.fix_preview_fa)}"
                            }
                        }
                    }

                    if let Some(cmd) = issue.command_preview.as_deref() {
                        if !cmd.trim().is_empty() {
                            div { class: "wm-stack-sm", style: "gap: 4px;",
                                div { class: "wm-label", "{lang.t(\"Command / Target Preview\", \"پیش‌نمایش دستور / مسیر\")}" }
                                pre { class: "wm-cmd-preview ltr-block", "{cmd}" }
                            }
                        }
                    }

                    if !issue.affected_items.is_empty() {
                        div { class: "wm-stack-sm",
                            div { class: "wm-between wm-wrap",
                                span { class: "wm-label",
                                    "{lang.t(\"Affected Items\", \"موارد شناسایی‌شده\")} ({issue.affected_items.len()})"
                                }
                                if sub_selectable && !is_fixed {
                                    div { class: "wm-row-sm wm-wrap",
                                        if has_low_conf {
                                            button {
                                                class: "wm-btn wm-btn-ghost wm-btn-xs",
                                                onclick: move |_| on_set_all_sub_items.call((iss_id_safe.clone(), 1)),
                                                "{lang.t(\"Select Safe\", \"انتخاب ایمن‌ها\")}"
                                            }
                                        }
                                        button {
                                            class: "wm-btn wm-btn-ghost wm-btn-xs",
                                            onclick: move |_| on_set_all_sub_items.call((iss_id_all.clone(), 2)),
                                            {if has_low_conf {
                                                lang.t("Select All (incl. Low)", "انتخاب همه (شامل اطمینان پایین)")
                                            } else {
                                                lang.t("Select All", "انتخاب همه")
                                            }}
                                        }
                                        button {
                                            class: "wm-btn wm-btn-ghost wm-btn-xs",
                                            onclick: move |_| on_set_all_sub_items.call((iss_id_none.clone(), 0)),
                                            "{lang.t(\"Deselect All\", \"لغو انتخاب\")}"
                                        }
                                    }
                                }
                            }

                            div { class: "wm-issue-sublist",
                                for item in issue.affected_items.iter() {
                                    {
                                        let sub_checked = selected_sub_ids.contains(&item.id);
                                        let is_low_opt_in = !item.selectable;
                                        let iss_id_t = issue.id.clone();
                                        let item_id_t = item.id.clone();
                                        let path_open = item.path_or_key.clone();
                                        let path_trash = item.path_or_key.clone();
                                        let label_trash = item.label.clone();
                                        let size_trash = item.size_bytes.unwrap_or(0);
                                        let iss_wl = issue.clone();
                                        let item_wl = item.clone();
                                        let iss_ig = issue.clone();
                                        let item_ig = item.clone();
                                        let conf_badge = item.confidence.as_ref().map(|c| localize_confidence(c, lang));
                                        let locks = item.locking_processes.join(", ");
                                        rsx! {
                                            div { key: "{item.id}", class: "wm-issue-subrow",
                                                if sub_selectable && !is_fixed {
                                                    input {
                                                        r#type: "checkbox",
                                                        class: "wm-checkbox",
                                                        style: "margin-top: 2px;",
                                                        checked: sub_checked,
                                                        title: if is_low_opt_in {
                                                            lang.t(
                                                                "Manual opt-in — moves safely to Windows Recycle Bin (recoverable via Put Back).",
                                                                "انتخاب دستی — انتقال امن به سطل بازیافت ویندوز (قابل بازگردانی با Put Back).",
                                                            )
                                                        } else {
                                                            ""
                                                        },
                                                        onchange: move |_| {
                                                            on_toggle_sub_item.call((iss_id_t.clone(), item_id_t.clone()));
                                                        },
                                                    }
                                                }
                                                div { class: "wm-grow wm-stack-sm", style: "gap: 2px;",
                                                    div { class: "wm-row-sm wm-wrap",
                                                        span { style: "font-weight: 600;", "{item.label}" }
                                                        if let Some((c_cls, c_lbl)) = conf_badge {
                                                            span { class: "{c_cls}", "{c_lbl}" }
                                                        }
                                                        if item.scheduled_reboot {
                                                            span { class: "wm-badge wm-badge-quit",
                                                                "{lang.t(\"Reboot scheduled\", \"زمان‌بندی پس از ریستارت\")}"
                                                            }
                                                        }
                                                    }
                                                    div { class: "wm-xs wm-mono wm-truncate ltr-block", title: "{item.path_or_key}", "{item.path_or_key}" }
                                                    if !item.detail.is_empty() {
                                                        div { class: "wm-xs", "{item.detail}" }
                                                    }
                                                    div { class: "wm-row-sm wm-wrap",
                                                        if let Some(lm) = item.last_modified.as_deref() {
                                                            span { class: "wm-xs wm-tabular",
                                                                "{lang.t(\"Modified\", \"آخرین تغییر\")}: {short_timestamp(lm)}"
                                                            }
                                                        }
                                                        if !locks.is_empty() {
                                                            span { class: "wm-badge wm-badge-danger",
                                                                Icon { kind: IconKind::Lock, size: 11 }
                                                                span { "{lang.t(\"Locked by\", \"قفل توسط\")}: {locks}" }
                                                            }
                                                        }
                                                    }
                                                }
                                                div { class: "wm-row-sm wm-shrink-0",
                                                    if let Some(sz) = item.size_bytes {
                                                        if sz > 0 {
                                                            span { class: "wm-bytes-col", "{format_bytes(sz)}" }
                                                        }
                                                    }
                                                    if item.can_open_explorer {
                                                        button {
                                                            class: "wm-btn wm-btn-ghost wm-btn-xs",
                                                            title: "{lang.t(\"Open in Explorer\", \"نمایش در Explorer\")}",
                                                            aria_label: "{lang.t(\"Open in Explorer\", \"نمایش در Explorer\")}",
                                                            onclick: move |_| open_path_async(ctx, path_open.clone()),
                                                            Icon { kind: IconKind::FolderOpen, size: 12 }
                                                        }
                                                    }
                                                    if is_trashable_folder_issue && !is_fixed && !path_trash.is_empty() {
                                                        button {
                                                            class: "wm-btn wm-btn-ghost wm-btn-xs",
                                                            title: "{lang.t(\"Whitelist (Active App — never flag again)\", \"لیست امن (برنامه فعال — دیگر نمایش نده)\")}",
                                                            aria_label: "{lang.t(\"Whitelist active app\", \"افزودن به لیست امن\")}",
                                                            onclick: move |_| whitelist_leftover_item_async(ctx, iss_wl.clone(), item_wl.clone()),
                                                            Icon { kind: IconKind::ShieldCheck, size: 12 }
                                                        }
                                                        button {
                                                            class: "wm-btn wm-btn-ghost wm-btn-xs",
                                                            title: "{lang.t(\"Add to Cleanup List (Recycle Bin)\", \"افزودن به سبد پاک‌سازی (سطل بازیافت)\")}",
                                                            aria_label: "{lang.t(\"Add to Cleanup List\", \"افزودن به سبد پاک‌سازی\")}",
                                                            onclick: move |_| {
                                                                let p = path_trash.clone();
                                                                let is_dir = std::path::Path::new(&p).is_dir();
                                                                ctx.toggle_queue_item(CleanupQueueItem {
                                                                    id: format!("hl_{p}"),
                                                                    path: p,
                                                                    label: label_trash.clone(),
                                                                    size_bytes: size_trash,
                                                                    category: "deleted_leftovers".to_string(),
                                                                    verdict: SafetyVerdict::CheckFirst {
                                                                        reason_en: "Manually selected leftover folder — moves to Recycle Bin.".to_string(),
                                                                        reason_fa: "پوشه باقی‌مانده انتخاب‌شده توسط کاربر — انتقال به سطل بازیافت.".to_string(),
                                                                    },
                                                                    knowledge_id: None,
                                                                    deletion_mode: DeletionMode::RecycleBin,
                                                                    native_command: None,
                                                                    is_dir,
                                                                    source_tab: "disk_explorer".to_string(),
                                                                    row_note_en: None,
                                                                    row_note_fa: None,
                                                                });
                                                            },
                                                            Icon { kind: IconKind::Trash, size: 12 }
                                                        }
                                                    }
                                                    if !is_fixed {
                                                        button {
                                                            class: "wm-btn wm-btn-ghost wm-btn-xs",
                                                            title: "{lang.t(\"Ignore this item\", \"نادیده گرفتن این مورد\")}",
                                                            aria_label: "{lang.t(\"Ignore this item\", \"نادیده گرفتن این مورد\")}",
                                                            onclick: move |_| ignore_item_async(ctx, iss_ig.clone(), item_ig.clone()),
                                                            Icon { kind: IconKind::EyeOff, size: 12 }
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

#[component]
pub fn WindowsHealthHubPage(
    on_scan_all: EventHandler<()>,
    on_safe_clean: EventHandler<()>,
) -> Element {
    let mut ctx = use_app_ctx();
    let lang = (ctx.lang)();
    let sub = (ctx.health_subtab)();
    let elevated = ctx
        .system_overview
        .read()
        .as_ref()
        .map(|s| s.is_admin)
        .unwrap_or_else(|| (ctx.is_elevated)());

    let mut selected_issues = use_signal(HashSet::<String>::new);
    let mut selected_sub_map = use_signal(HashMap::<String, HashSet<String>>::new);
    let mut last_scan_id = use_signal(String::new);
    let mut issue_search = use_signal(String::new);
    let mut cat_filter = use_signal(|| "all".to_string());

    // Per-subtab data + independent loading & error states (NO shared `busy` deadlock!)
    let mut net_rep = use_signal(|| Option::<NetworkDiagnosticReport>::None);
    let mut net_loading = use_signal(|| false);
    let mut net_error = use_signal(|| Option::<String>::None);

    let mut hw_rep = use_signal(|| Option::<HardwareHealthReport>::None);
    let mut hw_loading = use_signal(|| false);
    let mut hw_error = use_signal(|| Option::<String>::None);

    let mut startups = use_signal(Vec::<StartupItem>::new);
    let mut startups_loaded = use_signal(|| false);
    let mut startup_loading = use_signal(|| false);
    let mut startup_toggling = use_signal(|| Option::<String>::None);
    let mut startup_search = use_signal(String::new);
    let mut startup_src_filter = use_signal(|| "all".to_string());

    let mut sec_rep = use_signal(|| Option::<SecurityPostureReport>::None);
    let mut sec_loading = use_signal(|| false);
    let mut sec_error = use_signal(|| Option::<String>::None);
    let mut osv_rep = use_signal(|| Option::<OsvAuditReport>::None);
    let mut osv_loading = use_signal(|| false);

    let mut monitor = use_signal(|| Option::<SystemMonitorSnapshot>::None);
    let mut mon_loading = use_signal(|| false);
    let mut mon_error = use_signal(|| Option::<String>::None);

    let mut backups = use_signal(Vec::<BackupEntry>::new);
    let mut confirm_del_backup = use_signal(|| Option::<String>::None);
    let mut restore_pts = use_signal(Vec::<RestorePointInfo>::new);
    let mut backup_busy = use_signal(|| false);
    let mut rp_label = use_signal(|| "WinMedic Manual Restore Point".to_string());

    let mut action_logs = use_signal(Vec::<ActionLogEntry>::new);
    let mut expanded_log_id = use_signal(|| Option::<String>::None);
    let mut debug_snap = use_signal(|| Option::<DebugSnapshot>::None);
    let mut debug_tab = use_signal(|| "ipc");
    let mut expanded_cmds = use_signal(HashSet::<String>::new);
    let mut debug_busy = use_signal(|| false);

    // Sync default selectable sub-items whenever a fresh diagnostic scan arrives
    use_effect(move || {
        let rep_opt = ctx.scan_report.read().clone();
        let cur_id = rep_opt.as_ref().map(|r| r.scan_id.clone()).unwrap_or_default();
        if *last_scan_id.peek() != cur_id {
            last_scan_id.set(cur_id);
            selected_issues.write().clear();
            let mut next_map = HashMap::new();
            if let Some(rep) = rep_opt {
                for iss in &rep.issues {
                    if !iss.affected_items.is_empty() {
                        // Only selectable items checked by default; Low-confidence items stay UNCHECKED!
                        let ids: HashSet<String> = iss
                            .affected_items
                            .iter()
                            .filter(|a| a.selectable)
                            .map(|a| a.id.clone())
                            .collect();
                        next_map.insert(iss.id.clone(), ids);
                    }
                }
            }
            selected_sub_map.set(next_map);
        }
    });

    // Lazy-load active subtab data asynchronously via spawn_blocking / async commands
    use_effect(move || {
        let current = (ctx.health_subtab)();
        match current {
            HealthSubTab::Network if net_rep.peek().is_none() && !*net_loading.peek() => {
                net_loading.set(true);
                net_error.set(None);
                spawn(async move {
                    match crate::get_network_diagnostics().await {
                        Ok(r) => net_rep.set(Some(r)),
                        Err(e) => {
                            net_error.set(Some(e.clone()));
                            ctx.push_toast("error", e);
                        }
                    }
                    net_loading.set(false);
                });
            }
            HealthSubTab::Hardware if hw_rep.peek().is_none() && !*hw_loading.peek() => {
                hw_loading.set(true);
                hw_error.set(None);
                spawn(async move {
                    match crate::scan_hardware_health().await {
                        Ok(r) => hw_rep.set(Some(r)),
                        Err(e) => {
                            hw_error.set(Some(e.clone()));
                            ctx.push_toast("error", e);
                        }
                    }
                    hw_loading.set(false);
                });
            }
            HealthSubTab::Startup if !*startups_loaded.peek() && !*startup_loading.peek() => {
                startup_loading.set(true);
                spawn(async move {
                    match crate::list_startup_items().await {
                        Ok(list) => {
                            startups.set(list);
                            startups_loaded.set(true);
                        }
                        Err(e) => ctx.push_toast("error", e),
                    }
                    startup_loading.set(false);
                });
            }
            HealthSubTab::Security if sec_rep.peek().is_none() && !*sec_loading.peek() => {
                sec_loading.set(true);
                sec_error.set(None);
                spawn(async move {
                    match crate::v2_commands::scan_security_posture_cmd().await {
                        Ok(r) => sec_rep.set(Some(r)),
                        Err(e) => {
                            sec_error.set(Some(e.clone()));
                            ctx.push_toast("error", e);
                        }
                    }
                    sec_loading.set(false);
                });
            }
            HealthSubTab::Monitor if monitor.peek().is_none() && !*mon_loading.peek() => {
                mon_loading.set(true);
                mon_error.set(None);
                spawn(async move {
                    match crate::v2_commands::sample_system_monitor_cmd().await {
                        Ok(m) => monitor.set(Some(m)),
                        Err(e) => {
                            mon_error.set(Some(e.clone()));
                            ctx.push_toast("error", e);
                        }
                    }
                    mon_loading.set(false);
                });
            }
            HealthSubTab::Backups => {
                spawn(async move {
                    if let Ok(list) = tokio::task::spawn_blocking(crate::list_backups).await {
                        backups.set(list);
                    }
                    match crate::list_system_restore_points().await {
                        Ok(pts) => restore_pts.set(pts),
                        Err(e) => ctx.push_toast("error", e),
                    }
                });
            }
            HealthSubTab::Debug => {
                spawn(async move {
                    if let Ok((logs, snap)) = tokio::task::spawn_blocking(|| {
                        (crate::list_action_logs(), crate::get_debug_snapshot())
                    })
                    .await
                    {
                        action_logs.set(logs);
                        debug_snap.set(Some(snap));
                    }
                });
            }
            _ => {}
        }
    });

    let mut request_tool_confirm = move |tool_id: &'static str, title_en: &'static str, title_fa: &'static str, desc_en: &'static str, desc_fa: &'static str, requires_admin: bool| {
        if *ctx.is_executing.peek() {
            return;
        }
        ctx.fix_confirm.set(Some(FixConfirmRequest {
            request_id: Uuid::new_v4().to_string(),
            kind: FixConfirmKind::StandaloneTool {
                tool_name: tool_id.to_string(),
            },
            title_en: title_en.to_string(),
            title_fa: title_fa.to_string(),
            subtitle_en: desc_en.to_string(),
            subtitle_fa: desc_fa.to_string(),
            items: vec![FixConfirmItemSummary {
                id: tool_id.to_string(),
                title_en: title_en.to_string(),
                title_fa: title_fa.to_string(),
                category_label_en: "Core Repair".to_string(),
                category_label_fa: "ترمیم هسته".to_string(),
                risk_level: RiskLevel::Moderate,
                reclaimable_bytes: 0,
                requires_admin,
            }],
            total_reclaimable_bytes: 0,
            show_restore_point_toggle: requires_admin,
            default_restore_point: false,
            show_registry_backup_toggle: false,
            default_registry_backup: false,
            requires_admin,
        }));
    };

    let mut open_fix_selected_modal = move |scope_cat: Option<IssueCategory>| {
        if *ctx.is_executing.peek() {
            return;
        }
        let cur_lang = *ctx.lang.peek();
        let chosen_ids = selected_issues.peek().clone();
        let sub_map = selected_sub_map.peek().clone();
        let Some(rep) = ctx.scan_report.peek().clone() else {
            return;
        };

        let mut selections: Vec<(String, Option<Vec<String>>)> = Vec::new();
        let mut summaries: Vec<FixConfirmItemSummary> = Vec::new();
        let mut total_bytes = 0u64;
        let mut has_registry = false;
        let mut has_sensitive = false;
        let mut requires_admin = false;

        for iss in rep.issues.iter().filter(|i| {
            chosen_ids.contains(&i.id)
                && i.auto_fixable
                && i.status != "fixed"
                && scope_cat.as_ref().map(|c| c == &i.category).unwrap_or(true)
        }) {
            let (sel_items, item_bytes) = if !supports_sub_item_selection(iss) {
                (None, iss.reclaimable_bytes)
            } else {
                let checked_set = sub_map.get(&iss.id);
                let chosen: Vec<&AffectedItem> = iss
                    .affected_items
                    .iter()
                    .filter(|a| {
                        checked_set
                            .map(|s| s.contains(&a.id))
                            .unwrap_or(a.selectable)
                    })
                    .collect();
                if chosen.is_empty() {
                    continue;
                }
                let ids: Vec<String> = chosen.iter().map(|a| a.id.clone()).collect();
                let sum_sz: u64 = chosen.iter().filter_map(|a| a.size_bytes).sum();
                (Some(ids), if sum_sz > 0 { sum_sz } else { iss.reclaimable_bytes })
            };

            if iss.category == IssueCategory::Registry {
                has_registry = true;
            }
            if iss.category == IssueCategory::Registry
                || iss.category == IssueCategory::CoreHealth
                || iss.risk_level != RiskLevel::Safe
            {
                has_sensitive = true;
            }
            if iss.requires_admin {
                requires_admin = true;
            }
            total_bytes = total_bytes.saturating_add(item_bytes);
            selections.push((iss.id.clone(), sel_items));
            summaries.push(FixConfirmItemSummary {
                id: iss.id.clone(),
                title_en: iss.title_en.clone(),
                title_fa: iss.title_fa.clone(),
                category_label_en: localize_category(&iss.category, Lang::En).to_string(),
                category_label_fa: localize_category(&iss.category, Lang::Fa).to_string(),
                risk_level: iss.risk_level.clone(),
                reclaimable_bytes: item_bytes,
                requires_admin: iss.requires_admin,
            });
        }

        if selections.is_empty() {
            ctx.push_toast(
                "info",
                cur_lang.t(
                    "No items are checked inside the selected card(s). Expand the card to tick the folders you want to move to Recycle Bin.",
                    "هیچ زیرموردی داخل کارت انتخاب‌شده تیک نخورده است. کارت را باز کنید و پوشه‌های مورد نظر را برای انتقال به سطل بازیافت تیک بزنید.",
                ),
            );
            return;
        }

        ctx.fix_confirm.set(Some(FixConfirmRequest {
            request_id: Uuid::new_v4().to_string(),
            kind: FixConfirmKind::SelectedIssues { selections },
            title_en: "Confirm Diagnostic Repair & Cleanup".to_string(),
            title_fa: "تایید ترمیم و پاک‌سازی انتخاب‌شده".to_string(),
            subtitle_en: "Review every selected issue and choose safety backup options before applying.".to_string(),
            subtitle_fa: "پیش از اعمال تغییرات، موارد انتخاب‌شده و گزینه‌های بکاپ ایمنی را بررسی کنید.".to_string(),
            items: summaries,
            total_reclaimable_bytes: total_bytes,
            show_restore_point_toggle: true,
            default_restore_point: has_sensitive && elevated,
            show_registry_backup_toggle: has_registry,
            default_registry_backup: true,
            requires_admin,
        }));
    };

    let report = ctx.scan_report.read().clone();
    let is_exec = (ctx.is_executing)();
    let is_scan = (ctx.is_scanning)();
    let deep_dism = (ctx.deep_dism)();

    let reg_count = report
        .as_ref()
        .map(|r| {
            r.issues
                .iter()
                .filter(|i| i.category == IssueCategory::Registry && i.status != "fixed")
                .count()
        })
        .unwrap_or(0);
    let left_count = report
        .as_ref()
        .map(|r| {
            r.issues
                .iter()
                .filter(|i| i.category == IssueCategory::DeletedLeftovers && i.status != "fixed")
                .count()
        })
        .unwrap_or(0);

    let tabs: [(HealthSubTab, &str, &str, Option<usize>); 10] = [
        (HealthSubTab::Hub, "Core & Fixes", "هسته و ترمیم", None),
        (HealthSubTab::Registry, "Registry Repair", "ترمیم رجیستری", (reg_count > 0).then_some(reg_count)),
        (HealthSubTab::Leftovers, "Leftovers & Slimming", "باقی‌مانده و سبک‌سازی", (left_count > 0).then_some(left_count)),
        (HealthSubTab::Network, "Network Doctor", "عیب‌یاب شبکه", None),
        (HealthSubTab::Hardware, "Hardware SMART", "سلامت سخت‌افزار", None),
        (HealthSubTab::Startup, "Startup Manager", "مدیریت استارتاپ", None),
        (HealthSubTab::Security, "Security & OSV", "امنیت و OSV", None),
        (HealthSubTab::Monitor, "Live Monitor", "مانیتور زنده", None),
        (HealthSubTab::Backups, "Backups & Restore", "بکاپ و بازیابی", None),
        (HealthSubTab::Debug, "Logs & Debug", "لاگ و دیباگ", None),
    ];

    let on_toggle_issue = move |id: String| {
        let mut set = selected_issues.write();
        if set.contains(&id) {
            set.remove(&id);
        } else {
            set.insert(id);
        }
    };

    let on_toggle_sub_item = move |(issue_id, item_id): (String, String)| {
        let mut map = selected_sub_map.write();
        let entry = map.entry(issue_id.clone()).or_default();
        if entry.contains(&item_id) {
            entry.remove(&item_id);
        } else {
            entry.insert(item_id);
            selected_issues.write().insert(issue_id);
        }
    };

    let on_set_all_sub_items = move |(issue_id, mode): (String, u8)| {
        // mode: 0 = none, 1 = safe only (`a.selectable`), 2 = all (incl. manual Low opt-in)
        let ids: HashSet<String> = if mode == 0 {
            HashSet::new()
        } else {
            ctx.scan_report
                .peek()
                .as_ref()
                .and_then(|r| r.issues.iter().find(|i| i.id == issue_id))
                .map(|iss| {
                    iss.affected_items
                        .iter()
                        .filter(|a| mode == 2 || a.selectable)
                        .map(|a| a.id.clone())
                        .collect()
                })
                .unwrap_or_default()
        };
        let has_any = !ids.is_empty();
        selected_sub_map.write().insert(issue_id.clone(), ids);
        if has_any {
            selected_issues.write().insert(issue_id);
        }
    };

    rsx! {
        div { class: "wm-container",
            // Sub-tab bar
            div { class: "wm-pill-tabs", role: "tablist",
                for (t, en, fa, badge) in tabs {
                    button {
                        key: "{en}",
                        class: if sub == t { "wm-pill-tab active" } else { "wm-pill-tab" },
                        role: "tab",
                        aria_selected: if sub == t { "true" } else { "false" },
                        onclick: move |_| ctx.health_subtab.set(t),
                        span { "{lang.t(en, fa)}" }
                        if let Some(n) = badge {
                            span { class: "wm-badge wm-badge-neutral", style: "padding: 0 6px; font-size: 10.5px;", "{n}" }
                        }
                    }
                }
            }

            match sub {
                HealthSubTab::Hub | HealthSubTab::Registry | HealthSubTab::Leftovers => {
                    let fixed_cat = match sub {
                        HealthSubTab::Registry => Some(IssueCategory::Registry),
                        HealthSubTab::Leftovers => Some(IssueCategory::DeletedLeftovers),
                        _ => None,
                    };
                    let q_low = issue_search().trim().to_lowercase();
                    let filtered_issues: Vec<DiagnosticIssue> = report
                        .as_ref()
                        .map(|r| {
                            r.issues
                                .iter()
                                .filter(|i| {
                                    if let Some(ref fc) = fixed_cat {
                                        if &i.category != fc {
                                            return false;
                                        }
                                    } else {
                                        let cf = cat_filter();
                                        let matches_cat = match cf.as_str() {
                                            "core" => i.category == IssueCategory::CoreHealth,
                                            "registry" => i.category == IssueCategory::Registry,
                                            "temp" => i.category == IssueCategory::TempFiles,
                                            "leftovers" => i.category == IssueCategory::DeletedLeftovers,
                                            "dev" => i.category == IssueCategory::DevCaches,
                                            _ => true,
                                        };
                                        if !matches_cat {
                                            return false;
                                        }
                                    }
                                    if q_low.is_empty() {
                                        return true;
                                    }
                                    i.title_en.to_lowercase().contains(&q_low)
                                        || i.title_fa.to_lowercase().contains(&q_low)
                                        || i.summary_en.to_lowercase().contains(&q_low)
                                        || i.summary_fa.to_lowercase().contains(&q_low)
                                        || i.affected_items.iter().any(|a| {
                                            a.label.to_lowercase().contains(&q_low)
                                                || a.path_or_key.to_lowercase().contains(&q_low)
                                        })
                                })
                                .cloned()
                                .collect()
                        })
                        .unwrap_or_default();

                    let selected_in_view = filtered_issues
                        .iter()
                        .filter(|i| selected_issues().contains(&i.id) && i.auto_fixable && i.status != "fixed")
                        .count();

                    rsx! {
                        if sub == HealthSubTab::Hub {
                            // Official Core Repair Tools
                            div { class: "wm-card-pad wm-stack",
                                div { class: "wm-between wm-wrap",
                                    div {
                                        h2 { class: "wm-h2", "{lang.t(\"Official Windows Core Repair Tools\", \"ابزارهای رسمی ترمیم هسته ویندوز\")}" }
                                        div { class: "wm-xs", "{lang.t(\"Every repair action asks for confirmation first and supports Restore Points.\", \"هر ابزار پیش از اجرا تایید می‌گیرد و از نقطه بازیابی پشتیبانی می‌کند.\")}" }
                                    }
                                    div { class: "wm-row-sm wm-wrap",
                                        label { class: "wm-row-sm wm-xs", style: "cursor: pointer;",
                                            input {
                                                r#type: "checkbox",
                                                class: "wm-checkbox",
                                                checked: deep_dism,
                                                onchange: move |e| ctx.deep_dism.set(e.checked()),
                                            }
                                            span { "{lang.t(\"Deep DISM (/ScanHealth)\", \"بررسی عمیق DISM (/ScanHealth)\")}" }
                                        }
                                        button {
                                            class: "wm-btn wm-btn-xs",
                                            onclick: move |_| {
                                                let cur_lang = *ctx.lang.peek();
                                                spawn(async move {
                                                    if let Ok(ts) = tokio::task::spawn_blocking(crate::set_eventlog_baseline).await {
                                                        let msg = if cur_lang.is_fa() {
                                                            format!("نقطه مبنای Event Log روی {} تنظیم شد.", short_timestamp(&ts))
                                                        } else {
                                                            format!("Event Log baseline set to {}.", short_timestamp(&ts))
                                                        };
                                                        ctx.push_toast("info", msg);
                                                    }
                                                });
                                            },
                                            "{lang.t(\"Set Event Baseline\", \"ثبت مبنای لاگ\")}"
                                        }
                                        button {
                                            class: "wm-btn wm-btn-ghost wm-btn-xs",
                                            onclick: move |_| {
                                                let cur_lang = *ctx.lang.peek();
                                                spawn(async move {
                                                    let _ = tokio::task::spawn_blocking(crate::reset_eventlog_baseline).await;
                                                    ctx.push_toast("info", cur_lang.t("Event Log baseline cleared.", "مبنای Event Log پاک شد."));
                                                });
                                            },
                                            "{lang.t(\"Reset Baseline\", \"حذف مبنا\")}"
                                        }
                                        button {
                                            class: "wm-btn wm-btn-sm",
                                            disabled: is_exec || is_scan,
                                            onclick: move |_| on_safe_clean.call(()),
                                            Icon { kind: IconKind::Sparkles, size: 13 }
                                            span { "{lang.t(\"1-Click Safe Clean\", \"پاک‌سازی ایمن ۱-کلیکی\")}" }
                                        }
                                        button {
                                            class: "wm-btn wm-btn-primary wm-btn-sm",
                                            disabled: is_scan || is_exec,
                                            onclick: move |_| on_scan_all.call(()),
                                            Icon { kind: IconKind::Refresh, size: 13, class: if is_scan { "wm-spin" } else { "" } }
                                            span { "{lang.t(\"Run Diagnostic Scan\", \"اسکن کامل عیب‌یابی\")}" }
                                        }
                                    }
                                }

                                div { class: "wm-grid-3",
                                    for (tool_id, title_en, title_fa, desc_en, desc_fa, req_admin) in [
                                        ("sfc_scannow", "SFC /scannow", "ترمیم فایل‌های سیستمی (SFC)", "Verify & repair protected Windows files", "بررسی و جایگزینی فایل‌های خراب ویندوز", true),
                                        ("dism_restore", "DISM /RestoreHealth", "ترمیم تصویر ویندوز (DISM)", "Repair Windows Component Store image", "تعمیر مخزن Component Store ویندوز", true),
                                        ("reset_wu", "Reset Windows Update", "ریست Windows Update", "Clear stuck update cache & restart services", "پاکسازی کش گیرکرده آپدیت ویندوز", true),
                                        ("disk_cleanup", "Windows Disk Cleanup", "ابزار Disk Cleanup", "Launch cleanmgr.exe for System Drive", "اجرای مستقیم cleanmgr.exe برای درایو سیستم", false),
                                        ("archive_clear_eventlogs", "Archive & Clear Event Logs", "آرشیو و پاکسازی Event Log", "Export .evtx backup first, then clear old logs", "بکاپ .evtx و پاکسازی لاگ‌های قدیمی", true),
                                    ] {
                                        div { key: "{tool_id}", class: "wm-subcard wm-stack-sm",
                                            div { class: "wm-between",
                                                span { style: "font-weight: 600; font-size: 13px;", "{lang.t(title_en, title_fa)}" }
                                                if req_admin {
                                                    span { class: "wm-badge wm-badge-quit", "{lang.t(\"Admin\", \"مدیر\")}" }
                                                }
                                            }
                                            div { class: "wm-xs wm-grow", "{lang.t(desc_en, desc_fa)}" }
                                            button {
                                                class: "wm-btn wm-btn-xs",
                                                style: "align-self: flex-start;",
                                                disabled: is_exec,
                                                onclick: move |_| request_tool_confirm(tool_id, title_en, title_fa, desc_en, desc_fa, req_admin),
                                                "{lang.t(\"Run\", \"اجرا\")}"
                                            }
                                        }
                                    }
                                }
                            }
                        } else if sub == HealthSubTab::Registry {
                            div { class: "wm-card-pad wm-between wm-wrap",
                                div {
                                    h2 { class: "wm-h2", "{lang.t(\"Safe Windows Registry Repair\", \"ترمیم ایمن رجیستری ویندوز\")}" }
                                    div { class: "wm-xs",
                                        "{lang.t(\"Scans broken Uninstallers, Run/StartupApproved, File Associations, Firewall rules, COM/ShellEx, Fonts & Services with mandatory .reg backups.\", \"بررسی کلیدهای معیوب Uninstall، استارتاپ، File Associations، فایروال، COM/ShellEx و فونت‌ها با بکاپ اجباری .reg.\")}"
                                    }
                                }
                                button {
                                    class: "wm-btn wm-btn-primary wm-btn-sm",
                                    disabled: is_scan || is_exec,
                                    onclick: move |_| trigger_category_scan(ctx, vec![IssueCategory::Registry]),
                                    Icon { kind: IconKind::Refresh, size: 13, class: if is_scan { "wm-spin" } else { "" } }
                                    span { "{lang.t(\"Scan Registry\", \"اسکن رجیستری\")}" }
                                }
                            }
                        } else {
                            div { class: "wm-card-pad wm-between wm-wrap",
                                div {
                                    h2 { class: "wm-h2", "{lang.t(\"Uninstalled-App Leftovers & System Slimming\", \"باقی‌مانده برنامه‌های حذف‌شده و سبک‌سازی سیستم\")}" }
                                    div { class: "wm-xs",
                                        "{lang.t(\"Positive-evidence orphan detection routed through Recycle Bin + Put Back Ledger. Low-confidence items are unchecked by default.\", \"تشخیص مبتنی بر شواهد با انتقال به سطل بازیافت و قابلیت Put Back. موارد با اطمینان پایین به‌صورت پیش‌فرض انتخاب نمی‌شوند.\")}"
                                    }
                                }
                                div { class: "wm-row-sm",
                                    button {
                                        class: "wm-btn wm-btn-sm",
                                        disabled: is_scan || is_exec,
                                        onclick: move |_| trigger_category_scan(ctx, vec![IssueCategory::CoreHealth]),
                                        "{lang.t(\"Scan Slimming\", \"اسکن سبک‌سازی\")}"
                                    }
                                    button {
                                        class: "wm-btn wm-btn-primary wm-btn-sm",
                                        disabled: is_scan || is_exec,
                                        onclick: move |_| trigger_category_scan(ctx, vec![IssueCategory::DeletedLeftovers]),
                                        Icon { kind: IconKind::Refresh, size: 13, class: if is_scan { "wm-spin" } else { "" } }
                                        span { "{lang.t(\"Scan Leftovers\", \"اسکن باقی‌مانده‌ها\")}" }
                                    }
                                }
                            }
                        }

                        // Findings Toolbar + Expandable IssueCards
                        if let Some(ref rep) = report {
                            div { class: "wm-card-pad wm-stack",
                                div { class: "wm-between wm-wrap",
                                    div { class: "wm-row-sm wm-wrap",
                                        h2 { class: "wm-h2",
                                            "{lang.t(\"Findings\", \"موارد شناسایی‌شده\")} ({filtered_issues.len()})"
                                        }
                                        span { class: "wm-badge wm-badge-safe",
                                            "{lang.t(\"Health Score\", \"امتیاز سلامت\")}: {rep.health_score}/100"
                                        }
                                    }

                                    div { class: "wm-row-sm wm-wrap",
                                        {
                                            let vis_for_safe = filtered_issues.clone();
                                            let vis_for_all = filtered_issues.clone();
                                            let scope_for_fix = fixed_cat.clone();
                                            rsx! {
                                                button {
                                                    class: "wm-btn wm-btn-xs",
                                                    onclick: move |_| {
                                                        let mut set = selected_issues.write();
                                                        for i in &vis_for_safe {
                                                            if i.auto_fixable
                                                                && i.risk_level == RiskLevel::Safe
                                                                && i.status != "fixed"
                                                                && (!supports_sub_item_selection(i) || i.affected_items.iter().any(|a| a.selectable))
                                                            {
                                                                set.insert(i.id.clone());
                                                            }
                                                        }
                                                    },
                                                    "{lang.t(\"Select Safe\", \"انتخاب ایمن‌ها\")}"
                                                }
                                                button {
                                                    class: "wm-btn wm-btn-ghost wm-btn-xs",
                                                    onclick: move |_| {
                                                        let mut set = selected_issues.write();
                                                        for i in &vis_for_all {
                                                            if i.auto_fixable && i.status != "fixed" {
                                                                set.insert(i.id.clone());
                                                            }
                                                        }
                                                    },
                                                    "{lang.t(\"Select All\", \"انتخاب همه\")}"
                                                }
                                                button {
                                                    class: "wm-btn wm-btn-ghost wm-btn-xs",
                                                    onclick: move |_| selected_issues.write().clear(),
                                                    "{lang.t(\"Clear\", \"لغو\")}"
                                                }
                                                button {
                                                    class: "wm-btn wm-btn-primary wm-btn-xs",
                                                    disabled: selected_in_view == 0 || is_exec,
                                                    onclick: move |_| open_fix_selected_modal(scope_for_fix.clone()),
                                                    "{lang.t(\"Fix Selected\", \"رفع موارد انتخاب‌شده\")} ({selected_in_view})"
                                                }
                                            }
                                        }
                                    }
                                }

                                // Search & Category Filter Row
                                div { class: "wm-row wm-wrap",
                                    div { class: "wm-row-sm wm-grow",
                                        Icon { kind: IconKind::Search, size: 14 }
                                        input {
                                            class: "wm-input wm-grow",
                                            placeholder: "{lang.t(\"Filter findings, paths, or registry keys...\", \"جست‌وجو در یافته‌ها، مسیرها یا کلیدهای رجیستری...\")}",
                                            value: "{issue_search()}",
                                            oninput: move |e| issue_search.set(e.value()),
                                            onkeydown: move |e| {
                                                if e.code() != Code::Escape {
                                                    e.stop_propagation();
                                                }
                                            },
                                        }
                                    }
                                    if fixed_cat.is_none() {
                                        div { class: "wm-pill-tabs",
                                            for (k, en, fa) in [
                                                ("all", "All", "همه"),
                                                ("core", "Core", "هسته"),
                                                ("registry", "Registry", "رجیستری"),
                                                ("leftovers", "Leftovers", "باقی‌مانده‌ها"),
                                                ("temp", "Temp", "تمپ"),
                                                ("dev", "Dev", "توسعه"),
                                            ] {
                                                button {
                                                    key: "{k}",
                                                    class: if cat_filter() == k { "wm-pill-tab active" } else { "wm-pill-tab" },
                                                    style: "height: 27px; font-size: 11.5px;",
                                                    onclick: move |_| cat_filter.set(k.to_string()),
                                                    "{lang.t(en, fa)}"
                                                }
                                            }
                                        }
                                    }
                                }

                                if filtered_issues.is_empty() {
                                    div { class: "wm-empty",
                                        "{lang.t(\"No findings match this view. Run a scan above to inspect your system.\", \"موردی برای این بخش یافت نشد. برای بررسی، اسکن را اجرا کنید.\")}"
                                    }
                                } else {
                                    div { class: "wm-stack-sm",
                                        for iss in filtered_issues {
                                            {
                                                let checked = selected_issues().contains(&iss.id);
                                                let sub_ids = selected_sub_map
                                                    .read()
                                                    .get(&iss.id)
                                                    .cloned()
                                                    .unwrap_or_default();
                                                rsx! {
                                                    IssueCardRow {
                                                        key: "{iss.id}",
                                                        issue: IssueProp(iss),
                                                        checked,
                                                        selected_sub_ids: sub_ids,
                                                        elevated,
                                                        on_toggle_issue,
                                                        on_toggle_sub_item,
                                                        on_set_all_sub_items,
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        } else {
                            div { class: "wm-empty",
                                "{lang.t(\"Run a diagnostic scan (or category scan above) to inspect Windows Core, Registry, Temp, and Leftovers.\", \"برای بررسی هسته، رجیستری، فایل‌های تمپ و باقی‌مانده‌ها، اسکن را اجرا کنید.\")}"
                            }
                        }
                    }
                }
                HealthSubTab::Network => rsx! {
                    div { class: "wm-card-pad wm-stack",
                        div { class: "wm-between wm-wrap",
                            div {
                                h2 { class: "wm-h2", "{lang.t(\"Network & Proxy Doctor\", \"عیب‌یاب شبکه و پروکسی\")}" }
                                div { class: "wm-xs", "{lang.t(\"Detects orphaned VPN proxy settings & provides confirmed resets for Proxy, DNS, Winsock & TCP/IP.\", \"تشخیص پروکسی باقی‌مانده VPN و ریست ایمن Proxy، DNS، Winsock و TCP/IP.\")}" }
                            }
                            button {
                                class: "wm-btn wm-btn-primary wm-btn-sm",
                                disabled: net_loading(),
                                onclick: move |_| {
                                    net_loading.set(true);
                                    net_error.set(None);
                                    spawn(async move {
                                        match crate::get_network_diagnostics().await {
                                            Ok(r) => net_rep.set(Some(r)),
                                            Err(e) => {
                                                net_error.set(Some(e.clone()));
                                                ctx.push_toast("error", e);
                                            }
                                        }
                                        net_loading.set(false);
                                    });
                                },
                                Icon { kind: IconKind::Refresh, size: 13, class: if net_loading() { "wm-spin" } else { "" } }
                                span { "{lang.t(\"Check Network\", \"بررسی شبکه\")}" }
                            }
                        }

                        if let Some(err) = net_error.read().clone() {
                            div { class: "wm-banner wm-banner-danger",
                                Icon { kind: IconKind::AlertTriangle, size: 15 }
                                span { "{err}" }
                            }
                        } else if let Some(nr) = net_rep.read().clone() {
                            if nr.proxy.vpn_orphan_suspected {
                                div { class: "wm-banner wm-banner-hazard wm-between wm-wrap",
                                    div { class: "wm-row-sm wm-grow",
                                        Icon { kind: IconKind::AlertTriangle, size: 16 }
                                        span {
                                            {lang.t(
                                                nr.proxy.suspect_reason_en.as_deref().unwrap_or("Orphaned VPN proxy settings detected."),
                                                nr.proxy.suspect_reason_fa.as_deref().unwrap_or("تنظیمات پروکسی باقی‌مانده VPN شناسایی شد."),
                                            )}
                                        }
                                    }
                                    span { class: if nr.vpn_process_active { "wm-badge wm-badge-safe" } else { "wm-badge wm-badge-neutral" },
                                        if nr.vpn_process_active {
                                            "{lang.t(\"VPN Active\", \"VPN فعال\")}"
                                        } else {
                                            "{lang.t(\"No VPN Running\", \"VPN غیرفعال\")}"
                                        }
                                    }
                                }
                            } else {
                                div { class: "wm-banner wm-banner-safe wm-between wm-wrap",
                                    div { class: "wm-row-sm",
                                        Icon { kind: IconKind::CheckCircle, size: 16 }
                                        span { "{lang.t(\"Windows proxy configuration looks clean (direct connection).\", \"تنظیمات پروکسی ویندوز در وضعیت سالم و مستقیم است.\")}" }
                                    }
                                    span { class: if nr.vpn_process_active { "wm-badge wm-badge-safe" } else { "wm-badge wm-badge-neutral" },
                                        if nr.vpn_process_active {
                                            "{lang.t(\"VPN Active\", \"VPN فعال\")}"
                                        } else {
                                            "{lang.t(\"No VPN Running\", \"VPN غیرفعال\")}"
                                        }
                                    }
                                }
                            }

                            div { class: "wm-grid-2",
                                div { class: "wm-subcard wm-stack-sm",
                                    div { class: "wm-label", "{lang.t(\"Proxy Configuration (WinINET & WinHTTP)\", \"تنظیمات پروکسی (WinINET و WinHTTP)\")}" }
                                    div { class: "wm-between wm-xs",
                                        span { "{lang.t(\"WinINET Proxy\", \"پروکسی WinINET\")}" }
                                        span { class: if nr.proxy.wininet_enabled { "wm-badge wm-badge-check" } else { "wm-badge wm-badge-safe" },
                                            if nr.proxy.wininet_enabled { "{lang.t(\"Enabled\", \"فعال\")}" } else { "{lang.t(\"Disabled\", \"غیرفعال\")}" }
                                        }
                                    }
                                    div { class: "wm-xs wm-mono ltr-block",
                                        "{lang.t(\"Server\", \"سرور\")}: {nr.proxy.wininet_server.as_deref().unwrap_or(\"—\")}"
                                    }
                                    div { class: "wm-xs wm-mono wm-truncate ltr-block",
                                        "PAC: {nr.proxy.wininet_auto_config_url.as_deref().unwrap_or(\"—\")}"
                                    }
                                    div { class: "wm-xs wm-mono ltr-block",
                                        "WinHTTP: {nr.proxy.winhttp_proxy.as_deref().unwrap_or(lang.t(\"Direct\", \"مستقیم\"))}"
                                    }
                                }

                                div { class: "wm-subcard wm-stack-sm",
                                    div { class: "wm-label", "{lang.t(\"DNS & Active Adapters\", \"DNS و کارت‌های شبکه فعال\")}" }
                                    div { class: "wm-xs wm-mono ltr-block",
                                        if nr.dns_servers.is_empty() {
                                            "DNS: —"
                                        } else {
                                            "DNS: {nr.dns_servers.join(\", \")}"
                                        }
                                    }
                                    if !nr.active_adapters.is_empty() {
                                        div { class: "wm-stack-sm", style: "gap: 3px;",
                                            for ad in nr.active_adapters.iter() {
                                                div { key: "{ad}", class: "wm-xs wm-mono wm-truncate ltr-block", "{ad}" }
                                            }
                                        }
                                    }
                                }
                            }

                            div { class: "wm-grid-4",
                                for (comp, en, fa, req_admin) in [
                                    ("proxy", "Reset Proxy", "ریست پروکسی", false),
                                    ("dns", "Flush DNS", "پاکسازی کش DNS", false),
                                    ("winsock", "Reset Winsock", "ریست Winsock", true),
                                    ("tcpip", "Reset TCP/IP", "ریست TCP/IP", true),
                                ] {
                                    button {
                                        key: "{comp}",
                                        class: "wm-btn wm-btn-sm",
                                        disabled: is_exec,
                                        onclick: move |_| {
                                            ctx.fix_confirm.set(Some(FixConfirmRequest {
                                                request_id: Uuid::new_v4().to_string(),
                                                kind: FixConfirmKind::NetworkReset {
                                                    component: comp.to_string(),
                                                },
                                                title_en: en.to_string(),
                                                title_fa: fa.to_string(),
                                                subtitle_en: "Resets this Windows network component. Winsock/TCP-IP resets may briefly drop active connections or require a reboot.".to_string(),
                                                subtitle_fa: "این بخش از شبکه ویندوز را ریست می‌کند. ریست Winsock و TCP/IP ممکن است اتصال فعلی را موقتاً قطع کند یا نیاز به ریستارت داشته باشد.".to_string(),
                                                items: vec![FixConfirmItemSummary {
                                                    id: comp.to_string(),
                                                    title_en: en.to_string(),
                                                    title_fa: fa.to_string(),
                                                    category_label_en: "Network Doctor".to_string(),
                                                    category_label_fa: "عیب‌یاب شبکه".to_string(),
                                                    risk_level: if req_admin { RiskLevel::Moderate } else { RiskLevel::Safe },
                                                    reclaimable_bytes: 0,
                                                    requires_admin: req_admin,
                                                }],
                                                total_reclaimable_bytes: 0,
                                                show_restore_point_toggle: false,
                                                default_restore_point: false,
                                                show_registry_backup_toggle: false,
                                                default_registry_backup: false,
                                                requires_admin: req_admin,
                                            }));
                                        },
                                        Icon { kind: IconKind::Wifi, size: 13 }
                                        span { "{lang.t(en, fa)}" }
                                        if req_admin {
                                            span { class: "wm-badge wm-badge-quit", "{lang.t(\"Admin\", \"مدیر\")}" }
                                        }
                                    }
                                }
                            }
                        } else {
                            div { class: "wm-empty", "{lang.t(\"Inspecting Windows network & proxy configuration...\", \"در حال بررسی وضعیت شبکه و پروکسی ویندوز...\")}" }
                        }
                    }
                },
                HealthSubTab::Hardware => rsx! {
                    div { class: "wm-card-pad wm-stack",
                        div { class: "wm-between",
                            div {
                                h2 { class: "wm-h2", "{lang.t(\"Disk Health (Native Rust WMI SMART) & Device Manager\", \"سلامت دیسک (WMI بومی Rust) و خطاهای Device Manager\")}" }
                                div { class: "wm-xs", "{lang.t(\"100% native Rust WMI + Win32 CfgMgr32 — zero PowerShell.\", \"۱۰۰٪ بومی با WMI و Win32 CfgMgr32 — بدون PowerShell.\")}" }
                            }
                            button {
                                class: "wm-btn wm-btn-primary wm-btn-sm",
                                disabled: hw_loading(),
                                onclick: move |_| {
                                    hw_loading.set(true);
                                    hw_error.set(None);
                                    spawn(async move {
                                        match crate::scan_hardware_health().await {
                                            Ok(r) => hw_rep.set(Some(r)),
                                            Err(e) => {
                                                hw_error.set(Some(e.clone()));
                                                ctx.push_toast("error", e);
                                            }
                                        }
                                        hw_loading.set(false);
                                    });
                                },
                                Icon { kind: IconKind::Refresh, size: 13, class: if hw_loading() { "wm-spin" } else { "" } }
                                span { "{lang.t(\"Rescan\", \"اسکن مجدد\")}" }
                            }
                        }

                        if let Some(err) = hw_error.read().clone() {
                            div { class: "wm-banner wm-banner-danger",
                                Icon { kind: IconKind::AlertTriangle, size: 15 }
                                span { "{err}" }
                            }
                        } else if let Some(hw) = hw_rep.read().clone() {
                            if !elevated && hw.disks.iter().any(|d| d.telemetry_requires_admin) {
                                div { class: "wm-banner wm-banner-warn wm-between wm-wrap",
                                    div { class: "wm-row-sm",
                                        Icon { kind: IconKind::ShieldAlert, size: 15 }
                                        span { "{lang.t(\"Run as Administrator to read full SMART temperature, wear, and power-on hours.\", \"برای خواندن دمای SMART، میزان استهلاک و ساعات کارکرد دیسک، با دسترسی مدیر اجرا کنید.\")}" }
                                    }
                                    button {
                                        class: "wm-btn wm-btn-xs",
                                        onclick: move |_| trigger_elevate_async(ctx),
                                        "{lang.t(\"Run as Admin\", \"اجرا با دسترسی مدیر\")}"
                                    }
                                }
                            }

                            if let Some(ref batt) = hw.battery {
                                if batt.present {
                                    div { class: "wm-subcard wm-stack-sm",
                                        div { class: "wm-between wm-wrap",
                                            div { class: "wm-row-sm",
                                                Icon { kind: IconKind::Power, size: 15 }
                                                strong { "{lang.t(\"Battery Health\", \"سلامت باتری\")}: {batt.name}" }
                                            }
                                            if let Some(h) = batt.health_percent {
                                                span {
                                                    class: if h >= 80.0 {
                                                        "wm-badge wm-badge-safe ltr-block"
                                                    } else if h >= 60.0 {
                                                        "wm-badge wm-badge-check ltr-block"
                                                    } else {
                                                        "wm-badge wm-badge-danger ltr-block"
                                                    },
                                                    "{h:.1}% {lang.t(\"Health\", \"سلامت\")}"
                                                }
                                            }
                                        }
                                        div { class: "wm-xs", "{lang.t(&batt.status_en, &batt.status_fa)}" }
                                        div { class: "wm-battery-grid wm-xs wm-tabular",
                                            if let Some(ch) = batt.charge_percent {
                                                {
                                                    let pwr = if batt.ac_online { lang.t("AC", "برق") } else { lang.t("Battery", "باتری") };
                                                    let ch_lbl = lang.t("Charge", "شارژ");
                                                    rsx! { span { "{ch_lbl}: {ch}% ({pwr})" } }
                                                }
                                            }
                                            if let Some(d_cap) = batt.design_capacity_mwh {
                                                span { "{lang.t(\"Design\", \"ظرفیت کارخانه\")}: {d_cap} mWh" }
                                            }
                                            if let Some(f_cap) = batt.full_charge_capacity_mwh {
                                                span { "{lang.t(\"Full Charge\", \"ظرفیت فعلی\")}: {f_cap} mWh" }
                                            }
                                            if let Some(w) = batt.wear_percent {
                                                span { "{lang.t(\"Wear\", \"فرسایش\")}: {w:.1}%" }
                                            }
                                            if let Some(cc) = batt.cycle_count {
                                                span { "{lang.t(\"Cycles\", \"چرخه شارژ\")}: {cc}" }
                                            }
                                            if let Some(mins) = batt.estimated_runtime_mins {
                                                span { "{lang.t(\"Remaining\", \"زمان باقی‌مانده\")}: {mins}m" }
                                            }
                                        }
                                    }
                                } else {
                                    div { class: "wm-subcard wm-row-sm wm-xs",
                                        Icon { kind: IconKind::Power, size: 13 }
                                        span { "{lang.t(&batt.status_en, &batt.status_fa)}" }
                                    }
                                }
                            }

                            div { class: "wm-grid-2",
                                for d in hw.disks {
                                    {
                                        let (h_cls, h_lbl) = localize_disk_health(&d.health_status, lang);
                                        rsx! {
                                            div { key: "{d.device_id}-{d.model}", class: "wm-subcard wm-stack-sm",
                                                div { class: "wm-between",
                                                    span { style: "font-weight: 600;", "{d.model}" }
                                                    span { class: "{h_cls}", "{h_lbl}" }
                                                }
                                                div { class: "wm-xs wm-tabular ltr-block",
                                                    "{d.media_type} • {d.bus_type} • {format_bytes(d.size_bytes)} • {d.operational_status}"
                                                }
                                                div { class: "wm-row wm-wrap wm-xs wm-tabular",
                                                    if let Some(t) = d.temperature_c {
                                                        span { "{lang.t(\"Temp\", \"دما\")}: {t}°C" }
                                                    }
                                                    if let Some(w) = d.wear_percent {
                                                        span { "{lang.t(\"Wear\", \"استهلاک\")}: {w}%" }
                                                    }
                                                    if let Some(poh) = d.power_on_hours {
                                                        span { "{lang.t(\"Power-On\", \"ساعات کارکرد\")}: {poh}h" }
                                                    }
                                                    if let Some(re) = d.read_errors {
                                                        span { "{lang.t(\"Read Err\", \"خطای خواندن\")}: {re}" }
                                                    }
                                                    if let Some(we) = d.write_errors {
                                                        span { "{lang.t(\"Write Err\", \"خطای نوشتن\")}: {we}" }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }

                            if hw.device_errors.is_empty() {
                                div { class: "wm-banner wm-banner-safe",
                                    Icon { kind: IconKind::CheckCircle, size: 15 }
                                    span { "{lang.t(\"No devices in Device Manager are reporting errors.\", \"هیچ سخت‌افزاری در Device Manager دارای خطا نیست.\")}" }
                                }
                            } else {
                                div { class: "wm-card wm-list",
                                    for dev in hw.device_errors {
                                        div { key: "{dev.device_id}", class: "wm-list-row",
                                            div { class: "wm-grow wm-stack-sm", style: "gap: 2px;",
                                                div { class: "wm-row-sm wm-wrap",
                                                    span { style: "font-weight: 600;", "{dev.name}" }
                                                    span { class: "wm-badge wm-badge-neutral wm-mono", "{dev.class_name}" }
                                                    span { class: "wm-badge wm-badge-danger wm-mono ltr-block",
                                                        "{lang.t(\"Code\", \"کد خطا\")} {dev.error_code}"
                                                    }
                                                }
                                                div { class: "wm-xs wm-mono wm-truncate ltr-block", "{dev.device_id}" }
                                                div { class: "wm-xs", "{lang.t(&dev.description_en, &dev.description_fa)}" }
                                            }
                                        }
                                    }
                                }
                            }
                        } else {
                            div { class: "wm-empty", "{lang.t(\"Querying SMART disk health & Device Manager...\", \"در حال خواندن سلامت SMART دیسک‌ها و Device Manager...\")}" }
                        }
                    }
                },
                HealthSubTab::Startup => {
                    let all_startups = startups();
                    let enabled_cnt = all_startups.iter().filter(|s| s.enabled).count();
                    let disabled_cnt = all_startups.len().saturating_sub(enabled_cnt);
                    let sq = startup_search().trim().to_lowercase();
                    let sfilt = startup_src_filter();
                    let filtered_startups: Vec<StartupItem> = all_startups
                        .iter()
                        .filter(|item| {
                            if sfilt != "all" && startup_source_key(&item.source) != sfilt {
                                return false;
                            }
                            if sq.is_empty() {
                                return true;
                            }
                            item.name.to_lowercase().contains(&sq)
                                || item.command.to_lowercase().contains(&sq)
                                || item.location.to_lowercase().contains(&sq)
                        })
                        .cloned()
                        .collect();

                    rsx! {
                        div { class: "wm-card-pad wm-stack",
                            div { class: "wm-between wm-wrap",
                                h2 { class: "wm-h2", "{lang.t(\"Startup Toggle Manager\", \"مدیریت برنامه‌های استارتاپ\")}" }
                                button {
                                    class: "wm-btn wm-btn-sm",
                                    disabled: startup_loading(),
                                    onclick: move |_| {
                                        startup_loading.set(true);
                                        spawn(async move {
                                            match crate::list_startup_items().await {
                                                Ok(list) => {
                                                    startups.set(list);
                                                    startups_loaded.set(true);
                                                }
                                                Err(e) => ctx.push_toast("error", e),
                                            }
                                            startup_loading.set(false);
                                        });
                                    },
                                    Icon { kind: IconKind::Refresh, size: 13, class: if startup_loading() { "wm-spin" } else { "" } }
                                    span { "{lang.t(\"Refresh\", \"بروزرسانی\")}" }
                                }
                            }

                            div { class: "wm-grid-3",
                                div { class: "wm-subcard",
                                    div { class: "wm-xs", "{lang.t(\"Total Entries\", \"کل برنامه‌ها\")}" }
                                    div { class: "wm-stat-value", "{all_startups.len()}" }
                                }
                                div { class: "wm-subcard",
                                    div { class: "wm-xs", "{lang.t(\"Enabled\", \"فعال\")}" }
                                    div { class: "wm-stat-value", "{enabled_cnt}" }
                                }
                                div { class: "wm-subcard",
                                    div { class: "wm-xs", "{lang.t(\"Disabled\", \"غیرفعال\")}" }
                                    div { class: "wm-stat-value", "{disabled_cnt}" }
                                }
                            }

                            div { class: "wm-row wm-wrap",
                                div { class: "wm-row-sm wm-grow",
                                    Icon { kind: IconKind::Search, size: 14 }
                                    input {
                                        class: "wm-input wm-grow",
                                        placeholder: "{lang.t(\"Search startup apps, commands, or registry paths...\", \"جست‌وجوی برنامه‌های استارتاپ، دستورات یا مسیرها...\")}",
                                        value: "{startup_search()}",
                                        oninput: move |e| startup_search.set(e.value()),
                                        onkeydown: move |e| {
                                            if e.code() != Code::Escape {
                                                e.stop_propagation();
                                            }
                                        },
                                    }
                                }
                                select {
                                    class: "wm-select",
                                    value: "{startup_src_filter()}",
                                    onchange: move |e| startup_src_filter.set(e.value()),
                                    option { value: "all", "{lang.t(\"All Sources\", \"همه منابع\")}" }
                                    option { value: "hkcu", "{lang.t(\"Registry (Current User)\", \"رجیستری (کاربر فعلی)\")}" }
                                    option { value: "hklm", "{lang.t(\"Registry (All Users)\", \"رجیستری (همه کاربران)\")}" }
                                    option { value: "folder_user", "{lang.t(\"Startup Folder (User)\", \"پوشه استارتاپ (کاربر)\")}" }
                                    option { value: "folder_common", "{lang.t(\"Startup Folder (Common)\", \"پوشه استارتاپ (عمومی)\")}" }
                                    option { value: "task", "{lang.t(\"Task Scheduler\", \"زمان‌بند ویندوز\")}" }
                                }
                            }

                            if startup_loading() && !startups_loaded() {
                                div { class: "wm-empty", "{lang.t(\"Loading Windows startup entries...\", \"در حال خواندن برنامه‌های استارتاپ...\")}" }
                            } else if filtered_startups.is_empty() {
                                div { class: "wm-empty", "{lang.t(\"No startup entries match your filter.\", \"مورد استارتاپی با این فیلتر یافت نشد.\")}" }
                            } else {
                                div { class: "wm-list",
                                    for item in filtered_startups {
                                        {
                                            let id = item.id.clone();
                                            let next_en = !item.enabled;
                                            let src_lbl = localize_startup_source(&item.source, lang);
                                            let admin_blocked = item.requires_admin && !elevated;
                                            let is_tog = startup_toggling().as_deref() == Some(item.id.as_str());
                                            rsx! {
                                                div { key: "{item.id}", class: "wm-list-row", style: "padding-inline: 0;",
                                                    div { class: "wm-grow wm-stack-sm", style: "gap: 2px;",
                                                        div { class: "wm-row-sm wm-wrap",
                                                            span { style: "font-weight: 600;", "{item.name}" }
                                                            span { class: "wm-badge wm-badge-neutral", "{src_lbl}" }
                                                            if !item.target_exists {
                                                                span { class: "wm-badge wm-badge-check",
                                                                    "{lang.t(\"Missing Target\", \"فایل مقصد ناموجود\")}"
                                                                }
                                                            }
                                                            if item.requires_admin {
                                                                span { class: "wm-badge wm-badge-quit", "{lang.t(\"Admin\", \"مدیر\")}" }
                                                            }
                                                        }
                                                        div { class: "wm-xs wm-mono wm-truncate ltr-block", "{item.command}" }
                                                        div { class: "wm-xs wm-mono wm-truncate ltr-block", "{item.location}" }
                                                    }
                                                    if admin_blocked {
                                                        button {
                                                            class: "wm-btn wm-btn-xs",
                                                            onclick: move |_| trigger_elevate_async(ctx),
                                                            Icon { kind: IconKind::ShieldAlert, size: 12 }
                                                            span { "{lang.t(\"Run as Admin\", \"دسترسی مدیر\")}" }
                                                        }
                                                    } else {
                                                        button {
                                                            class: if item.enabled { "wm-switch on" } else { "wm-switch" },
                                                            role: "switch",
                                                            aria_checked: if item.enabled { "true" } else { "false" },
                                                            disabled: is_tog,
                                                            onclick: move |_| {
                                                                let iid = id.clone();
                                                                startup_toggling.set(Some(iid.clone()));
                                                                spawn(async move {
                                                                    match crate::toggle_startup_item(iid, next_en).await {
                                                                        Ok(updated) => {
                                                                            let mut list = startups.write();
                                                                            if let Some(slot) = list.iter_mut().find(|x| x.id == updated.id) {
                                                                                *slot = updated;
                                                                            }
                                                                        }
                                                                        Err(e) => ctx.push_toast("error", e),
                                                                    }
                                                                    startup_toggling.set(None);
                                                                });
                                                            },
                                                            span { class: "wm-switch-knob" }
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                HealthSubTab::Security => rsx! {
                    div { class: "wm-stack",
                        div { class: "wm-card-pad wm-stack",
                            div { class: "wm-between",
                                h2 { class: "wm-h2", "{lang.t(\"Windows Security Posture (Offline Native WMI/Registry)\", \"وضعیت امنیتی ویندوز (آفلاین و بومی)\")}" }
                                button {
                                    class: "wm-btn wm-btn-sm",
                                    disabled: sec_loading(),
                                    onclick: move |_| {
                                        sec_loading.set(true);
                                        sec_error.set(None);
                                        spawn(async move {
                                            match crate::v2_commands::scan_security_posture_cmd().await {
                                                Ok(r) => sec_rep.set(Some(r)),
                                                Err(e) => {
                                                    sec_error.set(Some(e.clone()));
                                                    ctx.push_toast("error", e);
                                                }
                                            }
                                            sec_loading.set(false);
                                        });
                                    },
                                    "{lang.t(\"Refresh\", \"بروزرسانی\")}"
                                }
                            }
                            if let Some(err) = sec_error.read().clone() {
                                div { class: "wm-banner wm-banner-danger", "{err}" }
                            } else if let Some(sr) = sec_rep.read().clone() {
                                div { class: "wm-list",
                                    for ch in sr.checks {
                                        {
                                            let (s_cls, s_lbl) = localize_security_status(&ch.status, lang);
                                            rsx! {
                                                div { key: "{ch.id}", class: "wm-list-row", style: "padding-inline: 0;",
                                                    div { class: "wm-grow",
                                                        div { style: "font-weight: 600;", "{lang.t(&ch.name_en, &ch.name_fa)}" }
                                                        div { class: "wm-xs", "{lang.t(&ch.detail_en, &ch.detail_fa)}" }
                                                    }
                                                    span { class: "{s_cls}", "{s_lbl}" }
                                                }
                                            }
                                        }
                                    }
                                }
                            } else {
                                div { class: "wm-empty", "{lang.t(\"Checking Windows Defender, BitLocker, Firewall & UAC...\", \"در حال بررسی Defender، BitLocker، Firewall و UAC...\")}" }
                            }
                        }

                        div { class: "wm-card-pad wm-stack",
                            div { class: "wm-between wm-wrap",
                                div {
                                    h2 { class: "wm-h2", "{lang.t(\"Opt-In OSV.dev Vulnerability Audit (Pure Rust HTTPS)\", \"بررسی اختیاری آسیب‌پذیری‌ها در OSV.dev\")}" }
                                    div { class: "wm-xs", "{lang.t(\"Only sends npm/cargo/PyPI package names & versions on explicit click via native Rust ureq.\", \"تنها نام و نسخه پکیج‌ها با کلیک شما از طریق ureq خالص Rust بررسی می‌شود.\")}" }
                                }
                                button {
                                    class: "wm-btn wm-btn-primary wm-btn-sm",
                                    disabled: osv_loading(),
                                    onclick: move |_| {
                                        osv_loading.set(true);
                                        spawn(async move {
                                            match crate::v2_commands::run_osv_audit_cmd().await {
                                                Ok(r) => osv_rep.set(Some(r)),
                                                Err(e) => ctx.push_toast("error", e),
                                            }
                                            osv_loading.set(false);
                                        });
                                    },
                                    "{lang.t(\"Run OSV Audit\", \"اجرای بررسی OSV\")}"
                                }
                            }
                            if let Some(o) = osv_rep.read().clone() {
                                div { class: "wm-small",
                                    "{o.scanned_packages} {lang.t(\"packages checked\", \"پکیج بررسی شد\")} • {o.findings.len()} {lang.t(\"advisories\", \"هشدار امنیتی\")}"
                                }
                                for f in o.findings {
                                    div { key: "{f.vuln_id}-{f.package_name}-{f.installed_version}", class: "wm-subcard wm-stack-sm", style: "gap: 3px;",
                                        div { class: "wm-row-sm wm-wrap",
                                            span { class: "wm-badge wm-badge-neutral wm-mono", "{f.ecosystem}" }
                                            span { style: "font-weight: 600;", "{f.package_name} ({f.installed_version}) — {f.vuln_id}" }
                                            if let Some(fix_v) = f.fixed_version.as_deref() {
                                                span { class: "wm-badge wm-badge-safe wm-mono ltr-block",
                                                    "{lang.t(\"Fix\", \"نسخه امن\")}: {fix_v}"
                                                }
                                            }
                                        }
                                        div { class: "wm-xs", "{f.summary}" }
                                    }
                                }
                            }
                        }
                    }
                },
                HealthSubTab::Monitor => rsx! {
                    div { class: "wm-card-pad wm-stack",
                        div { class: "wm-between",
                            h2 { class: "wm-h2", "{lang.t(\"System Resource Snapshot & Culprits\", \"مانیتور منابع سیستم و برنامه‌های پرمصرف\")}" }
                            button {
                                class: "wm-btn wm-btn-primary wm-btn-sm",
                                disabled: mon_loading(),
                                onclick: move |_| {
                                    mon_loading.set(true);
                                    mon_error.set(None);
                                    spawn(async move {
                                        match crate::v2_commands::sample_system_monitor_cmd().await {
                                            Ok(m) => monitor.set(Some(m)),
                                            Err(e) => {
                                                mon_error.set(Some(e.clone()));
                                                ctx.push_toast("error", e);
                                            }
                                        }
                                        mon_loading.set(false);
                                    });
                                },
                                Icon { kind: IconKind::Activity, size: 13 }
                                span { "{lang.t(\"Sample Now\", \"نمونه‌گیری زنده\")}" }
                            }
                        }
                        if let Some(err) = mon_error.read().clone() {
                            div { class: "wm-banner wm-banner-danger", "{err}" }
                        } else if let Some(m) = monitor.read().clone() {
                            div { class: "wm-grid-3",
                                div { class: "wm-subcard",
                                    div { class: "wm-xs", "{lang.t(\"CPU Usage\", \"پردازنده (CPU)\")}" }
                                    div { class: "wm-stat-value ltr-block", "{m.cpu_percent:.1}%" }
                                }
                                div { class: "wm-subcard",
                                    div { class: "wm-xs", "{lang.t(\"Memory (RAM)\", \"حافظه رم (RAM)\")}" }
                                    div { class: "wm-stat-value ltr-block", "{format_bytes(m.ram_used_bytes)}" }
                                    div { class: "wm-xs ltr-block", "/ {format_bytes(m.ram_total_bytes)}" }
                                }
                                div { class: "wm-subcard",
                                    div { class: "wm-xs", "{lang.t(\"Network RX / TX\", \"ترافیک شبکه\")}" }
                                    div { class: "wm-small wm-tabular ltr-block", "{format_bytes(m.net_rx_bps)}/s / {format_bytes(m.net_tx_bps)}/s" }
                                }
                            }
                            div { class: "wm-list",
                                for g in m.app_groups.iter().take(15) {
                                    div { key: "{g.app_name}", class: "wm-list-row", style: "padding-inline: 0;",
                                        div { class: "wm-grow wm-row-sm",
                                            span { style: "font-weight: 600;", "{g.app_name}" }
                                            span { class: "wm-badge wm-badge-neutral", "{g.process_count}" }
                                            if g.is_culprit {
                                                span { class: "wm-badge wm-badge-hazard", "{lang.t(\"Heavy\", \"پرمصرف\")}" }
                                            }
                                        }
                                        span { class: "wm-xs wm-tabular ltr-block", "CPU {g.cpu_percent:.1}%" }
                                        span { class: "wm-bytes-col", "{format_bytes(g.memory_bytes)}" }
                                    }
                                }
                            }
                        } else {
                            div { class: "wm-empty", "{lang.t(\"Sampling CPU, RAM & active app processes...\", \"در حال نمونه‌گیری CPU، RAM و برنامه‌های فعال...\")}" }
                        }
                    }
                },
                HealthSubTab::Backups => rsx! {
                    div { class: "wm-stack",
                        div { class: "wm-card-pad wm-stack",
                            div { class: "wm-between wm-wrap",
                                h2 { class: "wm-h2", "{lang.t(\"Windows System Restore Points (Native Win32)\", \"نقاط بازیابی ویندوز (Win32 بومی)\")}" }
                                div { class: "wm-row-sm",
                                    input {
                                        class: "wm-input",
                                        value: "{rp_label()}",
                                        oninput: move |e| rp_label.set(e.value()),
                                        onkeydown: move |e| {
                                            if e.code() != Code::Escape {
                                                e.stop_propagation();
                                            }
                                        },
                                    }
                                    button {
                                        class: "wm-btn wm-btn-primary wm-btn-sm",
                                        disabled: backup_busy(),
                                        onclick: move |_| {
                                            let lbl = rp_label();
                                            let cur_lang = *ctx.lang.peek();
                                            backup_busy.set(true);
                                            spawn(async move {
                                                match crate::create_restore_point_now(lbl).await {
                                                    Ok((ok, en, fa)) => {
                                                        ctx.push_toast(if ok { "success" } else { "info" }, if cur_lang.is_fa() { fa } else { en });
                                                        if let Ok(pts) = crate::list_system_restore_points().await {
                                                            restore_pts.set(pts);
                                                        }
                                                    }
                                                    Err(e) => ctx.push_toast("error", e),
                                                }
                                                backup_busy.set(false);
                                            });
                                        },
                                        "{lang.t(\"Create Now\", \"ایجاد نقطه بازیابی\")}"
                                    }
                                }
                            }
                            if restore_pts().is_empty() {
                                div { class: "wm-small", "{lang.t(\"No restore points returned (requires Administrator & System Protection).\", \"نقطه بازیابی یافت نشد (نیازمند دسترسی مدیر).\")}" }
                            } else {
                                div { class: "wm-list",
                                    for pt in restore_pts() {
                                        div { key: "{pt.sequence_number}", class: "wm-list-row", style: "padding-inline: 0;",
                                            div { class: "wm-grow",
                                                div { style: "font-weight: 600;", "#{pt.sequence_number} — {pt.description}" }
                                                div { class: "wm-xs wm-tabular", "{pt.creation_time} • {pt.restore_point_type}" }
                                            }
                                        }
                                    }
                                }
                            }
                        }

                        div { class: "wm-card-pad wm-stack",
                            div { class: "wm-between",
                                h2 { class: "wm-h2", "{lang.t(\"Registry & Event Log Backups (.reg / .evtx)\", \"بکاپ‌های رجیستری و Event Log (.reg / .evtx)\")}" }
                                button {
                                    class: "wm-btn wm-btn-xs",
                                    onclick: move |_| open_backups_folder_async(ctx),
                                    "{lang.t(\"Open Folder\", \"باز کردن پوشه\")}"
                                }
                            }
                            if backups().is_empty() {
                                div { class: "wm-small", "{lang.t(\"No registry or event log backups saved yet.\", \"هنوز بکاپ رجیستری یا Event Log ثبت نشده است.\")}" }
                            } else {
                                div { class: "wm-list",
                                    for b in backups() {
                                        {
                                            let is_registry = b.kind == "registry";
                                            let bid_r = b.id.clone();
                                            let bid_d = b.id.clone();
                                            let bid_c = b.id.clone();
                                            let evtx_path = b.file_path.clone();
                                            let is_confirming_del = confirm_del_backup().as_deref() == Some(b.id.as_str());
                                            rsx! {
                                                div { key: "{b.id}", class: "wm-list-row", style: "padding-inline: 0;",
                                                    div { class: "wm-grow wm-stack-sm", style: "gap: 2px;",
                                                        div { class: "wm-row-sm wm-wrap",
                                                            if is_registry {
                                                                span { class: "wm-badge wm-badge-neutral wm-mono", ".reg" }
                                                                span { class: "ltr-block", style: "font-weight: 600;", "{b.hive}\\{b.subkey}" }
                                                            } else {
                                                                span { class: "wm-badge wm-badge-quit", "{lang.t(\"Event Log (.evtx)\", \"لاگ رویداد (.evtx)\")}" }
                                                                span { style: "font-weight: 600;", "{lang.t(&b.description_en, &b.description_fa)}" }
                                                            }
                                                            if b.restored_at.is_some() {
                                                                span { class: "wm-badge wm-badge-safe", "{lang.t(\"Restored\", \"بازیابی‌شده\")}" }
                                                            }
                                                        }
                                                        div { class: "wm-xs",
                                                            "{short_timestamp(&b.created_at)}"
                                                            if is_registry {
                                                                " • {b.item_count} {lang.t(\"entries\", \"مورد\")}"
                                                            } else {
                                                                " • {b.hive}\\{b.subkey}"
                                                            }
                                                        }
                                                    }
                                                    div { class: "wm-row-sm",
                                                        if is_registry {
                                                            button {
                                                                class: "wm-btn wm-btn-xs",
                                                                disabled: backup_busy(),
                                                                onclick: move |_| {
                                                                    let id_r = bid_r.clone();
                                                                    let cur_lang = *ctx.lang.peek();
                                                                    backup_busy.set(true);
                                                                    spawn(async move {
                                                                        match crate::restore_backup(id_r).await {
                                                                            Ok(_) => {
                                                                                ctx.push_toast("success", cur_lang.t("Registry backup restored.", "بکاپ رجیستری بازیابی شد."));
                                                                                if let Ok(list) = tokio::task::spawn_blocking(crate::list_backups).await {
                                                                                    backups.set(list);
                                                                                }
                                                                            }
                                                                            Err(e) => ctx.push_toast("error", e),
                                                                        }
                                                                        backup_busy.set(false);
                                                                    });
                                                                },
                                                                "{lang.t(\"Restore\", \"بازیابی\")}"
                                                            }
                                                        } else {
                                                            button {
                                                                class: "wm-btn wm-btn-xs",
                                                                title: "{lang.t(\"Reveal .evtx archive in Explorer\", \"نمایش فایل .evtx در Explorer\")}",
                                                                onclick: move |_| open_path_async(ctx, evtx_path.clone()),
                                                                Icon { kind: IconKind::FolderOpen, size: 12 }
                                                                span { "{lang.t(\"Open in Explorer\", \"نمایش در Explorer\")}" }
                                                            }
                                                        }
                                                        if is_confirming_del {
                                                            button {
                                                                class: "wm-btn wm-btn-danger wm-btn-xs",
                                                                onclick: move |_| {
                                                                    let id_d = bid_d.clone();
                                                                    let cur_lang = *ctx.lang.peek();
                                                                    confirm_del_backup.set(None);
                                                                    backup_busy.set(true);
                                                                    spawn(async move {
                                                                        let res = tokio::task::spawn_blocking(move || {
                                                                            crate::delete_backup(id_d)?;
                                                                            Ok::<_, String>(crate::list_backups())
                                                                        })
                                                                        .await;
                                                                        match res {
                                                                            Ok(Ok(list)) => {
                                                                                backups.set(list);
                                                                                ctx.push_toast("info", cur_lang.t("Backup deleted.", "بکاپ حذف شد."));
                                                                            }
                                                                            Ok(Err(e)) => ctx.push_toast("error", e),
                                                                            Err(e) => ctx.push_toast("error", format!("Delete error: {e}")),
                                                                        }
                                                                        backup_busy.set(false);
                                                                    });
                                                                },
                                                                "{lang.t(\"Confirm Delete\", \"تایید حذف\")}"
                                                            }
                                                            button {
                                                                class: "wm-btn wm-btn-ghost wm-btn-xs",
                                                                onclick: move |_| confirm_del_backup.set(None),
                                                                "{lang.t(\"Cancel\", \"انصراف\")}"
                                                            }
                                                        } else {
                                                            button {
                                                                class: "wm-btn wm-btn-ghost wm-btn-xs",
                                                                aria_label: "{lang.t(\"Delete backup\", \"حذف بکاپ\")}",
                                                                onclick: move |_| confirm_del_backup.set(Some(bid_c.clone())),
                                                                Icon { kind: IconKind::Trash, size: 12 }
                                                            }
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                },
                HealthSubTab::Debug => {
                    let snap_opt = debug_snap.read().clone();
                    rsx! {
                        div { class: "wm-debug-panel",
                            // Diagnostics & Debug Controls
                            div { class: "wm-card-pad wm-stack",
                                div { class: "wm-between wm-wrap",
                                    div {
                                        h2 { class: "wm-h2", "{lang.t(\"4-Tab Debug Console & Telemetry\", \"کنسول دیباگ ۴-تب و تله‌متری داخلی\")}" }
                                        if let Some(ref s) = snap_opt {
                                            div { class: "wm-xs wm-mono wm-truncate ltr-block",
                                                "{s.log_file_path} ({format_bytes(s.log_file_size_bytes)})"
                                            }
                                        }
                                    }
                                    div { class: "wm-row-sm wm-wrap",
                                        if let Some(ref s) = snap_opt {
                                            {
                                                let cur_verbose = s.verbose_debug;
                                                let log_path = s.log_file_path.clone();
                                                rsx! {
                                                    button {
                                                        class: if cur_verbose { "wm-btn wm-btn-primary wm-btn-xs" } else { "wm-btn wm-btn-xs" },
                                                        disabled: debug_busy(),
                                                        onclick: move |_| {
                                                            let cur_lang = *ctx.lang.peek();
                                                            debug_busy.set(true);
                                                            spawn(async move {
                                                                if let Ok((next, sn)) = tokio::task::spawn_blocking(move || {
                                                                    let v = crate::set_verbose_debug(!cur_verbose);
                                                                    (v, crate::get_debug_snapshot())
                                                                })
                                                                .await
                                                                {
                                                                    debug_snap.set(Some(sn));
                                                                    ctx.push_toast(
                                                                        "info",
                                                                        if next {
                                                                            cur_lang.t("Verbose debug logging enabled.", "ثبت جزئیات کامل دیباگ فعال شد.")
                                                                        } else {
                                                                            cur_lang.t("Verbose debug logging disabled.", "ثبت جزئیات کامل دیباگ غیرفعال شد.")
                                                                        },
                                                                    );
                                                                }
                                                                debug_busy.set(false);
                                                            });
                                                        },
                                                        if cur_verbose {
                                                            {lang.t("Verbose: ON", "دیباگ مفصل: روشن")}
                                                        } else {
                                                            {lang.t("Verbose: OFF", "دیباگ مفصل: خاموش")}
                                                        }
                                                    }
                                                    if !log_path.is_empty() {
                                                        button {
                                                            class: "wm-btn wm-btn-xs",
                                                            onclick: move |_| open_path_async(ctx, log_path.clone()),
                                                            Icon { kind: IconKind::FolderOpen, size: 12 }
                                                            span { "{lang.t(\"Open Logs\", \"باز کردن لاگ‌ها\")}" }
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                        button {
                                            class: "wm-btn wm-btn-ghost wm-btn-xs",
                                            disabled: debug_busy(),
                                            onclick: move |_| {
                                                let cur_lang = *ctx.lang.peek();
                                                debug_busy.set(true);
                                                spawn(async move {
                                                    if let Ok(sn) = tokio::task::spawn_blocking(|| {
                                                        crate::clear_debug_buffers();
                                                        crate::get_debug_snapshot()
                                                    })
                                                    .await
                                                    {
                                                        debug_snap.set(Some(sn));
                                                        ctx.push_toast("info", cur_lang.t("Debug buffers cleared.", "حافظه موقت دیباگ پاک شد."));
                                                    }
                                                    debug_busy.set(false);
                                                });
                                            },
                                            "{lang.t(\"Clear Buffers\", \"پاکسازی بافر\")}"
                                        }
                                        for (fmt, ext, lbl_en, lbl_fa) in [
                                            ("markdown", "md", "Export MD", "خروجی MD"),
                                            ("json", "json", "Export JSON", "خروجی JSON"),
                                        ] {
                                            button {
                                                key: "{fmt}",
                                                class: "wm-btn wm-btn-xs",
                                                disabled: debug_busy(),
                                                onclick: move |_| {
                                                    let cur_lang = *ctx.lang.peek();
                                                    debug_busy.set(true);
                                                    spawn(async move {
                                                        match crate::build_ai_debug_bundle(fmt.to_string()).await {
                                                            Ok(content) => {
                                                                let ext_s = ext.to_string();
                                                                let res = tokio::task::spawn_blocking(move || {
                                                                    crate::export_debug_bundle_file(content, ext_s)
                                                                })
                                                                .await;
                                                                match res {
                                                                    Ok(Ok(path)) => {
                                                                        let msg = if cur_lang.is_fa() {
                                                                            format!("بسته دیباگ ذخیره شد ← {path}")
                                                                        } else {
                                                                            format!("Saved debug bundle -> {path}")
                                                                        };
                                                                        ctx.push_toast("success", msg);
                                                                    }
                                                                    Ok(Err(e)) => ctx.push_toast("error", e),
                                                                    Err(e) => ctx.push_toast("error", format!("Export error: {e}")),
                                                                }
                                                            }
                                                            Err(e) => ctx.push_toast("error", e),
                                                        }
                                                        debug_busy.set(false);
                                                    });
                                                },
                                                Icon { kind: IconKind::Download, size: 12 }
                                                span { "{lang.t(lbl_en, lbl_fa)}" }
                                            }
                                        }
                                        button {
                                            class: "wm-btn wm-btn-ghost wm-btn-xs",
                                            aria_label: "{lang.t(\"Refresh debug console\", \"بروزرسانی کنسول دیباگ\")}",
                                            onclick: move |_| {
                                                spawn(async move {
                                                    if let Ok((logs, sn)) = tokio::task::spawn_blocking(|| {
                                                        (crate::list_action_logs(), crate::get_debug_snapshot())
                                                    })
                                                    .await
                                                    {
                                                        action_logs.set(logs);
                                                        debug_snap.set(Some(sn));
                                                    }
                                                });
                                            },
                                            Icon { kind: IconKind::Refresh, size: 13 }
                                        }
                                    }
                                }

                                if let Some(snap) = snap_opt {
                                    div { class: "wm-pill-tabs", role: "tablist",
                                        for (tid, en, fa, cnt) in [
                                            ("ipc", "IPC Calls", "فراخوانی‌ها", snap.ipc_calls.len()),
                                            ("profiler", "Timing Profiler", "پروفایل زمان", snap.profiler_entries.len()),
                                            ("skipped", "Skipped Files", "موارد ردشده", snap.skipped_items.len()),
                                            ("commands", "Raw Commands", "دستورات خام", snap.command_executions.len()),
                                        ] {
                                            button {
                                                key: "{tid}",
                                                class: if debug_tab() == tid { "wm-pill-tab active" } else { "wm-pill-tab" },
                                                role: "tab",
                                                aria_selected: if debug_tab() == tid { "true" } else { "false" },
                                                onclick: move |_| debug_tab.set(tid),
                                                "{lang.t(en, fa)} ({cnt})"
                                            }
                                        }
                                    }

                                    match debug_tab() {
                                        "ipc" => rsx! {
                                            if snap.ipc_calls.is_empty() {
                                                div { class: "wm-small", "{lang.t(\"No IPC calls recorded yet.\", \"هنوز فراخوانی‌ای ثبت نشده است.\")}" }
                                            } else {
                                                div { class: "wm-table-wrap",
                                                    table { class: "wm-table",
                                                        thead {
                                                            tr {
                                                                th { "{lang.t(\"Time\", \"زمان\")}" }
                                                                th { "{lang.t(\"Command\", \"دستور\")}" }
                                                                th { "{lang.t(\"Input\", \"ورودی\")}" }
                                                                th { "{lang.t(\"Duration\", \"مدت\")}" }
                                                                th { "{lang.t(\"Status\", \"وضعیت\")}" }
                                                            }
                                                        }
                                                        tbody {
                                                            for call in snap.ipc_calls.iter().rev().take(60) {
                                                                tr { key: "{call.id}",
                                                                    td { class: "wm-xs wm-tabular", "{short_timestamp(&call.timestamp)}" }
                                                                    td { class: "wm-mono ltr-block", style: "font-weight: 600;", "{call.command}" }
                                                                    td { class: "wm-xs wm-mono wm-truncate ltr-block", style: "max-width: 240px;", "{call.input_summary}" }
                                                                    td { class: "wm-xs wm-tabular ltr-block", "{call.duration_ms} ms" }
                                                                    td {
                                                                        if call.success {
                                                                            span { class: "wm-badge wm-badge-safe", "OK" }
                                                                        } else {
                                                                            span { class: "wm-badge wm-badge-danger", title: "{call.error.as_deref().unwrap_or(\"\")}",
                                                                                "{lang.t(\"Error\", \"خطا\")}"
                                                                            }
                                                                        }
                                                                    }
                                                                }
                                                            }
                                                        }
                                                    }
                                                }
                                            }
                                        },
                                        "profiler" => {
                                            let mut prof = snap.profiler_entries.clone();
                                            prof.sort_by_key(|p| std::cmp::Reverse(p.duration_ms));
                                            let max_ms = prof.first().map(|p| p.duration_ms).unwrap_or(1).max(1);
                                            rsx! {
                                                if prof.is_empty() {
                                                    div { class: "wm-small", "{lang.t(\"No profiler entries yet. Run a scan to profile scanners.\", \"هنوز پروفایلی ثبت نشده است.\")}" }
                                                } else {
                                                    div { class: "wm-stack-sm",
                                                        for (idx, p) in prof.into_iter().take(40).enumerate() {
                                                            {
                                                                let pct = ((p.duration_ms as f64 / max_ms as f64) * 100.0).clamp(2.0, 100.0);
                                                                rsx! {
                                                                    div { key: "{p.scanner}-{p.step}-{idx}", class: "wm-profiler-row",
                                                                        div { class: "wm-between wm-wrap",
                                                                            div { class: "wm-row-sm",
                                                                                span { class: "wm-badge wm-badge-quit wm-mono", "{p.scanner}" }
                                                                                span { class: "wm-xs wm-mono", style: "font-weight: 600; color: var(--wm-text-primary);", "{p.step}" }
                                                                            }
                                                                            div { class: "wm-row-sm wm-xs wm-tabular",
                                                                                span { "{p.items_found} {lang.t(\"items\", \"مورد\")}" }
                                                                                span { class: "wm-badge wm-badge-neutral wm-mono", "{p.thread_name}" }
                                                                                span { class: "ltr-block", style: "font-weight: 700;", "{p.duration_ms} ms" }
                                                                            }
                                                                        }
                                                                        div { class: "wm-profiler-bar-track",
                                                                            div { class: "wm-profiler-bar-fill", style: "width: {pct:.1}%;" }
                                                                        }
                                                                    }
                                                                }
                                                            }
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                        "skipped" => rsx! {
                                            if snap.skipped_items.is_empty() {
                                                div { class: "wm-small", "{lang.t(\"No skipped files or keys recorded.\", \"مورد ردشده‌ای ثبت نشده است.\")}" }
                                            } else {
                                                div { class: "wm-stack-sm",
                                                    for (idx, item) in snap.skipped_items.iter().rev().take(50).enumerate() {
                                                        div { key: "{item.path_or_key}-{idx}", class: "wm-skipped-card",
                                                            div { class: "wm-between wm-wrap",
                                                                div { class: "wm-row-sm wm-wrap",
                                                                    span { class: "wm-badge wm-badge-neutral wm-mono", "{item.operation}" }
                                                                    span { class: "wm-badge wm-badge-danger wm-mono ltr-block",
                                                                        if let Some(code) = item.os_error_code {
                                                                            "OS {code}: {item.os_error_message}"
                                                                        } else {
                                                                            "{item.os_error_message}"
                                                                        }
                                                                    }
                                                                    if item.scheduled_for_reboot {
                                                                        span { class: "wm-badge wm-badge-quit", "{lang.t(\"Reboot scheduled\", \"زمان‌بندی ریستارت\")}" }
                                                                    }
                                                                }
                                                                span { class: "wm-xs wm-tabular", "{short_timestamp(&item.timestamp)}" }
                                                            }
                                                            div { class: "wm-xs wm-mono wm-break ltr-block", "{item.path_or_key}" }
                                                            if let Some(lp) = item.locking_process.as_deref() {
                                                                div { class: "wm-xs",
                                                                    "{lang.t(\"Locking process\", \"فرآیند قفل‌کننده\")}: "
                                                                    span { class: "wm-mono ltr-block", style: "font-weight: 600;",
                                                                        "{lp}"
                                                                        if let Some(pid) = item.locking_pid { " (PID {pid})" }
                                                                    }
                                                                }
                                                            }
                                                        }
                                                    }
                                                }
                                            }
                                        },
                                        _ => rsx! {
                                            if snap.command_executions.is_empty() {
                                                div { class: "wm-small", "{lang.t(\"No external commands executed yet.\", \"هنوز دستور خارجی اجرا نشده است.\")}" }
                                            } else {
                                                div { class: "wm-stack-sm",
                                                    for cmd in snap.command_executions.iter().rev().take(40) {
                                                        {
                                                            let cid = cmd.id.clone();
                                                            let is_open = expanded_cmds().contains(&cid);
                                                            let cid_toggle = cid.clone();
                                                            rsx! {
                                                                div { key: "{cmd.id}", class: "wm-cmd-card",
                                                                    div { class: "wm-between wm-wrap",
                                                                        div { class: "wm-grow",
                                                                            div { class: "wm-xs wm-mono wm-truncate ltr-block", style: "font-weight: 600; color: var(--wm-text-primary);",
                                                                                "{cmd.program} {cmd.args.join(\" \")}"
                                                                            }
                                                                            div { class: "wm-xs wm-tabular", "{short_timestamp(&cmd.timestamp)}" }
                                                                        }
                                                                        div { class: "wm-row-sm",
                                                                            span { class: "wm-xs wm-tabular ltr-block", "{cmd.duration_ms} ms" }
                                                                            span { class: if cmd.success { "wm-badge wm-badge-safe wm-mono ltr-block" } else { "wm-badge wm-badge-danger wm-mono ltr-block" },
                                                                                "exit {cmd.exit_code}"
                                                                            }
                                                                            button {
                                                                                class: "wm-btn wm-btn-ghost wm-btn-xs",
                                                                                onclick: move |_| {
                                                                                    let mut set = expanded_cmds.write();
                                                                                    if set.contains(&cid_toggle) {
                                                                                        set.remove(&cid_toggle);
                                                                                    } else {
                                                                                        set.insert(cid_toggle.clone());
                                                                                    }
                                                                                },
                                                                                if is_open { "{lang.t(\"Hide\", \"بستن\")}" } else { "{lang.t(\"Output\", \"خروجی\")}" }
                                                                            }
                                                                        }
                                                                    }
                                                                    if is_open {
                                                                        pre { class: "wm-code-block ltr-block",
                                                                            if cmd.stdout.trim().is_empty() { "(empty stdout)" } else { "{cmd.stdout}" }
                                                                        }
                                                                        if !cmd.stderr.trim().is_empty() {
                                                                            pre { class: "wm-code-block ltr-block", "{cmd.stderr}" }
                                                                        }
                                                                    }
                                                                }
                                                            }
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }

                            // Audit Action Log (with status icon & expandable details)
                            div { class: "wm-card-pad wm-stack",
                                h2 { class: "wm-h2", "{lang.t(\"Audit Action Log\", \"تاریخچه عملیات\")}" }
                                if action_logs().is_empty() {
                                    div { class: "wm-small", "{lang.t(\"No actions logged yet.\", \"هنوز عملیاتی ثبت نشده است.\")}" }
                                } else {
                                    div { class: "wm-list",
                                        for log in action_logs().into_iter().take(40) {
                                            {
                                                let lid = log.id.clone();
                                                let is_open = expanded_log_id().as_deref() == Some(lid.as_str());
                                                let lid_toggle = lid.clone();
                                                let act_lbl = localize_action_type(&log.action_type, lang);
                                                rsx! {
                                                    div { key: "{log.id}", style: "border-bottom: 1px solid var(--wm-border-subtle);",
                                                        div { class: "wm-list-row", style: "padding-inline: 0;",
                                                            span { class: if log.success { "wm-badge wm-badge-safe" } else { "wm-badge wm-badge-danger" }, style: "padding: 4px;",
                                                                Icon { kind: if log.success { IconKind::CheckCircle } else { IconKind::AlertTriangle }, size: 12 }
                                                            }
                                                            div { class: "wm-grow wm-stack-sm", style: "gap: 2px;",
                                                                div { style: "font-weight: 600; font-size: 13px;", "{lang.t(&log.summary_en, &log.summary_fa)}" }
                                                                div { class: "wm-xs wm-tabular",
                                                                    "{short_timestamp(&log.timestamp)} • {act_lbl} • {log.items_affected} {lang.t(\"affected\", \"مورد\")}"
                                                                }
                                                            }
                                                            if log.freed_bytes > 0 {
                                                                span { class: "wm-bytes-col", "{format_bytes(log.freed_bytes)}" }
                                                            }
                                                            if !log.details.trim().is_empty() {
                                                                button {
                                                                    class: "wm-btn wm-btn-ghost wm-btn-xs",
                                                                    onclick: move |_| {
                                                                        if expanded_log_id().as_deref() == Some(lid_toggle.as_str()) {
                                                                            expanded_log_id.set(None);
                                                                        } else {
                                                                            expanded_log_id.set(Some(lid_toggle.clone()));
                                                                        }
                                                                    },
                                                                    if is_open { "{lang.t(\"Hide\", \"بستن\")}" } else { "{lang.t(\"Details\", \"جزئیات\")}" }
                                                                }
                                                            }
                                                        }
                                                        if is_open && !log.details.trim().is_empty() {
                                                            pre { class: "wm-code-block ltr-block", style: "margin-bottom: 10px;", "{log.details}" }
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}
