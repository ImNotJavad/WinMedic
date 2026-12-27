use crate::automation::settings::save_settings;
use crate::models::{IgnoreRule, IgnoreTargetKind, RiskLevel};
use crate::safety::verdict::YearlyRecapStats;
use crate::ui::format::format_bytes;
use crate::ui::icons::{Icon, IconKind};
use crate::ui::state::{use_app_ctx, FixConfirmRequest, Lang};
use dioxus::prelude::*;
use std::collections::HashSet;

fn localize_recap_category(cat: &str, lang: Lang) -> String {
    match cat {
        "app_caches" | "caches" => lang.t("App & Browser Caches", "کش برنامه‌ها و مرورگرها").to_string(),
        "dev_caches" => lang.t("Dev Toolchains", "کش ابزارهای توسعه").to_string(),
        "project_artifacts" => lang.t("Project Build Artifacts", "آرتیفکت‌های بیلد پروژه").to_string(),
        "ai_agents" => lang.t("AI Coding Agents", "ابزارهای کدنویسی AI").to_string(),
        "ai_models" => lang.t("Local AI Models", "مدل‌های محلی AI").to_string(),
        "git_worktrees" => lang.t("Git Worktrees", "شاخه‌های Git Worktree").to_string(),
        "docker" => lang.t("Docker Cache & Images", "کش و ایمیج‌های Docker").to_string(),
        "large_files" => lang.t("Large Files", "فایل‌های حجیم").to_string(),
        "duplicates" => lang.t("Duplicate Files", "فایل‌های تکراری").to_string(),
        "disk_explorer" | "explorer" => lang.t("Disk Explorer", "اکسپلورر دیسک").to_string(),
        "drag_drop" => lang.t("Drag & Drop Cleanup", "پاک‌سازی کشیدن و رها کردن").to_string(),
        "deleted_leftovers" | "leftovers" => lang.t("App Leftovers", "باقی‌مانده برنامه‌ها").to_string(),
        "auto_clean" => lang.t("Scheduled Auto-Clean", "پاک‌سازی خودکار").to_string(),
        "cleanup" => lang.t("General Cleanup", "پاک‌سازی عمومی").to_string(),
        other => other.replace('_', " "),
    }
}

fn localize_ignore_kind(kind: &IgnoreTargetKind, lang: Lang) -> &'static str {
    match kind {
        IgnoreTargetKind::Path => lang.t("Path / Folder", "مسیر پوشه یا فایل"),
        IgnoreTargetKind::RegistryKey => lang.t("Registry Key", "کلید رجیستری"),
        IgnoreTargetKind::IssueId => lang.t("Issue ID", "شناسه خطا"),
        IgnoreTargetKind::EventSignature => lang.t("Event Signature", "امضای رویداد"),
    }
}

fn localize_risk(level: &RiskLevel, lang: Lang) -> (&'static str, &'static str) {
    match level {
        RiskLevel::Safe => ("wm-badge wm-badge-safe", lang.t("Safe", "ایمن")),
        RiskLevel::Moderate => ("wm-badge wm-badge-check", lang.t("Moderate", "متوسط")),
        RiskLevel::Advanced => ("wm-badge wm-badge-danger", lang.t("Advanced", "پیشرفته")),
    }
}

fn month_label(idx: usize, lang: Lang) -> &'static str {
    const EN: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    const FA: [&str; 12] = [
        "۰۱", "۰۲", "۰۳", "۰۴", "۰۵", "۰۶", "۰۷", "۰۸", "۰۹", "۱۰", "۱۱", "۱۲",
    ];
    if lang.is_fa() {
        FA[idx % 12]
    } else {
        EN[idx % 12]
    }
}

#[component]
pub fn ToastContainer() -> Element {
    let mut ctx = use_app_ctx();
    let lang = (ctx.lang)();
    let toasts = ctx.toasts.read().clone();
    if toasts.is_empty() {
        return rsx! {};
    }
    rsx! {
        div {
            class: "wm-toast-stack",
            role: "status",
            aria_live: "polite",
            for toast in toasts {
                {
                    let id = toast.id.clone();
                    let icon = match toast.kind {
                        "success" => IconKind::CheckCircle,
                        "error" => IconKind::AlertTriangle,
                        _ => IconKind::Sparkles,
                    };
                    let badge_cls = match toast.kind {
                        "success" => "wm-badge wm-badge-safe",
                        "error" => "wm-badge wm-badge-danger",
                        _ => "wm-badge wm-badge-quit",
                    };
                    rsx! {
                        div { key: "{toast.id}", class: "wm-toast",
                            span { class: "{badge_cls}", style: "padding: 4px;",
                                Icon { kind: icon, size: 13 }
                            }
                            div { class: "wm-grow", "{toast.text}" }
                            button {
                                class: "wm-btn wm-btn-ghost wm-btn-icon",
                                style: "width: 24px; height: 24px;",
                                aria_label: "{lang.t(\"Dismiss notification\", \"بستن اعلان\")}",
                                onclick: move |_| ctx.toasts.write().retain(|t| t.id != id),
                                Icon { kind: IconKind::X, size: 12 }
                            }
                        }
                    }
                }
            }
        }
    }
}

#[component]
pub fn FixConfirmModal(on_confirm: EventHandler<(FixConfirmRequest, bool, bool)>) -> Element {
    let mut ctx = use_app_ctx();
    // Rules of Hooks: unconditional hook registration BEFORE early return!
    let mut create_restore_point = use_signal(|| false);
    let mut backup_registry = use_signal(|| true);
    let mut last_req_id = use_signal(String::new);
    let mut elevating = use_signal(|| false);

    use_effect(move || {
        let cur = ctx.fix_confirm.read().clone();
        if let Some(req) = cur {
            if *last_req_id.peek() != req.request_id {
                last_req_id.set(req.request_id.clone());
                let elevated = ctx
                    .system_overview
                    .peek()
                    .as_ref()
                    .map(|s| s.is_admin)
                    .unwrap_or_else(|| *ctx.is_elevated.peek());
                create_restore_point.set(req.default_restore_point && elevated);
                backup_registry.set(req.default_registry_backup);
            }
        } else if !last_req_id.peek().is_empty() {
            last_req_id.set(String::new());
        }
    });

    let Some(req) = ctx.fix_confirm.read().clone() else {
        return rsx! {};
    };
    let lang = (ctx.lang)();
    let elevated = ctx
        .system_overview
        .read()
        .as_ref()
        .map(|s| s.is_admin)
        .unwrap_or_else(|| (ctx.is_elevated)());
    let req_for_confirm = req.clone();

    rsx! {
        div {
            class: "wm-overlay",
            role: "dialog",
            aria_modal: "true",
            tabindex: "-1",
            onmounted: move |e| {
                spawn(async move {
                    let _ = e.set_focus(true).await;
                });
            },
            onkeydown: move |e| {
                if e.code() == Code::Escape {
                    e.stop_propagation();
                    ctx.fix_confirm.set(None);
                }
            },
            onclick: move |_| ctx.fix_confirm.set(None),
            div {
                class: "wm-modal wm-modal-lg",
                onclick: move |e| e.stop_propagation(),

                div { class: "wm-modal-header",
                    div { class: "wm-row-sm",
                        Icon { kind: IconKind::ShieldCheck, size: 17 }
                        div {
                            h2 { class: "wm-h2", "{lang.t(&req.title_en, &req.title_fa)}" }
                            div { class: "wm-xs", "{lang.t(&req.subtitle_en, &req.subtitle_fa)}" }
                        }
                    }
                    button {
                        class: "wm-btn wm-btn-ghost wm-btn-icon",
                        aria_label: "{lang.t(\"Close\", \"بستن\")}",
                        onclick: move |_| ctx.fix_confirm.set(None),
                        Icon { kind: IconKind::X, size: 15 }
                    }
                }

                div { class: "wm-modal-body wm-stack",
                    if req.requires_admin && !elevated {
                        div { class: "wm-banner wm-banner-warn wm-between wm-wrap",
                            div { class: "wm-row-sm wm-grow",
                                Icon { kind: IconKind::ShieldAlert, size: 16 }
                                span {
                                    {lang.t(
                                        "One or more selected actions require Administrator privileges. Items needing Admin may be skipped unless you relaunch elevated.",
                                        "یک یا چند مورد انتخاب‌شده نیازمند دسترسی مدیر (Administrator) است. بدون دسترسی مدیر ممکن است این موارد رد شوند.",
                                    )}
                                }
                            }
                            button {
                                class: "wm-btn wm-btn-xs",
                                disabled: elevating(),
                                onclick: move |_| {
                                    elevating.set(true);
                                    spawn(async move {
                                        let res = tokio::task::spawn_blocking(crate::relaunch_elevated).await;
                                        match res {
                                            Ok(Err(e)) => ctx.push_toast("error", e),
                                            Err(e) => ctx.push_toast("error", format!("Elevation task error: {e}")),
                                            Ok(Ok(())) => {}
                                        }
                                        elevating.set(false);
                                    });
                                },
                                Icon { kind: IconKind::ShieldAlert, size: 12 }
                                span { "{lang.t(\"Relaunch as Admin\", \"اجرا با دسترسی مدیر\")}" }
                            }
                        }
                    }

                    if !req.items.is_empty() {
                        div { class: "wm-stack-sm",
                            div { class: "wm-between",
                                span { class: "wm-label",
                                    "{lang.t(\"Selected Actions\", \"عملیات انتخاب‌شده\")} ({req.items.len()})"
                                }
                                if req.total_reclaimable_bytes > 0 {
                                    span { class: "wm-badge wm-badge-safe ltr-block wm-tabular",
                                        {lang.t("Est. space:", "فضای تخمینی:")}
                                        " {format_bytes(req.total_reclaimable_bytes)}"
                                    }
                                }
                            }
                            div { class: "wm-confirm-items wm-list",
                                for item in req.items.iter() {
                                    {
                                        let (risk_cls, risk_lbl) = localize_risk(&item.risk_level, lang);
                                        rsx! {
                                            div { key: "{item.id}", class: "wm-list-row",
                                                div { class: "wm-grow wm-stack-sm", style: "gap: 2px;",
                                                    div { class: "wm-row-sm wm-wrap",
                                                        span { style: "font-weight: 600; font-size: 12.5px;",
                                                            "{lang.t(&item.title_en, &item.title_fa)}"
                                                        }
                                                        span { class: "wm-badge wm-badge-neutral",
                                                            "{lang.t(&item.category_label_en, &item.category_label_fa)}"
                                                        }
                                                        span { class: "{risk_cls}", "{risk_lbl}" }
                                                        if item.requires_admin {
                                                            span { class: "wm-badge wm-badge-quit",
                                                                "{lang.t(\"Admin\", \"مدیر\")}"
                                                            }
                                                        }
                                                    }
                                                }
                                                if item.reclaimable_bytes > 0 {
                                                    span { class: "wm-bytes-col", "{format_bytes(item.reclaimable_bytes)}" }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }

                    if req.show_restore_point_toggle || req.show_registry_backup_toggle {
                        div { class: "wm-confirm-options",
                            if req.show_restore_point_toggle {
                                label {
                                    class: if elevated { "wm-confirm-option" } else { "wm-confirm-option disabled" },
                                    input {
                                        r#type: "checkbox",
                                        class: "wm-checkbox",
                                        style: "margin-top: 2px;",
                                        checked: create_restore_point() && elevated,
                                        disabled: !elevated,
                                        onchange: move |e| create_restore_point.set(e.checked()),
                                    }
                                    div { class: "wm-stack-sm", style: "gap: 2px;",
                                        div { style: "font-weight: 600;",
                                            "{lang.t(\"Create Windows System Restore Point before running\", \"ایجاد نقطه بازیابی ویندوز (Restore Point) پیش از اجرا\")}"
                                        }
                                        div { class: "wm-xs",
                                            if elevated {
                                                {lang.t(
                                                    "Recommended before Core or Registry repairs so you can roll back system changes.",
                                                    "پیش از ترمیم هسته یا رجیستری توصیه می‌شود تا امکان بازگشت کامل سیستم وجود داشته باشد.",
                                                )}
                                            } else {
                                                {lang.t(
                                                    "Requires Administrator privileges to create a System Restore Point.",
                                                    "ایجاد نقطه بازیابی نیازمند دسترسی مدیر (Administrator) است.",
                                                )}
                                            }
                                        }
                                    }
                                }
                            }

                            if req.show_registry_backup_toggle {
                                label { class: "wm-confirm-option",
                                    input {
                                        r#type: "checkbox",
                                        class: "wm-checkbox",
                                        style: "margin-top: 2px;",
                                        checked: backup_registry(),
                                        onchange: move |e| backup_registry.set(e.checked()),
                                    }
                                    div { class: "wm-stack-sm", style: "gap: 2px;",
                                        div { style: "font-weight: 600;",
                                            "{lang.t(\"Export automatic .reg Registry Backup before modifying keys\", \"تهیه بکاپ خودکار رجیستری (.reg) پیش از تغییر کلیدها\")}"
                                        }
                                        div { class: "wm-xs",
                                            {lang.t(
                                                "Saves verified .reg files under Backups & Restore for 1-click Undo.",
                                                "فایل‌های .reg راستی‌آزمایی‌شده در بخش بکاپ و بازیابی برای بازگردانی ۱-کلیکی ذخیره می‌شوند.",
                                            )}
                                        }
                                    }
                                }
                            }
                        }
                    }
                }

                div { class: "wm-modal-footer",
                    button {
                        class: "wm-btn wm-btn-sm",
                        onclick: move |_| ctx.fix_confirm.set(None),
                        "{lang.t(\"Cancel\", \"انصراف\")}"
                    }
                    button {
                        class: "wm-btn wm-btn-primary wm-btn-sm",
                        onclick: move |_| {
                            let rp = create_restore_point() && elevated;
                            let reg_bak = backup_registry();
                            let req_out = req_for_confirm.clone();
                            ctx.fix_confirm.set(None);
                            on_confirm.call((req_out, rp, reg_bak));
                        },
                        Icon { kind: IconKind::Sparkles, size: 13 }
                        span { "{lang.t(\"Confirm & Run\", \"تایید و اجرا\")}" }
                    }
                }
            }
        }
    }
}

#[component]
pub fn LiveExecutionPanel() -> Element {
    let mut ctx = use_app_ctx();
    // Rules of Hooks: unconditional hook registration BEFORE early return!
    let mut expanded_outputs = use_signal(HashSet::<String>::new);

    let lang = (ctx.lang)();
    let progress = ctx.active_progress.read().clone();
    let logs = ctx.live_logs.read().clone();
    let last_fix = ctx.last_fix_result.read().clone();
    let is_busy = (ctx.is_scanning)() || (ctx.is_executing)() || (ctx.is_indexing)();

    if !is_busy && last_fix.is_none() {
        return rsx! {};
    }

    rsx! {
        div {
            class: "wm-container",
            style: "margin-bottom: 16px;",
            role: "region",
            aria_live: "polite",
            div { class: "wm-card-pad wm-stack",
                if let Some(p) = progress {
                    div { class: "wm-between",
                        div { class: "wm-row-sm",
                            Icon { kind: IconKind::Refresh, size: 15, class: if is_busy { "wm-spin" } else { "" } }
                            span { style: "font-weight: 600; font-size: 13px;", "{lang.t(&p.message_en, &p.message_fa)}" }
                        }
                        span { class: "wm-tabular wm-small", style: "font-weight: 600;", "{p.percent}%" }
                    }
                    div { class: "wm-progress-track",
                        div { class: "wm-progress-fill", style: "width: {p.percent}%;" }
                    }
                } else if is_busy {
                    div { class: "wm-row-sm",
                        Icon { kind: IconKind::Refresh, size: 15, class: "wm-spin" }
                        span { style: "font-weight: 600; font-size: 13px;",
                            "{lang.t(\"Working safely in background...\", \"در حال اجرا در پس‌زمینه...\")}"
                        }
                    }
                }

                if !logs.is_empty() && is_busy {
                    pre { class: "wm-code-block ltr-block",
                        for line in logs.iter().rev().take(8).rev() {
                            "{line}\n"
                        }
                    }
                }

                if let Some(res) = last_fix {
                    if !is_busy {
                        {
                            let succeeded_cnt = res.results.iter().filter(|r| r.success && !r.partial).count();
                            let partial_cnt = res.results.iter().filter(|r| r.partial).count();
                            let skipped_admin_cnt = res
                                .results
                                .iter()
                                .filter(|r| {
                                    !r.success
                                        && (r.message_en.to_lowercase().contains("administrator")
                                            || r.message_en.to_lowercase().contains("admin"))
                                })
                                .count();
                            let failed_cnt = res
                                .results
                                .iter()
                                .filter(|r| !r.success && !r.partial)
                                .count()
                                .saturating_sub(skipped_admin_cnt);
                            let total_skipped: usize = res.results.iter().map(|r| r.items_skipped).sum();
                            let total_backups: usize = res.results.iter().map(|r| r.backup_ids.len()).sum();

                            let (status_cls, status_icon, status_lbl) = if failed_cnt > 0 && succeeded_cnt == 0 {
                                (
                                    "wm-badge wm-badge-danger",
                                    IconKind::AlertTriangle,
                                    lang.t("Failed", "ناموفق"),
                                )
                            } else if partial_cnt > 0
                                || failed_cnt > 0
                                || skipped_admin_cnt > 0
                                || (res.total_items_fixed == 0 && total_skipped > 0)
                                || (res.results.is_empty() && res.total_items_fixed == 0)
                            {
                                (
                                    "wm-badge wm-badge-check",
                                    IconKind::AlertTriangle,
                                    lang.t("Completed with Notes", "تکمیل با هشدار"),
                                )
                            } else {
                                (
                                    "wm-badge wm-badge-safe",
                                    IconKind::CheckCircle,
                                    lang.t("Completed", "تکمیل شد"),
                                )
                            };

                            rsx! {
                                div { class: "wm-stack-sm",
                                    div { class: "wm-between wm-wrap",
                                        div { class: "wm-row-sm wm-wrap",
                                            span { class: "{status_cls}",
                                                Icon { kind: status_icon, size: 12 }
                                                span { "{status_lbl}" }
                                            }
                                            span { class: "wm-small wm-tabular",
                                                "{res.total_items_fixed} {lang.t(\"fixed\", \"رفع شد\")}"
                                            }
                                            if res.total_freed_bytes > 0 {
                                                span { class: "wm-badge wm-badge-safe ltr-block wm-tabular",
                                                    "+{format_bytes(res.total_freed_bytes)}"
                                                }
                                            }
                                            if skipped_admin_cnt > 0 {
                                                span { class: "wm-badge wm-badge-quit",
                                                    "{skipped_admin_cnt} {lang.t(\"skipped (Admin)\", \"ردشده (نیازمند مدیر)\")}"
                                                }
                                            }
                                            if failed_cnt > 0 {
                                                span { class: "wm-badge wm-badge-danger",
                                                    "{failed_cnt} {lang.t(\"failed\", \"ناموفق\")}"
                                                }
                                            }
                                            if total_skipped > 0 {
                                                span { class: "wm-badge wm-badge-neutral",
                                                    "{total_skipped} {lang.t(\"item(s) skipped\", \"مورد رد شد\")}"
                                                }
                                            }
                                            if total_backups > 0 {
                                                span { class: "wm-badge wm-badge-neutral",
                                                    "{total_backups} {lang.t(\"backup(s) saved\", \"بکاپ ذخیره شد\")}"
                                                }
                                            }
                                        }
                                        button {
                                            class: "wm-btn wm-btn-ghost wm-btn-xs",
                                            onclick: move |_| {
                                                expanded_outputs.write().clear();
                                                ctx.last_fix_result.set(None);
                                            },
                                            "{lang.t(\"Dismiss\", \"بستن\")}"
                                        }
                                    }

                                    if !res.restore_point_message_en.is_empty() && (res.restore_point_created || res.results.is_empty()) {
                                        div { class: "wm-xs",
                                            "{lang.t(&res.restore_point_message_en, &res.restore_point_message_fa)}"
                                        }
                                    }

                                    if !res.results.is_empty() {
                                        div { class: "wm-issue-sublist",
                                            for item in res.results.iter() {
                                                {
                                                    let low_msg = item.message_en.to_lowercase();
                                                    let is_admin_skip = !item.success
                                                        && (low_msg.contains("administrator") || low_msg.contains("admin"));
                                                    let has_reboot = low_msg.contains("reboot");
                                                    let has_locked = low_msg.contains("locked") || low_msg.contains("in use");
                                                    let row_badge_cls = if item.success && !item.partial {
                                                        "wm-badge wm-badge-safe"
                                                    } else if item.partial || is_admin_skip {
                                                        "wm-badge wm-badge-check"
                                                    } else {
                                                        "wm-badge wm-badge-danger"
                                                    };
                                                    let row_badge_lbl = if item.success && !item.partial {
                                                        lang.t("Fixed", "رفع شد")
                                                    } else if item.partial {
                                                        lang.t("Partial", "ناقص")
                                                    } else if is_admin_skip {
                                                        lang.t("Admin Required", "نیازمند مدیر")
                                                    } else {
                                                        lang.t("Failed", "ناموفق")
                                                    };
                                                    let iid = item.issue_id.clone();
                                                    let is_out_open = expanded_outputs().contains(&iid);
                                                    let iid_toggle = iid.clone();
                                                    rsx! {
                                                        div { key: "{item.issue_id}", class: "wm-issue-subrow",
                                                            div { class: "wm-grow wm-stack-sm", style: "gap: 3px;",
                                                                div { class: "wm-row-sm wm-wrap",
                                                                    span { style: "font-weight: 600;",
                                                                        "{lang.t(&item.title_en, &item.title_fa)}"
                                                                    }
                                                                    span { class: "{row_badge_cls}", "{row_badge_lbl}" }
                                                                    if has_locked {
                                                                        span { class: "wm-badge wm-badge-quit",
                                                                            Icon { kind: IconKind::Lock, size: 11 }
                                                                            span { "{lang.t(\"Locked files\", \"فایل قفل\")}" }
                                                                        }
                                                                    }
                                                                    if has_reboot {
                                                                        span { class: "wm-badge wm-badge-quit",
                                                                            "{lang.t(\"Scheduled on Reboot\", \"زمان‌بندی پس از ریستارت\")}"
                                                                        }
                                                                    }
                                                                    if !item.backup_ids.is_empty() {
                                                                        span { class: "wm-badge wm-badge-neutral wm-mono",
                                                                            {lang.t("Backup:", "بکاپ:")}
                                                                            " {item.backup_ids.len()}"
                                                                        }
                                                                    }
                                                                }
                                                                div { class: "wm-xs",
                                                                    "{lang.t(&item.message_en, &item.message_fa)}"
                                                                }
                                                                if is_out_open {
                                                                    if let Some(raw) = item.raw_output.as_deref() {
                                                                        pre { class: "wm-code-block ltr-block", "{raw}" }
                                                                    }
                                                                }
                                                            }
                                                            div { class: "wm-row-sm wm-shrink-0",
                                                                if item.freed_bytes > 0 {
                                                                    span { class: "wm-bytes-col", "{format_bytes(item.freed_bytes)}" }
                                                                }
                                                                if item.raw_output.as_deref().map(|s| !s.trim().is_empty()).unwrap_or(false) {
                                                                    button {
                                                                        class: "wm-btn wm-btn-ghost wm-btn-xs",
                                                                        onclick: move |_| {
                                                                            let mut set = expanded_outputs.write();
                                                                            if set.contains(&iid_toggle) {
                                                                                set.remove(&iid_toggle);
                                                                            } else {
                                                                                set.insert(iid_toggle.clone());
                                                                            }
                                                                        },
                                                                        if is_out_open {
                                                                            "{lang.t(\"Hide Log\", \"بستن لاگ\")}"
                                                                        } else {
                                                                            "{lang.t(\"Details\", \"جزئیات\")}"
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
            }
        }
    }
}

#[component]
pub fn CelebrationOverlay(on_put_back: EventHandler<String>) -> Element {
    let mut ctx = use_app_ctx();
    let Some(cel) = ctx.celebration.read().clone() else {
        return rsx! {};
    };
    let lang = (ctx.lang)();
    let batch_id = cel.batch_id.clone();

    rsx! {
        div {
            class: "wm-overlay",
            role: "dialog",
            aria_modal: "true",
            onclick: move |_| ctx.celebration.set(None),
            div {
                class: "wm-modal",
                style: "position: relative; overflow: hidden;",
                onclick: move |e| e.stop_propagation(),

                // One-shot Drop Ballast light sweep
                div {
                    class: "wm-sweep-once",
                    style: "position: absolute; inset: 0; pointer-events: none; background: linear-gradient(90deg, transparent, var(--wm-status-safe-fill), transparent);",
                }

                div { class: "wm-modal-body wm-stack", style: "text-align: center; padding: 30px 24px;",
                    div { style: "display: flex; justify-content: center;",
                        span { class: "wm-badge wm-badge-safe", style: "padding: 8px 14px; font-size: 13px;",
                            Icon { kind: IconKind::CheckCircle, size: 16 }
                            span { "{lang.t(\"Space Reclaimed Safely\", \"فضا با ایمنی کامل آزاد شد\")}" }
                        }
                    }
                    div { class: "wm-hero-metric ltr-block", "{format_bytes(cel.freed_bytes)}" }
                    div { class: "wm-muted",
                        if batch_id.is_some() {
                            "{cel.cleaned_count} {lang.t(\"item(s) cleaned cleanly. Reversible items can be restored anytime via Put Back.\", \"مورد با موفقیت پاک‌سازی شد. موارد انتقالی به سطل بازیافت در هر زمان با Put Back قابل بازگردانی هستند.\")}"
                        } else {
                            "{cel.cleaned_count} {lang.t(\"item(s) cleaned via native tools.\", \"مورد از طریق ابزارهای بومی پاک‌سازی شد.\")}"
                        }
                    }
                    if cel.skipped_count > 0 {
                        div { class: "wm-banner wm-banner-warn", style: "text-align: start;",
                            Icon { kind: IconKind::AlertTriangle, size: 14 }
                            span {
                                "{cel.skipped_count} {lang.t(\"item(s) were skipped by safety guards (locked or protected) and remain in your Cleanup List.\", \"مورد به دلیل قفل بودن یا محافظت ایمنی رد شدند و در سبد پاک‌سازی باقی ماندند.\")}"
                            }
                        }
                    }
                    div { class: "wm-row", style: "justify-content: center; margin-top: 8px; flex-wrap: wrap;",
                        if let Some(bid) = batch_id {
                            button {
                                class: "wm-btn wm-btn-sm",
                                onclick: move |_| {
                                    on_put_back.call(bid.clone());
                                    ctx.celebration.set(None);
                                },
                                Icon { kind: IconKind::Undo, size: 14 }
                                span { "{lang.t(\"Put Back\", \"بازگردانی (Put Back)\")}" }
                            }
                        }
                        button {
                            class: "wm-btn wm-btn-sm",
                            onclick: move |_| {
                                let fb = cel.freed_bytes;
                                let cc = cel.cleaned_count;
                                let is_fa = lang.is_fa();
                                spawn(async move {
                                    if let Some(file) = rfd::AsyncFileDialog::new()
                                        .set_file_name("winmedic-freed.svg")
                                        .add_filter("SVG Image", &["svg"])
                                        .save_file()
                                        .await
                                    {
                                        let p = file.path().to_string_lossy().to_string();
                                        match crate::v2_commands::save_share_card_svg_cmd(p, fb, cc, is_fa).await {
                                            Ok(_) => ctx.push_toast(
                                                "success",
                                                if is_fa { "کارت اشتراک‌گذاری (SVG) ذخیره شد." } else { "Share Card (.svg) saved!" },
                                            ),
                                            Err(e) => ctx.push_toast("error", e),
                                        }
                                    }
                                });
                            },
                            Icon { kind: IconKind::Download, size: 14 }
                            span { "{lang.t(\"Save Share Card (.svg)\", \"ذخیره کارت اشتراک (SVG)\")}" }
                        }
                        button {
                            class: "wm-btn wm-btn-primary wm-btn-sm",
                            onclick: move |_| ctx.celebration.set(None),
                            "{lang.t(\"Done\", \"بسیار عالی\")}"
                        }
                    }
                }
            }
        }
    }
}

#[component]
pub fn YearRecapModal() -> Element {
    let mut ctx = use_app_ctx();
    // Rules of Hooks: register all hooks unconditionally BEFORE early return!
    let mut recap_data = use_signal(|| Option::<YearlyRecapStats>::None);
    let mut loading = use_signal(|| false);

    // Load yearly recap off the UI thread whenever the modal opens or ledger changes
    use_effect(move || {
        let is_open = (ctx.year_recap_open)();
        let _rev = (ctx.ledger_revision)();
        if is_open {
            loading.set(true);
            spawn(async move {
                if let Ok(stats) = tokio::task::spawn_blocking(crate::v2_commands::get_yearly_recap).await {
                    recap_data.set(Some(stats));
                }
                loading.set(false);
            });
        }
    });

    if !(ctx.year_recap_open)() {
        return rsx! {};
    }
    let lang = (ctx.lang)();
    let recap_opt = recap_data.read().clone();

    rsx! {
        div {
            class: "wm-overlay",
            role: "dialog",
            aria_modal: "true",
            onclick: move |_| ctx.year_recap_open.set(false),
            div {
                class: "wm-modal",
                onclick: move |e| e.stop_propagation(),
                div { class: "wm-modal-header",
                    div { class: "wm-row-sm",
                        Icon { kind: IconKind::Calendar, size: 16 }
                        h2 { class: "wm-h2",
                            "{lang.t(\"Yearly Cleanup Recap\", \"گزارش سالانه پاک‌سازی\")}"
                            if let Some(ref r) = recap_opt {
                                " ({r.year})"
                            }
                        }
                    }
                    button {
                        class: "wm-btn wm-btn-ghost wm-btn-icon",
                        aria_label: "{lang.t(\"Close\", \"بستن\")}",
                        onclick: move |_| ctx.year_recap_open.set(false),
                        Icon { kind: IconKind::X, size: 15 }
                    }
                }
                div { class: "wm-modal-body wm-stack",
                    if loading() && recap_opt.is_none() {
                        div { class: "wm-empty", "{lang.t(\"Loading yearly statistics...\", \"در حال بارگذاری آمار سالانه...\")}" }
                    } else if let Some(recap) = recap_opt {
                        {
                            let mut sorted_cats: Vec<(String, u64)> = recap.by_category.into_iter().collect();
                            sorted_cats.sort_by_key(|a| std::cmp::Reverse(a.1));
                            let month_values: Vec<(usize, u64)> = (1..=12usize)
                                .map(|m| {
                                    let key = format!("{m:02}");
                                    let val = recap.by_month.get(&key).copied().unwrap_or(0);
                                    (m - 1, val)
                                })
                                .collect();
                            let max_month = month_values.iter().map(|(_, v)| *v).max().unwrap_or(0);
                            rsx! {
                                div { class: "wm-subcard wm-between",
                                    div {
                                        div { class: "wm-label", "{lang.t(\"Total Reclaimed This Year\", \"مجموع فضای آزادشده امسال\")}" }
                                        div { class: "wm-hero-metric ltr-block", "{format_bytes(recap.total_freed_bytes)}" }
                                    }
                                    div { style: "text-align: end;",
                                        div { class: "wm-label", "{lang.t(\"Cleanup Sessions\", \"تعداد پاک‌سازی\")}" }
                                        div { class: "wm-stat-value", "{recap.total_cleanups}" }
                                        div { class: "wm-xs wm-tabular", "{recap.total_items_cleaned} {lang.t(\"items\", \"مورد\")}" }
                                    }
                                }

                                if max_month > 0 {
                                    div { class: "wm-card-pad wm-stack-sm", style: "padding: 12px 14px;",
                                        div { class: "wm-label", "{lang.t(\"Monthly Space Reclaimed\", \"فضای آزادشده به تفکیک ماه\")}" }
                                        div { class: "wm-month-bars",
                                            for (idx, bytes) in month_values {
                                                {
                                                    let pct = if bytes == 0 {
                                                        0.0
                                                    } else {
                                                        ((bytes as f64 / max_month as f64) * 100.0).max(6.0)
                                                    };
                                                    let lbl = month_label(idx, lang);
                                                    let tip = format!("{lbl}: {}", format_bytes(bytes));
                                                    rsx! {
                                                        div { key: "{idx}", class: "wm-month-col", title: "{tip}",
                                                            div { class: "wm-month-bar-track",
                                                                div { class: "wm-month-bar-fill", style: "height: {pct:.1}%;" }
                                                            }
                                                            span { class: "wm-xs wm-tabular", "{lbl}" }
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }

                                if !sorted_cats.is_empty() {
                                    div { class: "wm-card wm-list",
                                        for (cat, bytes) in sorted_cats {
                                            {
                                                let cat_lbl = localize_recap_category(&cat, lang);
                                                rsx! {
                                                    div { key: "{cat}", class: "wm-list-row",
                                                        span { class: "wm-grow", style: "font-weight: 600;", "{cat_lbl}" }
                                                        span { class: "wm-bytes-col", "{format_bytes(bytes)}" }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }

                                div { class: "wm-xs",
                                    {lang.t(
                                        "Privacy-first: only aggregate byte totals per category and month are stored locally — never file names, paths, or app identities.",
                                        "حفظ حریم خصوصی: تنها مجموع بایت هر دسته و ماه به‌صورت محلی ذخیره می‌شود — هرگز نام فایل یا مسیر ثبت نمی‌شود.",
                                    )}
                                }
                            }
                        }
                    }
                }
                div { class: "wm-modal-footer",
                    button {
                        class: "wm-btn wm-btn-primary wm-btn-sm",
                        onclick: move |_| ctx.year_recap_open.set(false),
                        "{lang.t(\"Close\", \"بستن\")}"
                    }
                }
            }
        }
    }
}

#[component]
pub fn OnboardingFlow() -> Element {
    let mut ctx = use_app_ctx();
    // Rules of Hooks: unconditional hook registration BEFORE early return!
    let mut step = use_signal(|| 0u8);

    if !(ctx.show_onboarding)() {
        return rsx! {};
    }
    let lang = (ctx.lang)();

    let mut finish = move || {
        let mut s = ctx.settings.peek().clone();
        s.onboarding_completed = true;
        ctx.settings.set(s.clone());
        ctx.show_onboarding.set(false);
        spawn(async move {
            let _ = tokio::task::spawn_blocking(move || save_settings(&s)).await;
        });
    };

    rsx! {
        div {
            class: "wm-overlay",
            role: "dialog",
            aria_modal: "true",
            tabindex: "-1",
            onmounted: move |e| {
                spawn(async move {
                    let _ = e.set_focus(true).await;
                });
            },
            onkeydown: move |e| {
                if e.code() == Code::Escape {
                    e.stop_propagation();
                    finish();
                }
            },
            onclick: move |_| finish(),
            div {
                class: "wm-modal",
                onclick: move |e| e.stop_propagation(),
                div { class: "wm-modal-header",
                    div { class: "wm-row-sm",
                        Icon { kind: IconKind::ShieldCheck, size: 17 }
                        h2 { class: "wm-h2", "{lang.t(\"Welcome to WinMedic v2.3\", \"به WinMedic نسخه ۲.۳ خوش آمدید\")}" }
                    }
                    div { class: "wm-row-sm",
                        button {
                            class: if lang == Lang::En { "wm-pill-tab active" } else { "wm-pill-tab" },
                            style: "height: 26px; font-size: 11.5px; padding: 0 10px;",
                            onclick: move |_| {
                                ctx.lang.set(Lang::En);
                                ctx.persist_ui_prefs();
                            },
                            "EN"
                        }
                        button {
                            class: if lang == Lang::Fa { "wm-pill-tab active" } else { "wm-pill-tab" },
                            style: "height: 26px; font-size: 11.5px; padding: 0 10px;",
                            onclick: move |_| {
                                ctx.lang.set(Lang::Fa);
                                ctx.persist_ui_prefs();
                            },
                            "فارسی"
                        }
                        span { class: "wm-badge wm-badge-neutral wm-tabular", "{step() + 1} / 3" }
                    }
                }

                div { class: "wm-modal-body wm-stack",
                    match step() {
                        0 => rsx! {
                            h3 { class: "wm-h2", "{lang.t(\"100% Pure Rust, Local & Private\", \"کاملاً یکپارچه با Rust، محلی و خصوصی\")}" }
                            p { class: "wm-muted",
                                "{lang.t(\"WinMedic runs natively on Windows in a single Rust binary with zero telemetry and zero Node.js runtime. All scanning, cleaning, and repair stay 100% local, while optional GitHub release checks respect your auto-update setting.\", \"WinMedic به‌صورت کاملاً بومی و یکپارچه با زبان Rust اجرا می‌شود — بدون تله‌متری و بدون وابستگی Node.js. تمام اسکن، پاک‌سازی و ترمیم‌ها ۱۰۰٪ محلی انجام می‌شوند و بررسی اختیاری نسخه جدید در GitHub مطابق تنظیم شما عمل می‌کند.\")}"
                            }
                        },
                        1 => rsx! {
                            h3 { class: "wm-h2", "{lang.t(\"4-Level Safety Engine & Instant Put Back\", \"موتور ایمنی ۴ سطحی و بازگردانی فوری\")}" }
                            p { class: "wm-muted",
                                "{lang.t(\"Every file is classified as Safe, Quit First, Check, or Protected. Reversible items move to the Windows Recycle Bin and can be restored with 1-click Put Back.\", \"هر فایل در ۴ سطح ایمن، بستن برنامه، نیازمند بررسی یا محافظت‌شده دسته‌بندی می‌شود. موارد قابل بازگشت به سطل بازیافت می‌روند و با یک کلیک Put Back برمی‌گردند.\")}"
                            }
                        },
                        _ => rsx! {
                            h3 { class: "wm-h2", "{lang.t(\"Complete Storage Intelligence + Core Repair\", \"هوشمندی کامل دیسک + ترمیم هسته ویندوز\")}" }
                            p { class: "wm-muted",
                                "{lang.t(\"Index your drive in SQLite for instant exploration, reclaim gigabytes from Dev/AI artifacts, and repair Windows Core, Network & Hardware safely.\", \"درایو خود را با SQLite ایندکس کنید، گیگابایت‌ها فضای ابزارهای توسعه و AI را آزاد کنید و سلامت هسته، شبکه و سخت‌افزار ویندوز را ترمیم نمایید.\")}"
                            }
                        }
                    }
                }

                div { class: "wm-modal-footer",
                    button {
                        class: "wm-btn wm-btn-ghost wm-btn-sm",
                        onclick: move |_| finish(),
                        "{lang.t(\"Skip\", \"رد کردن\")}"
                    }
                    if step() > 0 {
                        button {
                            class: "wm-btn wm-btn-sm",
                            onclick: move |_| step.set(step().saturating_sub(1)),
                            "{lang.t(\"Back\", \"قبلی\")}"
                        }
                    }
                    if step() < 2 {
                        button {
                            class: "wm-btn wm-btn-primary wm-btn-sm",
                            onclick: move |_| step.set(step() + 1),
                            "{lang.t(\"Next\", \"بعدی\")}"
                        }
                    } else {
                        button {
                            class: "wm-btn wm-btn-primary wm-btn-sm",
                            onclick: move |_| finish(),
                            "{lang.t(\"Start Using WinMedic\", \"شروع کار با WinMedic\")}"
                        }
                    }
                }
            }
        }
    }
}

#[component]
pub fn IgnoreListModal() -> Element {
    let mut ctx = use_app_ctx();
    // Rules of Hooks: register all hooks unconditionally BEFORE early return!
    let mut rules = use_signal(Vec::<IgnoreRule>::new);
    let mut loading = use_signal(|| false);
    let mut busy = use_signal(|| false);
    let mut kind_str = use_signal(|| "path".to_string());
    let mut pattern = use_signal(String::new);
    let mut label = use_signal(String::new);

    // Refresh ignore rules off the UI thread whenever the modal opens
    use_effect(move || {
        if (ctx.ignore_modal_open)() {
            loading.set(true);
            spawn(async move {
                if let Ok(list) = tokio::task::spawn_blocking(crate::list_ignore_rules).await {
                    rules.set(list);
                }
                loading.set(false);
            });
        }
    });

    if !(ctx.ignore_modal_open)() {
        return rsx! {};
    }
    let lang = (ctx.lang)();

    rsx! {
        div {
            class: "wm-overlay",
            role: "dialog",
            aria_modal: "true",
            onclick: move |_| ctx.ignore_modal_open.set(false),
            div {
                class: "wm-modal wm-modal-lg",
                onclick: move |e| e.stop_propagation(),

                div { class: "wm-modal-header",
                    div { class: "wm-row-sm",
                        Icon { kind: IconKind::EyeOff, size: 16 }
                        h2 { class: "wm-h2", "{lang.t(\"Ignore / Whitelist Rules\", \"مدیریت فهرست نادیده‌گیری\")}" }
                    }
                    button {
                        class: "wm-btn wm-btn-ghost wm-btn-icon",
                        aria_label: "{lang.t(\"Close\", \"بستن\")}",
                        onclick: move |_| ctx.ignore_modal_open.set(false),
                        Icon { kind: IconKind::X, size: 15 }
                    }
                }

                div { class: "wm-modal-body wm-stack",
                    div { class: "wm-subcard wm-stack-sm",
                        div { class: "wm-label", "{lang.t(\"Add Ignore Rule\", \"افزودن قانون جدید\")}" }
                        div { class: "wm-row wm-wrap",
                            select {
                                class: "wm-select",
                                value: "{kind_str()}",
                                onchange: move |e| kind_str.set(e.value()),
                                option { value: "path", "{lang.t(\"Path / Folder\", \"مسیر پوشه یا فایل\")}" }
                                option { value: "registry_key", "{lang.t(\"Registry Key\", \"کلید رجیستری\")}" }
                                option { value: "issue_id", "{lang.t(\"Issue ID\", \"شناسه خطا\")}" }
                                option { value: "event_signature", "{lang.t(\"Event Signature\", \"امضای رویداد\")}" }
                            }
                            input {
                                class: "wm-input wm-grow ltr-block",
                                placeholder: lang.t("e.g. C:\\MyProjects or HKCU\\...", "مثلاً C:\\MyProjects"),
                                value: "{pattern()}",
                                oninput: move |e| pattern.set(e.value()),
                                onkeydown: move |e| {
                                    if e.code() != Code::Escape {
                                        e.stop_propagation();
                                    }
                                },
                            }
                            input {
                                class: "wm-input",
                                style: "width: 150px;",
                                placeholder: "{lang.t(\"Label (optional)\", \"برچسب (اختیاری)\")}",
                                value: "{label()}",
                                oninput: move |e| label.set(e.value()),
                                onkeydown: move |e| {
                                    if e.code() != Code::Escape {
                                        e.stop_propagation();
                                    }
                                },
                            }
                            button {
                                class: "wm-btn wm-btn-primary wm-btn-sm",
                                disabled: pattern().trim().is_empty() || busy(),
                                onclick: move |_| {
                                    let kind = match kind_str().as_str() {
                                        "registry_key" => IgnoreTargetKind::RegistryKey,
                                        "issue_id" => IgnoreTargetKind::IssueId,
                                        "event_signature" => IgnoreTargetKind::EventSignature,
                                        _ => IgnoreTargetKind::Path,
                                    };
                                    let p = pattern().trim().to_string();
                                    let l = if label().trim().is_empty() { p.clone() } else { label().trim().to_string() };
                                    let cur_lang = *ctx.lang.peek();
                                    busy.set(true);
                                    spawn(async move {
                                        let res = tokio::task::spawn_blocking(move || {
                                            crate::add_ignore_rule(kind, p, l)?;
                                            Ok::<_, String>((
                                                crate::list_ignore_rules(),
                                                crate::get_cached_scan_report(),
                                            ))
                                        })
                                        .await;
                                        match res {
                                            Ok(Ok((updated_rules, updated_rep))) => {
                                                pattern.set(String::new());
                                                label.set(String::new());
                                                rules.set(updated_rules);
                                                if let Some(rep) = updated_rep {
                                                    ctx.scan_report.set(Some(rep));
                                                }
                                                ctx.push_toast(
                                                    "success",
                                                    cur_lang.t("Ignore rule added.", "قانون نادیده‌گیری اضافه شد."),
                                                );
                                            }
                                            Ok(Err(e)) => ctx.push_toast("error", e),
                                            Err(e) => ctx.push_toast("error", format!("Ignore task error: {e}")),
                                        }
                                        busy.set(false);
                                    });
                                },
                                Icon { kind: IconKind::Plus, size: 13 }
                                span { "{lang.t(\"Add\", \"افزودن\")}" }
                            }
                        }
                    }

                    if loading() && rules().is_empty() {
                        div { class: "wm-empty",
                            "{lang.t(\"Loading ignore rules...\", \"در حال بارگذاری قوانین نادیده‌گیری...\")}"
                        }
                    } else if rules().is_empty() {
                        div { class: "wm-empty",
                            "{lang.t(\"No ignore rules configured yet.\", \"هنوز قانونی در فهرست نادیده‌گیری ثبت نشده است.\")}"
                        }
                    } else {
                        div { class: "wm-card wm-list",
                            for rule in rules() {
                                {
                                    let id = rule.id.clone();
                                    let kind_lbl = localize_ignore_kind(&rule.kind, lang);
                                    rsx! {
                                        div { key: "{rule.id}", class: "wm-list-row",
                                            div { class: "wm-grow wm-stack-sm", style: "gap: 2px;",
                                                div { class: "wm-row-sm wm-wrap",
                                                    span { style: "font-weight: 600; font-size: 13px;", "{rule.label}" }
                                                    span { class: "wm-badge wm-badge-neutral", "{kind_lbl}" }
                                                }
                                                div { class: "wm-xs wm-mono ltr-block", "{rule.pattern}" }
                                            }
                                            button {
                                                class: "wm-btn wm-btn-ghost wm-btn-xs",
                                                disabled: busy(),
                                                onclick: move |_| {
                                                    let rid = id.clone();
                                                    let cur_lang = *ctx.lang.peek();
                                                    busy.set(true);
                                                    spawn(async move {
                                                        let res = tokio::task::spawn_blocking(move || {
                                                            crate::remove_ignore_rule(rid)?;
                                                            Ok::<_, String>(crate::list_ignore_rules())
                                                        })
                                                        .await;
                                                        match res {
                                                            Ok(Ok(updated_rules)) => {
                                                                rules.set(updated_rules);
                                                                ctx.push_toast(
                                                                    "info",
                                                                    cur_lang.t(
                                                                        "Ignore rule removed. Rescan to include previously ignored items.",
                                                                        "قانون نادیده‌گیری حذف شد. برای بررسی مجدد موارد قبلی، دوباره اسکن کنید.",
                                                                    ),
                                                                );
                                                            }
                                                            Ok(Err(e)) => ctx.push_toast("error", e),
                                                            Err(e) => ctx.push_toast("error", format!("Remove rule error: {e}")),
                                                        }
                                                        busy.set(false);
                                                    });
                                                },
                                                Icon { kind: IconKind::Trash, size: 13 }
                                                span { "{lang.t(\"Remove\", \"حذف\")}" }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }

                div { class: "wm-modal-footer",
                    button {
                        class: "wm-btn wm-btn-sm",
                        onclick: move |_| ctx.ignore_modal_open.set(false),
                        "{lang.t(\"Close\", \"بستن\")}"
                    }
                }
            }
        }
    }
}
