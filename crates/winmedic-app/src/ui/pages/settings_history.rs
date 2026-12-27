use crate::automation::scheduler::AutoCleanDryRunReport;
use crate::models::RiskLevel;
use crate::safety::verdict::CleanupBatchRecord;
use crate::ui::format::{format_bytes, short_timestamp};
use crate::ui::icons::{Icon, IconKind};
use crate::ui::state::{
    use_app_ctx, FixConfirmItemSummary, FixConfirmKind, FixConfirmRequest, Lang,
};
use dioxus::prelude::*;
use uuid::Uuid;

fn localize_batch_category(cat: &str, lang: Lang) -> String {
    match cat {
        "app_caches" | "caches" => lang.t("App & Browser Caches", "کش برنامه‌ها و مرورگرها").to_string(),
        "dev_caches" => lang.t("Dev Toolchains", "کش ابزارهای توسعه").to_string(),
        "project_artifacts" => lang.t("Project Artifacts", "آرتیفکت‌های پروژه").to_string(),
        "ai_agents" => lang.t("AI Coding Agents", "ابزارهای کدنویسی AI").to_string(),
        "ai_models" => lang.t("Local AI Models", "مدل‌های محلی AI").to_string(),
        "git_worktrees" => lang.t("Git Worktrees", "شاخه‌های Git Worktree").to_string(),
        "docker" => lang.t("Docker Cache", "کش Docker").to_string(),
        "large_files" => lang.t("Large Files", "فایل‌های حجیم").to_string(),
        "duplicates" => lang.t("Duplicates", "فایل‌های تکراری").to_string(),
        "disk_explorer" | "explorer" => lang.t("Disk Explorer", "اکسپلورر دیسک").to_string(),
        "drag_drop" => lang.t("Drag & Drop", "کشیدن و رها کردن").to_string(),
        "deleted_leftovers" | "leftovers" => lang.t("App Leftovers", "باقی‌مانده برنامه‌ها").to_string(),
        "auto_clean" => lang.t("Scheduled Auto-Clean", "پاک‌سازی خودکار").to_string(),
        "cleanup" => lang.t("General Cleanup", "پاک‌سازی عمومی").to_string(),
        other => other.replace('_', " "),
    }
}

#[component]
pub fn SettingsHistoryPage(on_put_back: EventHandler<String>) -> Element {
    let mut ctx = use_app_ctx();
    let lang = (ctx.lang)();
    let mut ledger = use_signal(Vec::<CleanupBatchRecord>::new);
    let mut loading_ledger = use_signal(|| false);
    let mut expanded_batch = use_signal(|| Option::<String>::None);
    let mut dry_run = use_signal(|| Option::<AutoCleanDryRunReport>::None);
    let mut busy = use_signal(|| false);
    let mut restoring_batch = use_signal(|| Option::<String>::None);
    let mut save_seq = use_signal(|| 0u64);
    let mut confirm_self_uninstall = use_signal(|| false);
    let mut remove_cache_and_index = use_signal(|| true);
    let mut hiber_status = use_signal(|| Option::<crate::utils::hibernation::HibernationStatus>::None);

    let reload_hibernation = move || {
        spawn(async move {
            if let Ok(st) = crate::v2_commands::query_hibernation_status_cmd().await {
                hiber_status.set(Some(st));
            }
        });
    };

    let mut reload_ledger = move || {
        loading_ledger.set(true);
        spawn(async move {
            if let Ok(list) =
                tokio::task::spawn_blocking(crate::v2_commands::list_cleanup_ledger).await
            {
                ledger.set(list);
            }
            loading_ledger.set(false);
        });
    };

    // Reload cleanup ledger & hibernation status asynchronously AFTER Put Back or Cleanup finishes
    use_effect(move || {
        let _rev = (ctx.ledger_revision)();
        reload_ledger();
        reload_hibernation();
        restoring_batch.set(None);
    });

    let settings = (ctx.settings)();
    let dark = (ctx.dark_mode)();
    let hc = (ctx.high_contrast)();

    let mut save_updated = move |next: crate::automation::settings::WinMedicSettings| {
        let seq = save_seq.peek().wrapping_add(1);
        save_seq.set(seq);
        let cur_lang = *ctx.lang.peek();
        ctx.settings.set(next.clone());
        spawn(async move {
            match crate::v2_commands::save_v2_settings(next).await {
                Ok(saved) => {
                    if *save_seq.peek() == seq {
                        ctx.settings.set(saved);
                    }
                    ctx.push_toast("success", cur_lang.t("Settings saved.", "تنظیمات ذخیره شد."));
                }
                Err(e) => {
                    if *save_seq.peek() == seq {
                        if let Ok(fallback) =
                            tokio::task::spawn_blocking(crate::v2_commands::get_v2_settings).await
                        {
                            ctx.settings.set(fallback);
                        }
                    }
                    ctx.push_toast("error", e);
                }
            }
        });
    };

    rsx! {
        div { class: "wm-container",
            // 1. Cleanup History & Instant Put Back
            div { class: "wm-card-pad wm-stack",
                div { class: "wm-between wm-wrap",
                    div {
                        h2 { class: "wm-h2", "{lang.t(\"Cleanup History & Recycle Bin Put Back\", \"تاریخچه پاک‌سازی و بازگردانی (Put Back)\")}" }
                        div { class: "wm-xs", "{lang.t(\"Restore any Recycle Bin batch back to its original path — strictly never overwrites newer files.\", \"بازگردانی هر دسته از سطل بازیافت به مسیر اصلی — هرگز فایل جدیدتر را رونویسی نمی‌کند.\")}" }
                    }
                    div { class: "wm-row-sm",
                        button {
                            class: "wm-btn wm-btn-sm",
                            onclick: move |_| ctx.year_recap_open.set(true),
                            Icon { kind: IconKind::Calendar, size: 14 }
                            span { "{lang.t(\"Year Recap\", \"گزارش سالانه\")}" }
                        }
                        button {
                            class: "wm-btn wm-btn-ghost wm-btn-sm",
                            disabled: loading_ledger(),
                            aria_label: "{lang.t(\"Refresh cleanup history\", \"بروزرسانی تاریخچه پاک‌سازی\")}",
                            onclick: move |_| reload_ledger(),
                            Icon { kind: IconKind::Refresh, size: 14, class: if loading_ledger() { "wm-spin" } else { "" } }
                        }
                    }
                }

                if loading_ledger() && ledger().is_empty() {
                    div { class: "wm-small", "{lang.t(\"Loading cleanup history...\", \"در حال بارگذاری تاریخچه پاک‌سازی...\")}" }
                } else if ledger().is_empty() {
                    div { class: "wm-small", "{lang.t(\"No cleanup batches recorded yet.\", \"هنوز سابقه پاک‌سازی ثبت نشده است.\")}" }
                } else {
                    div { class: "wm-list",
                        for batch in ledger() {
                            {
                                let bid = batch.batch_id.clone();
                                let bid_toggle = bid.clone();
                                let is_open = expanded_batch().as_deref() == Some(bid.as_str());
                                let is_restoring = restoring_batch().as_deref() == Some(bid.as_str());
                                let all_restored = batch.restored_count >= batch.items.len() && !batch.items.is_empty();
                                let cat_lbl = localize_batch_category(&batch.category, lang);
                                rsx! {
                                    div { key: "{batch.batch_id}", style: "border-bottom: 1px solid var(--wm-border-subtle);",
                                        div { class: "wm-list-row", style: "padding-inline: 0;",
                                            button {
                                                class: "wm-btn wm-btn-ghost wm-btn-icon",
                                                style: "width: 24px; height: 24px;",
                                                aria_label: "{lang.t(\"Toggle batch items\", \"نمایش جزئیات دسته\")}",
                                                onclick: move |_| {
                                                    if expanded_batch().as_deref() == Some(bid_toggle.as_str()) {
                                                        expanded_batch.set(None);
                                                    } else {
                                                        expanded_batch.set(Some(bid_toggle.clone()));
                                                    }
                                                },
                                                Icon {
                                                    kind: if is_open { IconKind::ChevronDown } else { IconKind::ChevronRight },
                                                    size: 14,
                                                    class: if is_open { "" } else { "wm-rtl-flip" },
                                                }
                                            }
                                            div { class: "wm-grow",
                                                div { class: "wm-row-sm wm-wrap",
                                                    span { style: "font-weight: 600;", "{cat_lbl}" }
                                                    span { class: "wm-badge wm-badge-neutral", "{batch.items.len()} {lang.t(\"items\", \"مورد\")}" }
                                                    if all_restored {
                                                        span { class: "wm-badge wm-badge-safe", "{lang.t(\"Restored\", \"بازگردانی‌شده\")}" }
                                                    } else if batch.restored_count > 0 {
                                                        span { class: "wm-badge wm-badge-check",
                                                            "{batch.restored_count}/{batch.items.len()} {lang.t(\"restored\", \"بازگردانی‌شده\")}"
                                                        }
                                                    }
                                                }
                                                div { class: "wm-xs wm-tabular", "{short_timestamp(&batch.timestamp)}" }
                                            }
                                            span { class: "wm-bytes-col", "{format_bytes(batch.total_bytes)}" }
                                            if !all_restored {
                                                button {
                                                    class: "wm-btn wm-btn-xs",
                                                    disabled: is_restoring,
                                                    onclick: move |_| {
                                                        restoring_batch.set(Some(bid.clone()));
                                                        on_put_back.call(bid.clone());
                                                    },
                                                    Icon { kind: IconKind::Undo, size: 12 }
                                                    span {
                                                        if is_restoring {
                                                            "{lang.t(\"Restoring...\", \"در حال بازگردانی...\")}"
                                                        } else {
                                                            "{lang.t(\"Put Back\", \"بازگردانی\")}"
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                        if is_open && !batch.items.is_empty() {
                                            div {
                                                class: "wm-issue-sublist",
                                                style: "margin-bottom: 10px;",
                                                for it in batch.items.iter() {
                                                    div { key: "{it.id}", class: "wm-issue-subrow",
                                                        div { class: "wm-grow wm-stack-sm", style: "gap: 2px;",
                                                            div { class: "wm-row-sm wm-wrap",
                                                                span { style: "font-weight: 600;", "{it.label}" }
                                                                if it.restored {
                                                                    span { class: "wm-badge wm-badge-safe", "{lang.t(\"Restored\", \"بازگردانی‌شده\")}" }
                                                                }
                                                            }
                                                            div { class: "wm-xs wm-mono wm-truncate ltr-block", "{it.original_path}" }
                                                        }
                                                        span { class: "wm-bytes-col", "{format_bytes(it.size_bytes)}" }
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

            // 2. Appearance & Accessibility
            div { class: "wm-card-pad wm-stack",
                h2 { class: "wm-h2", "{lang.t(\"Appearance & Accessibility\", \"ظاهر و دسترس‌پذیری\")}" }
                div { class: "wm-grid-3",
                    div { class: "wm-subcard wm-between",
                        span { class: "wm-small", "{lang.t(\"Dark Mode\", \"حالت تیره\")}" }
                        button {
                            class: if dark { "wm-switch on" } else { "wm-switch" },
                            role: "switch",
                            aria_checked: if dark { "true" } else { "false" },
                            aria_label: "{lang.t(\"Dark Mode\", \"حالت تیره\")}",
                            onclick: move |_| {
                                ctx.dark_mode.set(!dark);
                                ctx.persist_ui_prefs();
                            },
                            span { class: "wm-switch-knob" }
                        }
                    }
                    div { class: "wm-subcard wm-between",
                        span { class: "wm-small", "{lang.t(\"High Contrast\", \"کنتراست بالا\")}" }
                        button {
                            class: if hc { "wm-switch on" } else { "wm-switch" },
                            role: "switch",
                            aria_checked: if hc { "true" } else { "false" },
                            aria_label: "{lang.t(\"High Contrast\", \"کنتراست بالا\")}",
                            onclick: move |_| {
                                ctx.high_contrast.set(!hc);
                                ctx.persist_ui_prefs();
                            },
                            span { class: "wm-switch-knob" }
                        }
                    }
                    div { class: "wm-subcard wm-between",
                        span { class: "wm-small", "{lang.t(\"Language\", \"زبان\")}" }
                        button {
                            class: "wm-btn wm-btn-xs",
                            onclick: move |_| {
                                ctx.lang.set(if lang == Lang::En { Lang::Fa } else { Lang::En });
                                ctx.persist_ui_prefs();
                            },
                            "{lang.t(\"فارسی (RTL)\", \"English (LTR)\")}"
                        }
                    }
                }
            }

            // 3. Automation, System Tray & Task Scheduler
            div { class: "wm-card-pad wm-stack",
                div { class: "wm-between wm-wrap",
                    div {
                        h2 { class: "wm-h2", "{lang.t(\"Automation, Tray & Scheduled Auto-Clean\", \"خودکارسازی، System Tray و پاک‌سازی زمان‌بندی‌شده\")}" }
                        div { class: "wm-xs", "{lang.t(\"Zero background daemon — uses native Windows Task Scheduler and headless Rust CLI.\", \"بدون سرویس پس‌زمینه مزاحم — با Task Scheduler و CLI خالص Rust.\")}" }
                    }
                    div { class: "wm-row-sm",
                        button {
                            class: "wm-btn wm-btn-xs",
                            disabled: busy(),
                            onclick: move |_| {
                                busy.set(true);
                                spawn(async move {
                                    match crate::v2_commands::preview_auto_clean_cmd().await {
                                        Ok(r) => dry_run.set(Some(r)),
                                        Err(e) => ctx.push_toast("error", e),
                                    }
                                    busy.set(false);
                                });
                            },
                            "{lang.t(\"Preview Dry-Run\", \"پیش‌نمایش Dry-Run\")}"
                        }
                        button {
                            class: "wm-btn wm-btn-primary wm-btn-xs",
                            disabled: busy() || (ctx.is_executing)(),
                            onclick: move |_| {
                                let preview = dry_run.peek().clone();
                                let est_bytes = preview.as_ref().map(|p| p.total_reclaimable_bytes).unwrap_or(0);
                                let items: Vec<FixConfirmItemSummary> = preview
                                    .map(|p| {
                                        p.matched_items
                                            .into_iter()
                                            .take(25)
                                            .map(|it| {
                                                let lbl = format!("{} ({})", it.project_name, it.kind_label);
                                                FixConfirmItemSummary {
                                                    id: it.id,
                                                    title_en: lbl.clone(),
                                                    title_fa: lbl,
                                                    category_label_en: "Auto-Clean".to_string(),
                                                    category_label_fa: "پاک‌سازی خودکار".to_string(),
                                                    risk_level: RiskLevel::Safe,
                                                    reclaimable_bytes: it.size_bytes,
                                                    requires_admin: false,
                                                }
                                            })
                                            .collect()
                                    })
                                    .unwrap_or_default();
                                ctx.fix_confirm.set(Some(FixConfirmRequest {
                                    request_id: Uuid::new_v4().to_string(),
                                    kind: FixConfirmKind::AutoCleanNow,
                                    title_en: "Confirm Scheduled Auto-Clean Run".to_string(),
                                    title_fa: "تایید اجرای پاک‌سازی خودکار".to_string(),
                                    subtitle_en: "Moves matched stale project artifacts from enabled rules to the Windows Recycle Bin (reversible via Put Back).".to_string(),
                                    subtitle_fa: "آرتیفکت‌های قدیمی منطبق با قوانین فعال را به سطل بازیافت منتقل می‌کند (قابل بازگردانی با Put Back).".to_string(),
                                    items,
                                    total_reclaimable_bytes: est_bytes,
                                    show_restore_point_toggle: false,
                                    default_restore_point: false,
                                    show_registry_backup_toggle: false,
                                    default_registry_backup: false,
                                    requires_admin: false,
                                }));
                            },
                            "{lang.t(\"Run Auto-Clean Now\", \"اجرای Auto-Clean\")}"
                        }
                    }
                }

                div { class: "wm-grid-3",
                    {
                        let s1 = settings.clone();
                        let s2 = settings.clone();
                        let s3 = settings.clone();
                        let s4 = settings.clone();
                        let s5 = settings.clone();
                        let s5_cad = s5.scheduled_clean_cadence.clone();
                        let s6 = settings.clone();
                        let s6_gb = s6.low_space_threshold_gb;
                        rsx! {
                            div { class: "wm-subcard wm-between",
                                div {
                                    div { class: "wm-small", "{lang.t(\"System Tray Companion\", \"آیکون System Tray\")}" }
                                    div { class: "wm-xs", "{lang.t(\"Applies on next launch\", \"در اجرای بعدی اعمال می‌شود\")}" }
                                }
                                button {
                                    class: if s1.tray_enabled { "wm-switch on" } else { "wm-switch" },
                                    role: "switch",
                                    aria_checked: if s1.tray_enabled { "true" } else { "false" },
                                    onclick: move |_| {
                                        let mut next = s1.clone();
                                        next.tray_enabled = !next.tray_enabled;
                                        save_updated(next);
                                    },
                                    span { class: "wm-switch-knob" }
                                }
                            }
                            div { class: "wm-subcard wm-between",
                                span { class: "wm-small", "{lang.t(\"Explorer Context Menu\", \"منوی راست‌کلیک اکسپلورر\")}" }
                                button {
                                    class: if s2.explorer_context_menu { "wm-switch on" } else { "wm-switch" },
                                    role: "switch",
                                    aria_checked: if s2.explorer_context_menu { "true" } else { "false" },
                                    onclick: move |_| {
                                        let mut next = s2.clone();
                                        next.explorer_context_menu = !next.explorer_context_menu;
                                        save_updated(next);
                                    },
                                    span { class: "wm-switch-knob" }
                                }
                            }
                            div { class: "wm-subcard wm-between",
                                span { class: "wm-small", "{lang.t(\"Low-Space Task Alert\", \"هشدار کمبود فضای دیسک\")}" }
                                button {
                                    class: if s3.low_space_alert_enabled { "wm-switch on" } else { "wm-switch" },
                                    role: "switch",
                                    aria_checked: if s3.low_space_alert_enabled { "true" } else { "false" },
                                    onclick: move |_| {
                                        let mut next = s3.clone();
                                        next.low_space_alert_enabled = !next.low_space_alert_enabled;
                                        save_updated(next);
                                    },
                                    span { class: "wm-switch-knob" }
                                }
                            }
                            div { class: "wm-subcard wm-between",
                                span { class: "wm-small", "{lang.t(\"Scheduled Auto-Clean\", \"پاک‌سازی زمان‌بندی‌شده\")}" }
                                button {
                                    class: if s4.scheduled_clean_enabled { "wm-switch on" } else { "wm-switch" },
                                    role: "switch",
                                    aria_checked: if s4.scheduled_clean_enabled { "true" } else { "false" },
                                    onclick: move |_| {
                                        let mut next = s4.clone();
                                        next.scheduled_clean_enabled = !next.scheduled_clean_enabled;
                                        save_updated(next);
                                    },
                                    span { class: "wm-switch-knob" }
                                }
                            }
                            div { class: "wm-subcard wm-between",
                                span { class: "wm-small", "{lang.t(\"Schedule Cadence\", \"دوره زمان‌بندی\")}" }
                                select {
                                    class: "wm-select",
                                    style: "height: 28px; font-size: 12px;",
                                    value: "{s5_cad}",
                                    onchange: move |e| {
                                        let mut next = s5.clone();
                                        next.scheduled_clean_cadence = e.value();
                                        save_updated(next);
                                    },
                                    option {
                                        value: "weekly",
                                        selected: s5_cad.eq_ignore_ascii_case("weekly"),
                                        "{lang.t(\"Weekly\", \"هفتگی\")}"
                                    }
                                    option {
                                        value: "monthly",
                                        selected: s5_cad.eq_ignore_ascii_case("monthly"),
                                        "{lang.t(\"Monthly\", \"ماهانه\")}"
                                    }
                                }
                            }
                        {
                            let s_watch = settings.clone();
                            let s_idle = settings.clone();
                            let s_wk = settings.clone();
                            rsx! {
                                div { class: "wm-subcard wm-between",
                                    span { class: "wm-small", "{lang.t(\"Real-Time Uninstall Leftover Watcher\", \"پایش لحظه‌ای بقایای حذف برنامه\")}" }
                                    button {
                                        class: if s_watch.leftover_watcher_enabled { "wm-switch on" } else { "wm-switch" },
                                        role: "switch",
                                        aria_checked: if s_watch.leftover_watcher_enabled { "true" } else { "false" },
                                        onclick: move |_| {
                                            let mut next = s_watch.clone();
                                            next.leftover_watcher_enabled = !next.leftover_watcher_enabled;
                                            save_updated(next);
                                        },
                                        span { class: "wm-switch-knob" }
                                    }
                                }
                                div { class: "wm-subcard wm-between",
                                    span { class: "wm-small", "{lang.t(\"Idle & AC-Power Background Guard\", \"پایش فقط در بیکاری و برق مستقیم\")}" }
                                    button {
                                        class: if s_idle.idle_battery_guard_enabled { "wm-switch on" } else { "wm-switch" },
                                        role: "switch",
                                        aria_checked: if s_idle.idle_battery_guard_enabled { "true" } else { "false" },
                                        onclick: move |_| {
                                            let mut next = s_idle.clone();
                                            next.idle_battery_guard_enabled = !next.idle_battery_guard_enabled;
                                            save_updated(next);
                                        },
                                        span { class: "wm-switch-knob" }
                                    }
                                }
                                div { class: "wm-subcard wm-between",
                                    span { class: "wm-small", "{lang.t(\"Weekly Cache Reminder (>= 1 GB)\", \"یادآور هفتگی کش‌ها (بالای ۱ گیگ)\")}" }
                                    div { class: "wm-row-sm",
                                        button {
                                            class: "wm-btn wm-btn-ghost wm-btn-xs",
                                            onclick: move |_| {
                                                let cur_lang = *ctx.lang.peek();
                                                spawn(async move {
                                                    match crate::v2_commands::snooze_reminders_24h_cmd().await {
                                                        Ok(saved) => {
                                                            ctx.settings.set(saved);
                                                            ctx.push_toast("info", cur_lang.t("Reminders snoozed for 24 hours.", "یادآورها تا ۲۴ ساعت آینده به تعویق افتادند."));
                                                        }
                                                        Err(e) => ctx.push_toast("error", e),
                                                    }
                                                });
                                            },
                                            "{lang.t(\"Snooze 24h\", \"تعویق ۲۴س\")}"
                                        }
                                        button {
                                            class: if s_wk.weekly_cache_reminder_enabled { "wm-switch on" } else { "wm-switch" },
                                            role: "switch",
                                            aria_checked: if s_wk.weekly_cache_reminder_enabled { "true" } else { "false" },
                                            onclick: move |_| {
                                                let mut next = s_wk.clone();
                                                next.weekly_cache_reminder_enabled = !next.weekly_cache_reminder_enabled;
                                                save_updated(next);
                                            },
                                            span { class: "wm-switch-knob" }
                                        }
                                    }
                                }
                            }
                        }
                        div { class: "wm-subcard wm-between",
                            span { class: "wm-small", "{lang.t(\"Low-Space Threshold\", \"آستانه هشدار فضا\")}" }
                                select {
                                    class: "wm-select",
                                    style: "height: 28px; font-size: 12px;",
                                    value: "{s6_gb}",
                                    onchange: move |e| {
                                        if let Ok(gb) = e.value().parse::<u64>() {
                                            let mut next = s6.clone();
                                            next.low_space_threshold_gb = gb;
                                            save_updated(next);
                                        }
                                    },
                                    for gb in [10u64, 15, 25, 50] {
                                        option {
                                            key: "{gb}",
                                            value: "{gb}",
                                            selected: s6_gb == gb,
                                            "{gb} GB"
                                        }
                                    }
                                }
                            }
                        }
                    }
                }

                // Per-artifact auto-clean rules with editable min_age_days
                div { class: "wm-list",
                    for (idx, rule) in settings.auto_clean_rules.iter().enumerate() {
                        {
                            let s_rule = settings.clone();
                            let s_age = settings.clone();
                            let cur_age = rule.min_age_days;
                            rsx! {
                                div { key: "{rule.id}", class: "wm-list-row", style: "padding-inline: 0;",
                                    div { class: "wm-grow",
                                        div { style: "font-weight: 500; font-size: 13px;", "{lang.t(&rule.label_en, &rule.label_fa)}" }
                                        div { class: "wm-xs",
                                            "{lang.t(\"Minimum idle age\", \"حداقل قدمت غیرفعال\")}: {cur_age} {lang.t(\"days\", \"روز\")}"
                                        }
                                    }
                                    select {
                                        class: "wm-select",
                                        style: "height: 26px; font-size: 11.5px;",
                                        value: "{cur_age}",
                                        onchange: move |e| {
                                            if let Ok(days) = e.value().parse::<u64>() {
                                                let mut next = s_age.clone();
                                                if let Some(r) = next.auto_clean_rules.get_mut(idx) {
                                                    r.min_age_days = days;
                                                }
                                                save_updated(next);
                                            }
                                        },
                                        for d in [7u64, 14, 30, 60, 90] {
                                            option {
                                                key: "{d}",
                                                value: "{d}",
                                                selected: cur_age == d,
                                                "{d} {lang.t(\"days\", \"روز\")}"
                                            }
                                        }
                                    }
                                    button {
                                        class: if rule.enabled { "wm-switch on" } else { "wm-switch" },
                                        role: "switch",
                                        aria_checked: if rule.enabled { "true" } else { "false" },
                                        onclick: move |_| {
                                            let mut next = s_rule.clone();
                                            if let Some(r) = next.auto_clean_rules.get_mut(idx) {
                                                r.enabled = !r.enabled;
                                            }
                                            save_updated(next);
                                        },
                                        span { class: "wm-switch-knob" }
                                    }
                                }
                            }
                        }
                    }
                }

                if let Some(dr) = dry_run.read().clone() {
                    div { class: "wm-stack-sm",
                        div { class: "wm-banner wm-banner-quit",
                            Icon { kind: IconKind::CheckCircle, size: 15 }
                            span {
                                {lang.t("Dry-Run Preview:", "پیش‌نمایش:")}
                                " {dr.matched_items.len()} "
                                {lang.t("item(s)", "مورد")}
                                " • "
                                span { class: "ltr-block", "{format_bytes(dr.total_reclaimable_bytes)}" }
                            }
                        }
                        if !dr.matched_items.is_empty() {
                            div { class: "wm-issue-sublist",
                                for item in dr.matched_items.iter().take(30) {
                                    div { key: "{item.artifact_path}", class: "wm-issue-subrow",
                                        div { class: "wm-grow wm-stack-sm", style: "gap: 2px;",
                                            div { style: "font-weight: 600;", "{item.project_name} ({item.kind_label})" }
                                            div { class: "wm-xs wm-mono wm-truncate ltr-block", "{item.artifact_path}" }
                                        }
                                        span { class: "wm-bytes-col", "{format_bytes(item.size_bytes)}" }
                                    }
                                }
                            }
                        }
                    }
                }
            }

            // 4. Custom Scan Roots (Project Roots & Extra Large-File Folders)
            div { class: "wm-grid-2",
                {
                    let s_proj_add = settings.clone();
                    let s_extra_add = settings.clone();
                    rsx! {
                        div { class: "wm-card-pad wm-stack-sm",
                            div { class: "wm-between",
                                div {
                                    h2 { class: "wm-h2", "{lang.t(\"Custom Code Project Roots\", \"پوشه‌های پروژه کدنویسی\")}" }
                                    div { class: "wm-xs", "{lang.t(\"Scanned by Dev & AI Tools and Auto-Clean.\", \"توسط بخش توسعه و AI و Auto-Clean اسکن می‌شوند.\")}" }
                                }
                                button {
                                    class: "wm-btn wm-btn-xs",
                                    onclick: move |_| {
                                        let base = s_proj_add.clone();
                                        spawn(async move {
                                            if let Some(folder) = rfd::AsyncFileDialog::new().pick_folder().await {
                                                let p = folder.path().to_string_lossy().to_string();
                                                let mut next = base.clone();
                                                if !next.project_roots.iter().any(|x| x.eq_ignore_ascii_case(&p)) {
                                                    next.project_roots.push(p);
                                                    save_updated(next);
                                                }
                                            }
                                        });
                                    },
                                    Icon { kind: IconKind::Plus, size: 12 }
                                    span { "{lang.t(\"Add\", \"افزودن\")}" }
                                }
                            }
                            if settings.project_roots.is_empty() {
                                div { class: "wm-xs", "{lang.t(\"Using default code directories (Desktop, Documents, Projects, Code, repos).\", \"در حال استفاده از پوشه‌های پیش‌فرض کدنویسی.\")}" }
                            } else {
                                div { class: "wm-list",
                                    for root in settings.project_roots.iter() {
                                        {
                                            let r_rem = root.clone();
                                            let s_rem = settings.clone();
                                            rsx! {
                                                div { key: "{root}", class: "wm-list-row", style: "padding-inline: 0; padding-block: 7px;",
                                                    span { class: "wm-xs wm-mono wm-truncate wm-grow ltr-block", "{root}" }
                                                    button {
                                                        class: "wm-btn wm-btn-ghost wm-btn-icon",
                                                        style: "width: 24px; height: 24px;",
                                                        aria_label: "{lang.t(\"Remove folder\", \"حذف پوشه\")}",
                                                        onclick: move |_| {
                                                            let mut next = s_rem.clone();
                                                            next.project_roots.retain(|x| !x.eq_ignore_ascii_case(&r_rem));
                                                            save_updated(next);
                                                        },
                                                        Icon { kind: IconKind::X, size: 12 }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }

                        div { class: "wm-card-pad wm-stack-sm",
                            div { class: "wm-between",
                                div {
                                    h2 { class: "wm-h2", "{lang.t(\"Extra Large-File / Duplicate Folders\", \"پوشه‌های اضافی فایل‌های حجیم و تکراری\")}" }
                                    div { class: "wm-xs", "{lang.t(\"Included alongside Downloads, Documents, Videos, etc.\", \"در کنار Downloads، Documents و Videos اسکن می‌شوند.\")}" }
                                }
                                button {
                                    class: "wm-btn wm-btn-xs",
                                    onclick: move |_| {
                                        let base = s_extra_add.clone();
                                        spawn(async move {
                                            if let Some(folder) = rfd::AsyncFileDialog::new().pick_folder().await {
                                                let p = folder.path().to_string_lossy().to_string();
                                                let mut next = base.clone();
                                                if !next.extra_scan_folders.iter().any(|x| x.eq_ignore_ascii_case(&p)) {
                                                    next.extra_scan_folders.push(p);
                                                    save_updated(next);
                                                }
                                            }
                                        });
                                    },
                                    Icon { kind: IconKind::Plus, size: 12 }
                                    span { "{lang.t(\"Add\", \"افزودن\")}" }
                                }
                            }
                            if settings.extra_scan_folders.is_empty() {
                                div { class: "wm-xs", "{lang.t(\"No extra folders configured.\", \"پوشه اضافی تنظیم نشده است.\")}" }
                            } else {
                                div { class: "wm-list",
                                    for folder in settings.extra_scan_folders.iter() {
                                        {
                                            let f_rem = folder.clone();
                                            let s_rem = settings.clone();
                                            rsx! {
                                                div { key: "{folder}", class: "wm-list-row", style: "padding-inline: 0; padding-block: 7px;",
                                                    span { class: "wm-xs wm-mono wm-truncate wm-grow ltr-block", "{folder}" }
                                                    button {
                                                        class: "wm-btn wm-btn-ghost wm-btn-icon",
                                                        style: "width: 24px; height: 24px;",
                                                        aria_label: "{lang.t(\"Remove folder\", \"حذف پوشه\")}",
                                                        onclick: move |_| {
                                                            let mut next = s_rem.clone();
                                                            next.extra_scan_folders.retain(|x| !x.eq_ignore_ascii_case(&f_rem));
                                                            save_updated(next);
                                                        },
                                                        Icon { kind: IconKind::X, size: 12 }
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

            // 5. Profile Export/Import & Fresh Windows 11 Safe Preset
            div { class: "wm-card-pad wm-stack",
                div { class: "wm-between wm-wrap",
                    div {
                        h2 { class: "wm-h2", "{lang.t(\"Profile Backup & Fresh Windows 11 Preset\", \"پشتیبان پروفایل و پکیج تازه‌نصب ویندوز ۱۱\")}" }
                        div { class: "wm-xs",
                            "{lang.t(\"Export or import your settings, whitelist, and debloat selections as JSON, or apply recommended safe Windows 11 defaults in one click.\", \"تنظیمات، لیست امن و انتخاب‌های بهینه‌سازی را به‌صورت فایل JSON خروجی/ورودی بگیرید یا پکیج ایمن تازه‌نصب ویندوز ۱۱ را با یک کلیک اعمال کنید.\")}"
                        }
                    }
                    div { class: "wm-row-sm wm-wrap",
                        button {
                            class: "wm-btn wm-btn-sm",
                            disabled: busy(),
                            onclick: move |_| {
                                let cur_lang = *ctx.lang.peek();
                                spawn(async move {
                                    if let Some(file) = rfd::AsyncFileDialog::new()
                                        .set_file_name("winmedic-profile.json")
                                        .add_filter("WinMedic Profile", &["json"])
                                        .save_file()
                                        .await
                                    {
                                        let p = file.path().to_string_lossy().to_string();
                                        match crate::v2_commands::export_profile_cmd(p).await {
                                            Ok(()) => ctx.push_toast("success", cur_lang.t("Profile exported successfully.", "پروفایل با موفقیت ذخیره شد.")),
                                            Err(e) => ctx.push_toast("error", e),
                                        }
                                    }
                                });
                            },
                            Icon { kind: IconKind::Download, size: 13 }
                            span { "{lang.t(\"Export Profile (.json)\", \"خروجی پروفایل (.json)\")}" }
                        }
                        button {
                            class: "wm-btn wm-btn-sm",
                            disabled: busy(),
                            onclick: move |_| {
                                let cur_lang = *ctx.lang.peek();
                                spawn(async move {
                                    if let Some(file) = rfd::AsyncFileDialog::new()
                                        .add_filter("WinMedic Profile", &["json"])
                                        .pick_file()
                                        .await
                                    {
                                        let p = file.path().to_string_lossy().to_string();
                                        match crate::v2_commands::import_profile_cmd(p).await {
                                            Ok(bundle) => {
                                                ctx.settings.set(bundle.settings);
                                                ctx.cached_debloat.set(None);
                                                ctx.push_toast("success", cur_lang.t("Profile imported and applied.", "پروفایل با موفقیت بازیابی و اعمال شد."));
                                            }
                                            Err(e) => ctx.push_toast("error", e),
                                        }
                                    }
                                });
                            },
                            Icon { kind: IconKind::Upload, size: 13 }
                            span { "{lang.t(\"Import Profile (.json)\", \"ورودی پروفایل (.json)\")}" }
                        }
                        button {
                            class: "wm-btn wm-btn-primary wm-btn-sm",
                            disabled: busy(),
                            onclick: move |_| {
                                busy.set(true);
                                let cur_lang = *ctx.lang.peek();
                                spawn(async move {
                                    match crate::v2_commands::apply_fresh_win11_preset_cmd().await {
                                        Ok((saved, deb)) => {
                                            ctx.settings.set(saved);
                                            ctx.cached_debloat.set(None);
                                            let msg = if cur_lang.is_fa() {
                                                format!("پکیج تازه‌نصب ویندوز ۱۱ اعمال شد ({} بهینه‌سازی حریم خصوصی فعال شد).", deb.succeeded.len())
                                            } else {
                                                format!("Fresh Windows 11 preset applied ({} privacy tweaks enabled).", deb.succeeded.len())
                                            };
                                            ctx.push_toast("success", msg);
                                        }
                                        Err(e) => ctx.push_toast("error", e),
                                    }
                                    busy.set(false);
                                });
                            },
                            Icon { kind: IconKind::Sparkles, size: 13 }
                            span { "{lang.t(\"Apply Fresh Win11 Preset\", \"اعمال پکیج تازه‌نصب ویندوز ۱۱\")}" }
                        }
                    }
                }
            }

            // 6. Windows Hibernation Control (hiberfil.sys) & Manual Update Check
            div { class: "wm-grid-2",
                div { class: "wm-card-pad wm-stack-sm",
                    div { class: "wm-between wm-wrap",
                        div {
                            h2 { class: "wm-h2", "{lang.t(\"Windows Hibernation (hiberfil.sys)\", \"مدیریت Hibernation ویندوز (hiberfil.sys)\")}" }
                            div { class: "wm-xs",
                                "{lang.t(\"Uses official Windows powercfg with On-Demand UAC. Turn off to reclaim 6–16 GB, reduce by ~40% while keeping Fast Startup, or re-enable anytime.\", \"با دستور رسمی powercfg و تایید UAC لحظه‌ای. خاموش‌کردن ۶ تا ۱۶ گیگ فضا آزاد می‌کند، حالت فشرده ~۴۰٪ کم می‌کند و هر زمان قابل روشن‌کردن است.\")}"
                            }
                        }
                        if let Some(ref hs) = hiber_status() {
                            span {
                                class: if hs.enabled { "wm-badge wm-badge-check ltr-block" } else { "wm-badge wm-badge-safe" },
                                if hs.enabled {
                                    "{format_bytes(hs.hiberfil_bytes)}"
                                } else {
                                    "{lang.t(\"Off (0 B)\", \"خاموش (۰ B)\")}"
                                }
                            }
                        }
                    }
                    div { class: "wm-row-sm wm-wrap",
                        for (mode, en, fa, cls) in [
                            ("off", "Turn Off (Free All)", "خاموش کامل", "wm-btn wm-btn-danger wm-btn-xs"),
                            ("reduced", "Reduce (~40%, Fast Startup)", "فشرده (~۴۰٪)", "wm-btn wm-btn-xs"),
                            ("on", "Turn On", "روشن مجدد", "wm-btn wm-btn-xs"),
                        ] {
                            {
                                let m = mode.to_string();
                                rsx! {
                                    button {
                                        key: "{mode}",
                                        class: "{cls}",
                                        disabled: busy(),
                                        onclick: move |_| {
                                            busy.set(true);
                                            let m_run = m.clone();
                                            let cur_lang = *ctx.lang.peek();
                                            spawn(async move {
                                                match crate::v2_commands::set_hibernation_mode_cmd(m_run).await {
                                                    Ok((en_m, fa_m)) => {
                                                        ctx.push_toast("success", if cur_lang.is_fa() { fa_m } else { en_m });
                                                        if let Ok(st) = crate::v2_commands::query_hibernation_status_cmd().await {
                                                            hiber_status.set(Some(st));
                                                        }
                                                    }
                                                    Err(e) => ctx.push_toast("error", e),
                                                }
                                                busy.set(false);
                                            });
                                        },
                                        "{lang.t(en, fa)}"
                                    }
                                }
                            }
                        }
                    }
                }

                {
                    let s_upd = settings.clone();
                    let checking_updates = (ctx.is_checking_updates)();
                    let current_update_status = ctx.update_status.read().clone();
                    rsx! {
                        div { class: "wm-card-pad wm-stack-sm",
                            div { class: "wm-between wm-wrap",
                                div {
                                    h2 { class: "wm-h2", "{lang.t(\"Updates & Local Crash Log\", \"بروزرسانی و گزارش کرش محلی\")}" }
                                    div { class: "wm-xs",
                                        "{lang.t(\"All scanning, cleaning, and repair stay 100% local with zero telemetry. Optional GitHub release checks (ImNotJavad/WinMedic) respect Auto-Check Updates. Unexpected crashes are saved locally to %LOCALAPPDATA%\\\\WinMedic\\\\crash.log (never sent).\", \"تمام اسکن، پاک‌سازی و ترمیم‌ها ۱۰۰٪ محلی و بدون تله‌متری انجام می‌شوند. بررسی اختیاری نسخه جدید در GitHub (ImNotJavad/WinMedic) مطابق تنظیم بررسی خودکار عمل می‌کند و گزارش کرش‌ها فقط محلی ذخیره می‌شوند.\")}"
                                    }
                                }
                                span { class: "wm-badge wm-badge-neutral ltr-block", "v{env!(\"CARGO_PKG_VERSION\")}" }
                            }
                            div { class: "wm-subcard wm-between",
                                span { class: "wm-small", "{lang.t(\"Auto-Check GitHub Releases on Startup\", \"بررسی خودکار نسخه جدید هنگام اجرا\")}" }
                                button {
                                    class: if s_upd.auto_check_updates { "wm-switch on" } else { "wm-switch" },
                                    role: "switch",
                                    aria_checked: if s_upd.auto_check_updates { "true" } else { "false" },
                                    aria_label: "{lang.t(\"Auto-Check GitHub Releases on Startup\", \"بررسی خودکار نسخه جدید هنگام اجرا\")}",
                                    onclick: move |_| {
                                        let mut next = s_upd.clone();
                                        next.auto_check_updates = !next.auto_check_updates;
                                        save_updated(next);
                                    },
                                    span { class: "wm-switch-knob" }
                                }
                            }
                            div { class: "wm-row-sm wm-wrap",
                                button {
                                    class: "wm-btn wm-btn-sm",
                                    disabled: checking_updates,
                                    onclick: move |_| {
                                        if *ctx.is_checking_updates.peek() {
                                            return;
                                        }
                                        ctx.is_checking_updates.set(true);
                                        let cur_lang = *ctx.lang.peek();
                                        spawn(async move {
                                            match crate::v2_commands::check_for_updates_cmd().await {
                                                Ok(res) => {
                                                    if res.update_available {
                                                        ctx.update_alert_dismissed.set(false);
                                                    }
                                                    ctx.update_status.set(Some(res));
                                                }
                                                Err(e) => {
                                                    ctx.push_toast(
                                                        "error",
                                                        if cur_lang.is_fa() {
                                                            format!("بررسی نسخه جدید ناموفق بود: {e}")
                                                        } else {
                                                            format!("Update check failed: {e}")
                                                        },
                                                    );
                                                }
                                            }
                                            ctx.is_checking_updates.set(false);
                                        });
                                    },
                                    Icon { kind: IconKind::Refresh, size: 13, class: if checking_updates { "wm-spin" } else { "" } }
                                    span { "{lang.t(\"Check for Updates\", \"بررسی نسخه جدید\")}" }
                                }
                                if let Some(ref ur) = current_update_status {
                                    if ur.update_available {
                                        {
                                            let url_for_btn = ur.release_url.clone();
                                            rsx! {
                                                button {
                                                    class: "wm-btn wm-btn-primary wm-btn-sm",
                                                    onclick: move |_| {
                                                        let url = url_for_btn.clone();
                                                        let cur_lang = *ctx.lang.peek();
                                                        spawn(async move {
                                                            match tokio::task::spawn_blocking(move || {
                                                                crate::v2_commands::open_external_url_cmd(url)
                                                            })
                                                            .await
                                                            {
                                                                Ok(Ok(())) => {}
                                                                Ok(Err(e)) => ctx.push_toast("error", e),
                                                                Err(e) => ctx.push_toast(
                                                                    "error",
                                                                    if cur_lang.is_fa() {
                                                                        format!("باز کردن مرورگر ناموفق بود: {e}")
                                                                    } else {
                                                                        format!("Failed to open browser: {e}")
                                                                    },
                                                                ),
                                                            }
                                                        });
                                                    },
                                                    Icon { kind: IconKind::Download, size: 13 }
                                                    span { "{lang.t(\"Open GitHub Releases\", \"باز کردن صفحه انتشار GitHub\")}" }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                            if let Some(ref ur) = current_update_status {
                                div {
                                    class: if ur.update_available { "wm-banner wm-banner-safe wm-xs" } else { "wm-xs" },
                                    "{lang.t(&ur.note_en, &ur.note_fa)}"
                                }
                            }
                        }
                    }
                }
            }

            // 7. Headless CLI Reference & Clean Self-Uninstaller
            div { class: "wm-grid-2",
                div { class: "wm-card-pad wm-stack-sm",
                    h2 { class: "wm-h2", "{lang.t(\"Headless Pure-Rust CLI\", \"رابط خط فرمان خالص Rust\")}" }
                    pre { class: "wm-code-block ltr-block",
                        "winmedic --check-space --threshold-gb 15 --json\nwinmedic --index --drive C:\\ --json\nwinmedic --who-locks C:\\path\\file --json\nwinmedic --auto-clean --dry-run --json\nwinmedic --scan --json\nwinmedic --demo"
                    }
                }
                div { class: "wm-card-pad wm-stack",
                    h2 { class: "wm-h2", "{lang.t(\"Clean Self-Uninstaller\", \"حذف تمیز آثار WinMedic\")}" }
                    div { class: "wm-xs",
                        "{lang.t(\"Removes WinMedic scheduled tasks, Explorer context menu entries, and optional SQLite index & cache files cleanly.\", \"تسک‌های زمان‌بندی‌شده، منوی راست‌کلیک و فایل‌های کش/ایندکس WinMedic را بدون هیچ اثر باقی‌مانده پاک می‌کند.\")}"
                    }
                    label { class: "wm-confirm-option",
                        input {
                            r#type: "checkbox",
                            class: "wm-checkbox",
                            checked: remove_cache_and_index(),
                            onchange: move |e| remove_cache_and_index.set(e.checked()),
                        }
                        span { class: "wm-xs",
                            "{lang.t(\"Also delete local SQLite disk index, cleanup ledger & cache files\", \"فایل ایندکس SQLite، تاریخچه پاک‌سازی و کش‌های محلی نیز حذف شوند\")}"
                        }
                    }
                    if confirm_self_uninstall() {
                        div { class: "wm-row-sm wm-wrap",
                            button {
                                class: "wm-btn wm-btn-danger wm-btn-sm",
                                disabled: busy(),
                                onclick: move |_| {
                                    let cur_lang = *ctx.lang.peek();
                                    let wipe_data = *remove_cache_and_index.peek();
                                    confirm_self_uninstall.set(false);
                                    busy.set(true);
                                    spawn(async move {
                                        match crate::v2_commands::clean_self_uninstall_cmd(wipe_data).await {
                                            Ok(rep) => {
                                                ctx.push_toast("success", if cur_lang.is_fa() { rep.message_fa } else { rep.message_en });
                                                if let Ok(fresh) = tokio::task::spawn_blocking(crate::v2_commands::get_v2_settings).await {
                                                    ctx.settings.set(fresh);
                                                }
                                                ctx.disk_breakdown.set(None);
                                                ctx.growth_report.set(None);
                                                let nl = ctx.ledger_revision.peek().wrapping_add(1);
                                                ctx.ledger_revision.set(nl);
                                            }
                                            Err(e) => ctx.push_toast("error", e),
                                        }
                                        busy.set(false);
                                    });
                                },
                                Icon { kind: IconKind::Trash, size: 13 }
                                span { "{lang.t(\"Confirm Remove Traces\", \"تایید پاک‌سازی کامل\")}" }
                            }
                            button {
                                class: "wm-btn wm-btn-ghost wm-btn-sm",
                                onclick: move |_| confirm_self_uninstall.set(false),
                                "{lang.t(\"Cancel\", \"انصراف\")}"
                            }
                        }
                    } else {
                        button {
                            class: "wm-btn wm-btn-danger wm-btn-sm",
                            style: "align-self: flex-start;",
                            disabled: busy(),
                            onclick: move |_| confirm_self_uninstall.set(true),
                            Icon { kind: IconKind::Trash, size: 13 }
                            span { "{lang.t(\"Remove WinMedic Traces\", \"پاک‌سازی آثار WinMedic\")}" }
                        }
                    }
                }
            }
        }
    }
}
