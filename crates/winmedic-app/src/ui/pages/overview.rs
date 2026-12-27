use crate::models::RiskLevel;
use crate::ui::components::disk_storage_bar::DiskStorageBar;
use crate::ui::components::safety_mark::{SafetyMark, WhatIsThisButton};
use crate::ui::format::{format_bytes, format_uptime, pct_clamped};
use crate::ui::icons::{Icon, IconKind};
use crate::ui::state::{
    use_app_ctx, FixConfirmItemSummary, FixConfirmKind, FixConfirmRequest, HealthSubTab, Lang,
    NavTab,
};
use dioxus::prelude::*;
use uuid::Uuid;

#[component]
fn HealthScoreRing(score: Option<u8>, lang: Lang) -> Element {
    let radius = 50.0_f64;
    let circumference = 2.0 * std::f64::consts::PI * radius;
    let dash_offset = match score {
        Some(s) => circumference * (1.0 - (s.min(100) as f64 / 100.0)),
        None => circumference,
    };
    let (ring_cls, status_lbl) = match score {
        None => ("wm-health-ring-fair", lang.t("Not scanned yet", "هنوز اسکن نشده")),
        Some(s) if s >= 88 => ("wm-health-ring-good", lang.t("Excellent", "عالی")),
        Some(s) if s >= 70 => ("wm-health-ring-fair", lang.t("Good", "خوب")),
        Some(s) if s >= 50 => ("wm-health-ring-warn", lang.t("Fair", "متوسط")),
        Some(_) => ("wm-health-ring-poor", lang.t("Needs Attention", "نیازمند رسیدگی")),
    };

    rsx! {
        div { class: "wm-health-ring-wrap",
            div {
                class: "wm-health-ring-box",
                role: "img",
                aria_label: "{lang.t(\"System Health Score\", \"امتیاز سلامت سیستم\")}",
                svg {
                    class: "wm-health-ring-svg",
                    view_box: "0 0 120 120",
                    circle {
                        class: "wm-health-ring-track",
                        cx: "60",
                        cy: "60",
                        r: "{radius}",
                        stroke_width: "9",
                    }
                    circle {
                        class: "wm-health-ring-arc {ring_cls}",
                        cx: "60",
                        cy: "60",
                        r: "{radius}",
                        stroke_width: "9",
                        stroke_dasharray: "{circumference:.2}",
                        stroke_dashoffset: "{dash_offset:.2}",
                    }
                }
                div { class: "wm-health-ring-center",
                    if let Some(s) = score {
                        span { class: "wm-health-ring-score {ring_cls}", "{s}" }
                        span { class: "wm-xs", "/ 100" }
                    } else {
                        span { class: "wm-health-ring-score", "—" }
                    }
                }
            }
            div { class: "wm-xs", style: "font-weight: 600;", "{status_lbl}" }
        }
    }
}

fn slimming_action_meta(
    action_kind: &str,
) -> Option<(&'static str, &'static str, &'static str, &'static str, bool, RiskLevel)> {
    match action_kind {
        "dism_cleanup" => Some((
            "DISM Clean",
            "پاک‌سازی DISM",
            "Run DISM /StartComponentCleanup",
            "اجرای پاک‌سازی مخزن WinSxS با DISM",
            true,
            RiskLevel::Moderate,
        )),
        "clean_windows_old" => Some((
            "Disk Cleanup",
            "پاک‌سازی Windows.old",
            "Launch Windows Disk Cleanup for Windows.old",
            "اجرای ابزار رسمی Disk Cleanup برای Windows.old",
            false,
            RiskLevel::Moderate,
        )),
        "clean_delivery_opt" => Some((
            "Clean Cache",
            "پاک‌سازی کش",
            "Clear Delivery Optimization Update Cache",
            "پاک‌سازی کش Delivery Optimization ویندوز",
            true,
            RiskLevel::Safe,
        )),
        "clean_crash_dumps" => Some((
            "Clean Dumps",
            "پاک‌سازی دامپ‌ها",
            "Remove Windows Kernel Crash Dumps",
            "پاک‌سازی فایل‌های دامپ کرش کرنل ویندوز",
            true,
            RiskLevel::Safe,
        )),
        "clean_driver_store" => Some((
            "Prune Drivers",
            "پاک‌سازی درایورها",
            "Remove Superseded Unbound Third-Party Drivers",
            "حذف نسخه‌های قدیمی درایورهای غیرفعال",
            true,
            RiskLevel::Moderate,
        )),
        "hibernation_reduce" => Some((
            "Reduce Size",
            "کاهش حجم",
            "Shrink hiberfil.sys (~40%) while keeping Fast Startup",
            "کاهش حدود ۴۰٪ حجم hiberfil.sys با حفظ Fast Startup",
            true,
            RiskLevel::Moderate,
        )),
        _ => None,
    }
}

#[component]
pub fn OverviewPage(
    on_scan_system: EventHandler<()>,
    on_index_drive: EventHandler<()>,
    on_safe_clean: EventHandler<()>,
) -> Element {
    let mut ctx = use_app_ctx();
    let lang = (ctx.lang)();
    let breakdown = ctx.disk_breakdown.read().clone();
    let growth = ctx.growth_report.read().clone();
    let report = ctx.scan_report.read().clone();
    let sys = ctx.system_overview.read().clone();
    let is_scanning = (ctx.is_scanning)();
    let is_indexing = (ctx.is_indexing)();
    let is_executing = (ctx.is_executing)();

    let safe_bytes = breakdown
        .as_ref()
        .map(|b| b.safe_reclaimable_bytes)
        .unwrap_or(0);
    let free_bytes = breakdown
        .as_ref()
        .map(|b| b.free_bytes)
        .or_else(|| sys.as_ref().map(|s| s.system_drive_free_bytes))
        .unwrap_or(0);
    let total_bytes = breakdown
        .as_ref()
        .map(|b| b.total_bytes)
        .or_else(|| sys.as_ref().map(|s| s.system_drive_total_bytes))
        .unwrap_or(0);

    let findings_count = report
        .as_ref()
        .map(|r| r.issues.iter().filter(|i| i.status != "fixed").count());
    let attention_count = report.as_ref().map(|r| {
        r.issues
            .iter()
            .filter(|i| i.status != "fixed" && i.severity != crate::models::Severity::Info)
            .count()
    });
    let health_score = report.as_ref().map(|r| r.health_score);

    rsx! {
        div { class: "wm-container",
            // Pending Reboot Banner (if Windows has pending restart operations)
            if sys.as_ref().map(|s| s.pending_reboot).unwrap_or(false) {
                div { class: "wm-banner wm-banner-warn",
                    Icon { kind: IconKind::AlertTriangle, size: 16 }
                    span {
                        {lang.t(
                            "Windows has a pending reboot (updates or file operations awaiting restart). Restarting is recommended before major Core or Registry repairs.",
                            "ویندوز در انتظار ریستارت است (آپدیت‌ها یا عملیات سیستمی در صف راه‌اندازی مجدد هستند). پیش از ترمیم‌های هسته یا رجیستری توصیه می‌شود سیستم را ریستارت کنید.",
                        )}
                    }
                }
            }

            // 1. Hero Storage Card
            div { class: "wm-card-pad wm-stack",
                div { class: "wm-between wm-wrap",
                    div { class: "wm-stack-sm", style: "gap: 4px;",
                        div { class: "wm-label", "{lang.t(\"Available Space\", \"فضای آزاد دیسک\")}" }
                        div { class: "wm-row", style: "align-items: baseline;",
                            span { class: "wm-hero-metric ltr-block",
                                if total_bytes > 0 { "{format_bytes(free_bytes)}" } else { "—" }
                            }
                            if total_bytes > 0 {
                                span { class: "wm-small wm-tabular",
                                    "{lang.t(\"of\", \"از\")} "
                                    span { class: "ltr-block", "{format_bytes(total_bytes)}" }
                                }
                            }
                            if (ctx.lifetime_freed_bytes)() > 0 {
                                span { class: "wm-badge wm-badge-safe ltr-block", style: "margin-inline-start: 8px;",
                                    "{lang.t(\"All-time freed\", \"کل فضای آزادشده\")}: {format_bytes((ctx.lifetime_freed_bytes)())}"
                                }
                            }
                        }
                    }

                    div { class: "wm-row-sm wm-wrap",
                        button {
                            class: "wm-btn wm-btn-sm",
                            disabled: is_indexing,
                            onclick: move |_| on_index_drive.call(()),
                            Icon { kind: IconKind::HardDrive, size: 14, class: if is_indexing { "wm-spin" } else { "" } }
                            span {
                                if is_indexing {
                                    "{lang.t(\"Indexing...\", \"در حال ایندکس...\")}"
                                } else {
                                    "{lang.t(\"Index Drive\", \"ایندکس کل دیسک\")}"
                                }
                            }
                        }
                        button {
                            class: "wm-btn wm-btn-primary wm-btn-sm",
                            disabled: is_scanning,
                            onclick: move |_| on_scan_system.call(()),
                            Icon { kind: IconKind::Refresh, size: 14, class: if is_scanning { "wm-spin" } else { "" } }
                            span {
                                if is_scanning {
                                    "{lang.t(\"Scanning...\", \"در حال اسکن...\")}"
                                } else {
                                    "{lang.t(\"Scan System\", \"اسکن سیستم\")}"
                                }
                            }
                        }
                    }
                }

                if let Some(bd) = breakdown.clone() {
                    DiskStorageBar { breakdown: bd }
                } else {
                    div { class: "wm-small",
                        "{lang.t(\"Scan or index this drive for exact folder-level maps and growth tracking.\", \"برای نقشه دقیق پوشه‌ها و ردیابی رشد فضا، اسکن یا ایندکس درایو را اجرا کنید.\")}"
                    }
                }
            }

            // 2. Safe Reclaimable Strip
            div { class: "wm-card-pad wm-between wm-wrap",
                div { class: "wm-stack-sm", style: "gap: 4px;",
                    div { class: "wm-row-sm wm-wrap",
                        span { class: "wm-badge wm-badge-safe",
                            Icon { kind: IconKind::CheckCircle, size: 12 }
                            span { "{lang.t(\"Safe\", \"ایمن\")}" }
                        }
                        h2 { class: "wm-h2", "{lang.t(\"Can Be Cleaned Safely\", \"فضای ایمن قابل پاک‌سازی\")}" }
                        if safe_bytes > 0 {
                            span { class: "wm-stat-value ltr-block", style: "margin-inline-start: 8px;", "{format_bytes(safe_bytes)}" }
                        }
                    }
                    div { class: "wm-small",
                        "{lang.t(\"Review and clean verified safe caches, temp files, and dev artifacts with confirmation.\", \"پاک‌سازی ایمن کش‌ها، فایل‌های تمپ و کش‌های توسعه همراه با پنجره تایید و بکاپ.\")}"
                    }
                }
                button {
                    class: "wm-btn wm-btn-sm",
                    disabled: is_scanning || is_executing,
                    onclick: move |_| on_safe_clean.call(()),
                    Icon { kind: IconKind::Sparkles, size: 14 }
                    span { "{lang.t(\"Clean Safe Items\", \"پاک‌سازی موارد ایمن\")}" }
                }
            }

            // 3. Lower 2-column Bento: Hidden in System Data + System Health/Specs + What Grew
            div { class: "wm-grid-2", style: "align-items: start;",
                // Left: Hidden in System Data & Slimming Actions
                div { class: "wm-card-pad wm-stack",
                    div { class: "wm-between wm-wrap",
                        div {
                            h2 { class: "wm-h2", "{lang.t(\"Hidden in System Data\", \"فضای پنهان سیستم ویندوز\")}" }
                            div { class: "wm-xs",
                                "{lang.t(\"Transparent breakdown of WinSxS, Shadow Copies, Hibernate, Crash Dumps & Driver Store.\", \"تفکیک شفاف WinSxS، نقاط بازیابی، Hibernate، دامپ کرش و مخزن درایورها.\")}"
                            }
                        }
                        button {
                            class: "wm-btn wm-btn-xs",
                            disabled: is_executing,
                            onclick: move |_| {
                                ctx.fix_confirm.set(Some(FixConfirmRequest {
                                    request_id: Uuid::new_v4().to_string(),
                                    kind: FixConfirmKind::DismCleanup,
                                    title_en: "DISM Component Store Cleanup".to_string(),
                                    title_fa: "پاک‌سازی مخزن WinSxS با DISM".to_string(),
                                    subtitle_en: "Runs official `DISM /Online /Cleanup-Image /StartComponentCleanup` with live progress.".to_string(),
                                    subtitle_fa: "اجرای دستور رسمی `DISM /StartComponentCleanup` با نمایش پیشرفت زنده.".to_string(),
                                    items: vec![FixConfirmItemSummary {
                                        id: "sys_winsxs".to_string(),
                                        title_en: "Windows Component Store (WinSxS)".to_string(),
                                        title_fa: "مخزن کامپوننت‌های ویندوز (WinSxS)".to_string(),
                                        category_label_en: "System Slimming".to_string(),
                                        category_label_fa: "سبک‌سازی سیستم".to_string(),
                                        risk_level: RiskLevel::Moderate,
                                        reclaimable_bytes: 0,
                                        requires_admin: true,
                                    }],
                                    total_reclaimable_bytes: 0,
                                    show_restore_point_toggle: false,
                                    default_restore_point: false,
                                    show_registry_backup_toggle: false,
                                    default_registry_backup: false,
                                    requires_admin: true,
                                }));
                            },
                            Icon { kind: IconKind::Terminal, size: 12 }
                            span { "{lang.t(\"DISM Clean\", \"پاک‌سازی DISM\")}" }
                        }
                    }

                    if let Some(bd) = breakdown.as_ref() {
                        if !bd.system_data_items.is_empty() {
                            div { class: "wm-list",
                                for item in bd.system_data_items.iter() {
                                    {
                                        let kb_id = match item.id.as_str() {
                                            "sys_winsxs" => Some("sys_winsxs"),
                                            "sys_installer" => Some("sys_installer"),
                                            "sys_hiber_page" | "sys_hiberfil" | "sys_pagefile" | "sys_swapfile" => Some("sys_hiber_page"),
                                            "sys_shadow_copies" => Some("sys_shadow_copies"),
                                            "sys_windows_old" => Some("sys_windows_old"),
                                            _ => None,
                                        };
                                        let action_kind = item.action_kind.clone();
                                        let action_meta = slimming_action_meta(&action_kind);
                                        let item_title_en = item.name_en.clone();
                                        let item_title_fa = item.name_fa.clone();
                                        let item_hint_bytes = item.reclaimable_hint_bytes;
                                        let item_id = item.id.clone();
                                        rsx! {
                                            div { key: "{item.id}", class: "wm-list-row", style: "padding-inline: 0;",
                                                div { class: "wm-grow wm-stack-sm", style: "gap: 2px;",
                                                    div { class: "wm-row-sm wm-wrap",
                                                        span { style: "font-weight: 600; font-size: 12.5px;", "{lang.t(&item.name_en, &item.name_fa)}" }
                                                        SafetyMark { verdict: item.verdict.clone() }
                                                        if let Some(kid) = kb_id {
                                                            WhatIsThisButton { knowledge_id: kid.to_string() }
                                                        }
                                                    }
                                                    div { class: "wm-xs", "{lang.t(&item.explanation_en, &item.explanation_fa)}" }
                                                }
                                                span { class: "wm-bytes-col", "{format_bytes(item.size_bytes)}" }
                                                if action_kind == "manage_restore_points" {
                                                    button {
                                                        class: "wm-btn wm-btn-ghost wm-btn-xs",
                                                        onclick: move |_| {
                                                            ctx.health_subtab.set(HealthSubTab::Backups);
                                                            ctx.active_tab.set(NavTab::WindowsHealth);
                                                        },
                                                        "{lang.t(\"Manage\", \"مدیریت\")}"
                                                    }
                                                } else if let Some((btn_en, btn_fa, sub_en, sub_fa, req_admin, risk)) = action_meta {
                                                    button {
                                                        class: "wm-btn wm-btn-xs",
                                                        disabled: is_executing,
                                                        onclick: move |_| {
                                                            let kind = if action_kind == "dism_cleanup" {
                                                                FixConfirmKind::DismCleanup
                                                            } else {
                                                                FixConfirmKind::SystemSlimming {
                                                                    action_kind: action_kind.clone(),
                                                                }
                                                            };
                                                            ctx.fix_confirm.set(Some(FixConfirmRequest {
                                                                request_id: Uuid::new_v4().to_string(),
                                                                kind,
                                                                title_en: item_title_en.clone(),
                                                                title_fa: item_title_fa.clone(),
                                                                subtitle_en: sub_en.to_string(),
                                                                subtitle_fa: sub_fa.to_string(),
                                                                items: vec![FixConfirmItemSummary {
                                                                    id: item_id.clone(),
                                                                    title_en: item_title_en.clone(),
                                                                    title_fa: item_title_fa.clone(),
                                                                    category_label_en: "System Slimming".to_string(),
                                                                    category_label_fa: "سبک‌سازی سیستم".to_string(),
                                                                    risk_level: risk.clone(),
                                                                    reclaimable_bytes: item_hint_bytes,
                                                                    requires_admin: req_admin,
                                                                }],
                                                                total_reclaimable_bytes: item_hint_bytes,
                                                                show_restore_point_toggle: false,
                                                                default_restore_point: false,
                                                                show_registry_backup_toggle: false,
                                                                default_registry_backup: false,
                                                                requires_admin: req_admin,
                                                            }));
                                                        },
                                                        "{lang.t(btn_en, btn_fa)}"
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

                // Right stack: Windows Health Ring + System Specs + What Grew
                div { class: "wm-stack",
                    // Windows Health & Live System Specs Card
                    div { class: "wm-card-pad wm-stack",
                        div { class: "wm-between wm-wrap",
                            div { class: "wm-row-sm",
                                Icon { kind: IconKind::ShieldCheck, size: 16 }
                                h2 { class: "wm-h2", "{lang.t(\"Windows Health & System Specs\", \"سلامت ویندوز و مشخصات سیستم\")}" }
                            }
                            div { class: "wm-row-sm",
                                button {
                                    class: "wm-btn wm-btn-ghost wm-btn-xs",
                                    onclick: move |_| {
                                        ctx.health_subtab.set(HealthSubTab::Registry);
                                        ctx.active_tab.set(NavTab::WindowsHealth);
                                    },
                                    "{lang.t(\"Registry\", \"رجیستری\")}"
                                }
                                button {
                                    class: "wm-btn wm-btn-ghost wm-btn-xs",
                                    onclick: move |_| {
                                        ctx.health_subtab.set(HealthSubTab::Leftovers);
                                        ctx.active_tab.set(NavTab::WindowsHealth);
                                    },
                                    "{lang.t(\"Leftovers\", \"باقی‌مانده‌ها\")}"
                                }
                                button {
                                    class: "wm-btn wm-btn-ghost wm-btn-xs",
                                    onclick: move |_| ctx.active_tab.set(NavTab::WindowsHealth),
                                    "{lang.t(\"Open →\", \"باز کردن ←\")}"
                                }
                            }
                        }

                        div { class: "wm-row-lg wm-wrap",
                            HealthScoreRing { score: health_score, lang }
                            div { class: "wm-grow wm-stack-sm",
                                div { class: "wm-grid-2",
                                    div { class: "wm-subcard",
                                        div { class: "wm-xs", "{lang.t(\"Findings\", \"موارد یافت‌شده\")}" }
                                        div { class: "wm-stat-value",
                                            match findings_count {
                                                Some(n) => format!("{n}"),
                                                None => "—".to_string(),
                                            }
                                        }
                                    }
                                    div { class: "wm-subcard",
                                        div { class: "wm-xs", "{lang.t(\"Needs Attention\", \"نیازمند توجه\")}" }
                                        div { class: "wm-stat-value",
                                            match attention_count {
                                                Some(n) => format!("{n}"),
                                                None => "—".to_string(),
                                            }
                                        }
                                    }
                                }

                                if let Some(s) = sys.as_ref() {
                                    {
                                        let ram_pct = pct_clamped(s.used_ram_bytes, s.total_ram_bytes);
                                        let drv_used = s.system_drive_total_bytes.saturating_sub(s.system_drive_free_bytes);
                                        let drv_pct = pct_clamped(drv_used, s.system_drive_total_bytes);
                                        rsx! {
                                            div { class: "wm-subcard wm-stack-sm", style: "gap: 6px;",
                                                div { class: "wm-between wm-wrap",
                                                    div { class: "wm-row", style: "gap: 6px; align-items: center; flex-wrap: wrap;",
                                                        span { class: "wm-xs ltr-block", style: "font-weight: 600; color: var(--wm-text-primary);",
                                                            "{s.os_name} {s.os_version} (Build {s.os_build})"
                                                        }
                                                        if !s.os_arch.is_empty() {
                                                            span { class: "wm-badge wm-badge-neutral ltr-block", "{s.os_arch}" }
                                                        }
                                                        if s.is_server {
                                                            span { class: "wm-badge wm-badge-quit", "Server" }
                                                        }
                                                        if let Some(ref wv) = s.webview2_version {
                                                            span { class: "wm-badge wm-badge-neutral ltr-block", "WebView2 {wv}" }
                                                        }
                                                    }
                                                    span { class: "wm-xs",
                                                        "{lang.t(\"Uptime\", \"کارکرد\")}: {format_uptime(s.uptime_seconds, lang.is_fa())}"
                                                    }
                                                }
                                                div { class: "wm-xs ltr-block wm-truncate",
                                                    "{s.cpu_brand} • {s.cpu_cores} {lang.t(\"cores\", \"هسته\")} • {s.hostname}"
                                                }
                                                div { class: "wm-stack-sm", style: "gap: 3px;",
                                                    div { class: "wm-between wm-xs",
                                                        span { "{lang.t(\"Memory (RAM)\", \"حافظه رم (RAM)\")}" }
                                                        span { class: "wm-tabular ltr-block",
                                                            "{format_bytes(s.used_ram_bytes)} / {format_bytes(s.total_ram_bytes)} ({ram_pct:.0}%)"
                                                        }
                                                    }
                                                    div { class: "wm-progress-track",
                                                        div { class: "wm-progress-fill", style: "width: {ram_pct:.1}%;" }
                                                    }
                                                }
                                                div { class: "wm-stack-sm", style: "gap: 3px;",
                                                    div { class: "wm-between wm-xs",
                                                        span { "{lang.t(\"System Drive\", \"درایو سیستم\")}" }
                                                        span { class: "wm-tabular ltr-block",
                                                            "{format_bytes(drv_used)} / {format_bytes(s.system_drive_total_bytes)} ({drv_pct:.0}%)"
                                                        }
                                                    }
                                                    div { class: "wm-progress-track",
                                                        div { class: "wm-progress-fill", style: "width: {drv_pct:.1}%;" }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }

                    // What Grew (7 Days)
                    div { class: "wm-card-pad wm-stack",
                        div { class: "wm-between",
                            div { class: "wm-row-sm",
                                Icon { kind: IconKind::TrendingUp, size: 16 }
                                h2 { class: "wm-h2", "{lang.t(\"What Grew (7 Days)\", \"چه پوشه‌هایی رشد کردند (۷ روز)\")}" }
                            }
                            button {
                                class: "wm-btn wm-btn-ghost wm-btn-xs",
                                onclick: move |_| ctx.active_tab.set(NavTab::DiskExplorer),
                                span { "{lang.t(\"Explorer →\", \"اکسپلورر ←\")}" }
                            }
                        }

                        if let Some(gr) = growth.as_ref() {
                            if gr.items.is_empty() {
                                div { class: "wm-small",
                                    "{lang.t(\"Daily folder snapshots (>20 MB) record automatically whenever you index your drive. After two snapshots, growing folders appear here without double-counting.\", \"اسنپ‌شات روزانه پوشه‌های بالای ۲۰ مگابایت هنگام ایندکس ذخیره می‌شود. پس از ثبت دو اسنپ‌شات، پوشه‌های در حال رشد بدون شمارش تکراری اینجا نمایش داده می‌شوند.\")}"
                                }
                            } else {
                                div { class: "wm-list",
                                    for entry in gr.items.iter().take(5) {
                                        div { key: "{entry.path}", class: "wm-list-row", style: "padding-inline: 0;",
                                            div { class: "wm-grow wm-stack-sm", style: "gap: 2px;",
                                                div { class: "wm-truncate", style: "font-weight: 600; font-size: 12.5px;", "{entry.name}" }
                                                div { class: "wm-xs wm-mono wm-truncate ltr-block", "{entry.path}" }
                                            }
                                            span { class: "wm-badge wm-badge-hazard wm-tabular ltr-block", "+{format_bytes(entry.delta_bytes)}" }
                                        }
                                    }
                                }
                            }
                        } else {
                            div { class: "wm-small",
                                "{lang.t(\"Daily folder snapshots (>20 MB) record automatically whenever you index your drive. After two snapshots, growing folders appear here without double-counting.\", \"اسنپ‌شات روزانه پوشه‌های بالای ۲۰ مگابایت هنگام ایندکس ذخیره می‌شود. پس از ثبت دو اسنپ‌شات، پوشه‌های در حال رشد بدون شمارش تکراری اینجا نمایش داده می‌شوند.\")}"
                            }
                        }
                    }
                }
            }
        }
    }
}
