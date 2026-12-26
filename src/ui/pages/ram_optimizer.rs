use crate::scanners::ram_optimizer::{
    profile_recommended_options, select_profile_app_ids, LinkedServiceInfo, RamAppCandidate,
    RamOptimizeRequest, RamOptimizeResult, RamProfile, RamSafetyTier, SignatureStatus,
};
use crate::ui::format::format_bytes;
use crate::ui::icons::{Icon, IconKind};
use crate::ui::open_path_async;
use crate::ui::state::{use_app_ctx, Lang};
use dioxus::prelude::*;
use std::collections::HashSet;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RamFilter {
    All,
    Safe,
    Suspicious,
    Network,
    Leaking,
    Hogs,
    Active,
    Services,
    KeepRunning,
    Protected,
}

fn tier_badge_class(tier: RamSafetyTier) -> &'static str {
    match tier {
        RamSafetyTier::Safe => "wm-badge wm-badge-safe",
        RamSafetyTier::CheckFirst => "wm-badge wm-badge-check",
        RamSafetyTier::Suspicious => "wm-badge wm-badge-suspicious",
        RamSafetyTier::Protected => "wm-badge wm-badge-protected",
    }
}

fn tier_label(tier: RamSafetyTier, lang: Lang) -> &'static str {
    match tier {
        RamSafetyTier::Safe => lang.t("Safe to Close", "امن برای بستن"),
        RamSafetyTier::CheckFirst => lang.t("Check First", "نیازمند بررسی"),
        RamSafetyTier::Suspicious => lang.t("Suspicious", "مشکوک / غیرمجاز"),
        RamSafetyTier::Protected => lang.t("Protected", "قفل‌شده سیستمی"),
    }
}

fn sig_label(sig: SignatureStatus, lang: Lang) -> (&'static str, &'static str) {
    match sig {
        SignatureStatus::Signed => ("wm-badge wm-badge-safe", lang.t("Signed", "امضاشده")),
        SignatureStatus::Unsigned => ("wm-badge wm-badge-check", lang.t("Unsigned", "بدون امضا")),
        SignatureStatus::Invalid => ("wm-badge wm-badge-danger", lang.t("Invalid Sig", "امضا نامعتبر")),
        SignatureStatus::Unknown => ("wm-badge wm-badge-protected", lang.t("Unknown", "نامشخص")),
    }
}

#[component]
pub fn RamOptimizerPage() -> Element {
    let mut ctx = use_app_ctx();
    let lang = (ctx.lang)();
    let elevated = ctx
        .system_overview
        .read()
        .as_ref()
        .map(|s| s.is_admin)
        .unwrap_or_else(|| (ctx.is_elevated)());

    let mut is_loading = use_signal(|| false);
    let mut is_optimizing = use_signal(|| false);
    let mut is_restoring = use_signal(|| false);
    let mut svc_busy = use_signal(String::new);
    let mut filter = use_signal(|| RamFilter::All);
    let mut search = use_signal(String::new);
    let mut selected_apps = use_signal(HashSet::<String>::new);
    let mut selected_services = use_signal(HashSet::<String>::new);
    let mut expanded_apps = use_signal(HashSet::<String>::new);
    let mut show_confirm = use_signal(|| false);
    let mut opt_stop_linked = use_signal(|| true);
    let mut opt_set_manual = use_signal(|| false);
    let mut opt_force_headless = use_signal(|| true);
    let mut opt_flush_standby = use_signal(|| false);
    let mut opt_trim_bg = use_signal(|| false);
    let mut last_result = use_signal(|| Option::<RamOptimizeResult>::None);
    let mut error_msg = use_signal(|| Option::<String>::None);
    let mut auto_watch = use_signal(|| false);
    let mut guard_busy = use_signal(|| false);

    let mut run_scan = move || {
        if *is_loading.peek() {
            return;
        }
        is_loading.set(true);
        error_msg.set(None);
        spawn(async move {
            match crate::v2_commands::scan_ram_optimizer_cmd().await {
                Ok(rep) => {
                    ctx.is_elevated.set(rep.is_admin);
                    ctx.cached_ram_report.set(Some(rep));
                }
                Err(e) => {
                    error_msg.set(Some(e.clone()));
                    ctx.push_toast("error", e);
                }
            }
            if let Ok(sess) = crate::v2_commands::load_ram_session_cmd().await {
                ctx.cached_ram_session.set(sess);
            }
            is_loading.set(false);
        });
    };

    // Load once automatically when opening this page with no cached report.
    use_effect(move || {
        if ctx.cached_ram_report.peek().is_none() && !*is_loading.peek() {
            run_scan();
        }
    });

    // Optional Auto-Watch loop (15s interval) for live Memory Leak Watcher & TCP/UDP updates.
    use_effect(move || {
        let active = auto_watch();
        if !active {
            return;
        }
        spawn(async move {
            loop {
                tokio::time::sleep(std::time::Duration::from_secs(15)).await;
                if !*auto_watch.peek() {
                    break;
                }
                if !*is_loading.peek() {
                    if let Ok(rep) = crate::v2_commands::scan_ram_optimizer_cmd().await {
                        ctx.is_elevated.set(rep.is_admin);
                        ctx.cached_ram_report.set(Some(rep));
                    }
                }
            }
        });
    });

    let mut apply_profile = move |profile: RamProfile, label_en: &'static str, label_fa: &'static str| {
        let picked = ctx.cached_ram_report.peek().as_ref().map(|rep| {
            let ids: HashSet<String> = select_profile_app_ids(profile, &rep.apps).into_iter().collect();
            let mut svcs = HashSet::new();
            for a in &rep.apps {
                if ids.contains(&a.id) {
                    for s in &a.linked_services {
                        if !s.is_protected {
                            svcs.insert(s.service_name.clone());
                        }
                    }
                }
            }
            let n = ids.len();
            let est: u64 = rep.apps.iter().filter(|a| ids.contains(&a.id)).map(|a| a.memory_bytes).sum();
            (ids, svcs, n, est, rep.is_admin)
        });
        if let Some((ids, svcs, n, est, is_adm)) = picked {
            let (stop_linked, force_hl, flush_sb, trim_bg) = profile_recommended_options(profile, is_adm);
            opt_stop_linked.set(stop_linked);
            opt_force_headless.set(force_hl);
            opt_flush_standby.set(flush_sb);
            opt_trim_bg.set(trim_bg);
            selected_apps.set(ids);
            selected_services.set(svcs);
            let cur_lang = *ctx.lang.peek();
            let msg = if cur_lang.is_fa() {
                format!("پروفایل {label_fa}: {n} برنامه انتخاب شد (حدود {}).", format_bytes(est))
            } else {
                format!("{label_en}: selected {n} app(s) (~{}).", format_bytes(est))
            };
            ctx.push_toast("info", msg);
        }
    };

    let guard_settings = ctx.settings.read().clone();

    let report_opt = ctx.cached_ram_report.read().clone();
    let session_opt = ctx.cached_ram_session.read().clone();

    let sel_app_count = selected_apps.read().len();
    let sel_svc_count = selected_services.read().len();
    let estimated_bytes: u64 = report_opt
        .as_ref()
        .map(|rep| {
            let sel = selected_apps.read();
            rep.apps
                .iter()
                .filter(|a| sel.contains(&a.id))
                .map(|a| a.memory_bytes)
                .sum()
        })
        .unwrap_or(0);

    let mut run_service_action = move |svc_name: String, action: String| {
        if !svc_busy.peek().is_empty() {
            return;
        }
        let cur_lang = *ctx.lang.peek();
        svc_busy.set(svc_name.clone());
        spawn(async move {
            match crate::v2_commands::control_single_service_cmd(svc_name, action).await {
                Ok(msg) => {
                    ctx.push_toast("success", msg);
                    if let Ok(rep) = crate::v2_commands::scan_ram_optimizer_cmd().await {
                        ctx.cached_ram_report.set(Some(rep));
                    }
                }
                Err(e) => {
                    let prefix = if cur_lang.is_fa() { "خطای سرویس: " } else { "" };
                    ctx.push_toast("error", format!("{prefix}{e}"));
                }
            }
            svc_busy.set(String::new());
        });
    };

    let run_toggle_keep = move |exe_name: String| {
        let cur_lang = *ctx.lang.peek();
        spawn(async move {
            match crate::v2_commands::toggle_ram_keep_running_cmd(exe_name).await {
                Ok(updated) => {
                    ctx.settings.set(updated);
                    if let Ok(rep) = crate::v2_commands::scan_ram_optimizer_cmd().await {
                        ctx.cached_ram_report.set(Some(rep));
                    }
                    ctx.push_toast(
                        "info",
                        cur_lang.t(
                            "Updated Keep Running whitelist.",
                            "لیست سفید «همیشه باز بماند» به‌روزرسانی شد.",
                        ),
                    );
                }
                Err(e) => ctx.push_toast("error", e),
            }
        });
    };

    rsx! {
        div { class: "wm-page wm-stack",
            // Admin notice when not elevated
            if !elevated {
                div { class: "wm-ram-warn-banner",
                    div { class: "wm-row", style: "gap: 8px; align-items: center;",
                        Icon { kind: IconKind::ShieldAlert, size: 16 }
                        span {
                            {lang.t("Standard Mode: closing user apps works now. Stopping Windows services and flushing Standby Cache require Administrator privileges.", "حالت استاندارد: بستن برنامه‌های کاربری فعال است. توقف سرویس‌های ویندوز و پاک‌سازی Standby Cache نیازمند دسترسی مدیر (Admin) است.")}
                        }
                    }
                    button {
                        class: "wm-btn wm-btn-sm",
                        onclick: move |_| {
                            spawn(async move {
                                let res = tokio::task::spawn_blocking(crate::relaunch_elevated).await;
                                if let Ok(Err(e)) = res {
                                    ctx.push_toast("error", e);
                                }
                            });
                        },
                        Icon { kind: IconKind::ShieldCheck, size: 14 }
                        span { {lang.t("Run as Admin", "اجرا با دسترسی مدیر")} }
                    }
                }
            }

            if let Some(err) = error_msg() {
                div { class: "wm-ram-warn-banner",
                    span { "{err}" }
                }
            }

            // Before / After Result Banner
            if let Some(res) = last_result() {
                div { class: "wm-ram-result-banner",
                    div { class: "wm-row", style: "justify-content: space-between; gap: 12px; flex-wrap: wrap;",
                        strong {
                            {lang.t("RAM Optimization Complete", "بهینه‌سازی رم با موفقیت انجام شد")}
                        }
                        button {
                            class: "wm-btn wm-btn-ghost wm-btn-sm",
                            onclick: move |_| last_result.set(None),
                            Icon { kind: IconKind::X, size: 14 }
                        }
                    }
                    div {
                        {
                            let used_before = res.ram_before.total_bytes.saturating_sub(res.ram_before.available_bytes);
                            let used_after = res.ram_after.total_bytes.saturating_sub(res.ram_after.available_bytes);
                            let line = if lang.is_fa() {
                                format!(
                                    "{} ← {} (آزادشده: {} | کش Standby آزادشده: {} | برنامه‌های بسته‌شده: {} | سرویس‌های متوقف‌شده: {} | پردازش‌های فشرده‌شده: {})",
                                    format_bytes(used_before),
                                    format_bytes(used_after),
                                    format_bytes(res.freed_bytes),
                                    format_bytes(res.standby_freed_bytes),
                                    res.closed_apps.len(),
                                    res.stopped_services.len(),
                                    res.trimmed_processes
                                )
                            } else {
                                format!(
                                    "{} -> {} (Freed: {} | Standby flushed: {} | Closed apps: {} | Stopped services: {} | Trimmed bg: {})",
                                    format_bytes(used_before),
                                    format_bytes(used_after),
                                    format_bytes(res.freed_bytes),
                                    format_bytes(res.standby_freed_bytes),
                                    res.closed_apps.len(),
                                    res.stopped_services.len(),
                                    res.trimmed_processes
                                )
                            };
                            rsx! { span { "{line}" } }
                        }
                    }
                    if !res.warnings.is_empty() {
                        div { class: "wm-text-xs",
                            {res.warnings.join(" • ")}
                        }
                    }
                }
            }

            // RAM Breakdown Card
            if let Some(ref rep) = report_opt {
                {
                    let mem = &rep.memory;
                    let total = mem.total_bytes.max(1) as f64;
                    let kernel = mem.kernel_paged_bytes.saturating_add(mem.kernel_nonpaged_bytes);
                    let p_active = (mem.active_bytes as f64 / total * 100.0).clamp(0.0, 100.0);
                    let p_kernel = (kernel as f64 / total * 100.0).clamp(0.0, 100.0);
                    let p_standby = (mem.standby_cache_bytes as f64 / total * 100.0).clamp(0.0, 100.0);
                    let p_free = (mem.free_bytes as f64 / total * 100.0).clamp(0.0, 100.0);
                    let used_total = mem.total_bytes.saturating_sub(mem.available_bytes);

                    rsx! {
                        div { class: "wm-card wm-stack-sm",
                            div { class: "wm-row", style: "justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 10px;",
                                div {
                                    h2 { class: "wm-card-title", {lang.t("Live Memory Breakdown", "تفکیک زنده حافظه رم")} }
                                    p { class: "wm-text-xs wm-text-secondary",
                                        {format!("{} / {} ({:.1}%) • {}: {} / {}", format_bytes(used_total), format_bytes(mem.total_bytes), mem.used_percent, lang.t("Commit", "کامیت"), format_bytes(mem.commit_used_bytes), format_bytes(mem.commit_limit_bytes))}
                                    }
                                }
                                div { class: "wm-text-xs wm-text-tertiary",
                                    {format!("{}: {}ms", lang.t("Scan", "اسکن"), rep.duration_ms)}
                                }
                            }

                            div { class: "wm-ram-bar",
                                div { class: "wm-ram-seg wm-ram-seg-active", style: "width: {p_active:.2}%;", title: format!("{}: {}", lang.t("Active", "فعال"), format_bytes(mem.active_bytes)) }
                                div { class: "wm-ram-seg wm-ram-seg-kernel", style: "width: {p_kernel:.2}%;", title: format!("{}: {}", lang.t("Kernel", "هسته"), format_bytes(kernel)) }
                                div { class: "wm-ram-seg wm-ram-seg-standby", style: "width: {p_standby:.2}%;", title: format!("{}: {}", lang.t("Standby Cache", "کش آماده"), format_bytes(mem.standby_cache_bytes)) }
                                div { class: "wm-ram-seg wm-ram-seg-free", style: "width: {p_free:.2}%;", title: format!("{}: {}", lang.t("Free", "آزاد"), format_bytes(mem.free_bytes)) }
                            }

                            div { class: "wm-ram-legend",
                                span { class: "wm-row", style: "gap: 5px; align-items: center;",
                                    span { class: "wm-ram-dot wm-ram-seg-active" }
                                    {format!("{}: {}", lang.t("Active", "فعال"), format_bytes(mem.active_bytes))}
                                }
                                span { class: "wm-row", style: "gap: 5px; align-items: center;",
                                    span { class: "wm-ram-dot wm-ram-seg-kernel" }
                                    {format!("{}: {}", lang.t("Kernel (Paged + Non-Paged)", "هسته"), format_bytes(kernel))}
                                }
                                span { class: "wm-row", style: "gap: 5px; align-items: center;",
                                    span { class: "wm-ram-dot wm-ram-seg-standby" }
                                    {format!("{}: {}", lang.t("Standby Cache", "کش آماده"), format_bytes(mem.standby_cache_bytes))}
                                }
                                span { class: "wm-row", style: "gap: 5px; align-items: center;",
                                    span { class: "wm-ram-dot wm-ram-seg-free" }
                                    {format!("{}: {}", lang.t("Free", "آزاد"), format_bytes(mem.free_bytes))}
                                }
                            }
                        }

                        // 4 KPI Cards
                        div { class: "wm-grid-4",
                            div { class: "wm-kpi-card",
                                div { class: "wm-kpi-label", {lang.t("In Use", "رم مصرفی")} }
                                div { class: "wm-kpi-value", "{format_bytes(used_total)}" }
                                div { class: "wm-kpi-sub", {format!("{:.1}% {} {}", mem.used_percent, lang.t("of", "از"), format_bytes(mem.total_bytes))} }
                            }
                            div { class: "wm-kpi-card",
                                div { class: "wm-kpi-label", {lang.t("Standby Cache", "کش Standby")} }
                                div { class: "wm-kpi-value", "{format_bytes(mem.standby_cache_bytes)}" }
                                div { class: "wm-kpi-sub", {lang.t("Flushable with Admin", "قابل تخلیه با Admin")} }
                            }
                            div { class: "wm-kpi-card",
                                div { class: "wm-kpi-label", {lang.t("Safe to Reclaim", "قابل آزادسازی امن")} }
                                div { class: "wm-kpi-value", "{format_bytes(rep.safe_reclaimable_bytes)}" }
                                div { class: "wm-kpi-sub", {lang.t("Idle background apps", "برنامه‌های پس‌زمینه غیرضروری")} }
                            }
                            div { class: "wm-kpi-card",
                                div { class: "wm-kpi-label", {lang.t("Services / Suspicious / Leaks", "سرویس / مشکوک / نشت")} }
                                div { class: "wm-kpi-value", "{rep.stoppable_services_count} / {rep.suspicious_count} / {rep.leaking_count}" }
                                div { class: "wm-kpi-sub", {format!("{} {} • {} {}", rep.running_services_count, lang.t("services", "سرویس"), rep.external_network_apps_count, lang.t("net apps", "متصل به شبکه"))} }
                            }
                        }

                        if !rep.top_cpu_hogs.is_empty() || !rep.top_disk_hogs.is_empty() || !rep.top_gpu_hogs.is_empty() {
                            div { class: "wm-hog-strip",
                                if !rep.top_cpu_hogs.is_empty() {
                                    div { class: "wm-subcard wm-stack-sm", style: "gap: 4px;",
                                        div { class: "wm-label", {lang.t("Top CPU Hogs", "پرمصرف‌ترین CPU")} }
                                        for h in rep.top_cpu_hogs.iter().take(3) {
                                            div { key: "cpu-{h.app_id}", class: "wm-between wm-text-xs",
                                                span { class: "wm-truncate", "{h.display_name}" }
                                                span { class: "wm-badge wm-badge-check ltr-block", "{lang.t(&h.detail_en, &h.detail_fa)}" }
                                            }
                                        }
                                    }
                                }
                                if !rep.top_disk_hogs.is_empty() {
                                    div { class: "wm-subcard wm-stack-sm", style: "gap: 4px;",
                                        div { class: "wm-label", {lang.t("Top Disk I/O Hogs", "پرمصرف‌ترین دیسک")} }
                                        for h in rep.top_disk_hogs.iter().take(3) {
                                            div { key: "disk-{h.app_id}", class: "wm-between wm-text-xs",
                                                span { class: "wm-truncate", "{h.display_name}" }
                                                span { class: "wm-badge wm-badge-io ltr-block", "{lang.t(&h.detail_en, &h.detail_fa)}" }
                                            }
                                        }
                                    }
                                }
                                if !rep.top_gpu_hogs.is_empty() {
                                    div { class: "wm-subcard wm-stack-sm", style: "gap: 4px;",
                                        div { class: "wm-label", {lang.t("Top GPU Memory Hogs", "پرمصرف‌ترین حافظه GPU")} }
                                        for h in rep.top_gpu_hogs.iter().take(3) {
                                            div { key: "gpu-{h.app_id}", class: "wm-between wm-text-xs",
                                                span { class: "wm-truncate", "{h.display_name}" }
                                                span { class: "wm-badge wm-badge-net ltr-block", "{lang.t(&h.detail_en, &h.detail_fa)}" }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }

            // Smart Performance Profiles + Action Bar
            div { class: "wm-card wm-stack-sm",
                div { class: "wm-between wm-wrap",
                    div { class: "wm-row", style: "gap: 6px; flex-wrap: wrap; align-items: center;",
                        span { class: "wm-text-xs wm-text-secondary", style: "font-weight: 600;",
                            {lang.t("Profiles:", "پروفایل‌ها:")}
                        }
                        button {
                            class: "wm-btn wm-btn-sm",
                            disabled: report_opt.is_none() || is_optimizing(),
                            onclick: move |_| apply_profile(RamProfile::MinimalRam, "Minimal RAM", "حداقل رم"),
                            Icon { kind: IconKind::Sparkles, size: 14 }
                            span { {lang.t("Minimal RAM", "حداقل رم")} }
                        }
                        button {
                            class: "wm-btn wm-btn-sm",
                            disabled: report_opt.is_none() || is_optimizing(),
                            onclick: move |_| apply_profile(RamProfile::GameMode, "Game Mode", "حالت گیم"),
                            Icon { kind: IconKind::Activity, size: 14 }
                            span { {lang.t("Game Mode", "حالت گیم")} }
                        }
                        button {
                            class: "wm-btn wm-btn-sm",
                            disabled: report_opt.is_none() || is_optimizing(),
                            onclick: move |_| apply_profile(RamProfile::AiCoding, "AI & Coding", "هوش مصنوعی و کدنویسی"),
                            Icon { kind: IconKind::Code, size: 14 }
                            span { {lang.t("AI & Coding", "AI و کدنویسی")} }
                        }
                        button {
                            class: "wm-btn wm-btn-sm",
                            disabled: report_opt.is_none() || is_optimizing(),
                            onclick: move |_| apply_profile(RamProfile::BatterySaver, "Battery Saver", "صرفه‌جویی باتری"),
                            Icon { kind: IconKind::Power, size: 14 }
                            span { {lang.t("Battery Saver", "باتری")} }
                        }
                    }

                    div { class: "wm-row", style: "gap: 6px; flex-wrap: wrap; align-items: center;",
                        label { class: "wm-row wm-text-xs", style: "gap: 5px; align-items: center; cursor: pointer;",
                            input {
                                r#type: "checkbox",
                                checked: auto_watch(),
                                oninput: move |e| auto_watch.set(e.checked()),
                            }
                            span { {lang.t("Auto-Watch (15s)", "پایش زنده (۱۵ث)")} }
                        }
                        button {
                            class: "wm-btn wm-btn-sm",
                            disabled: is_loading(),
                            onclick: move |_| run_scan(),
                            Icon { kind: IconKind::Refresh, size: 14, class: if is_loading() { "wm-spin" } else { "" } }
                            span { {lang.t("Refresh", "اسکن مجدد")} }
                        }
                    }
                }

                div { class: "wm-row", style: "gap: 8px; flex-wrap: wrap; align-items: center;",
                    button {
                        class: "wm-btn wm-btn-primary",
                        disabled: is_optimizing() || (sel_app_count == 0 && sel_svc_count == 0 && !opt_flush_standby() && !opt_trim_bg()),
                        onclick: move |_| show_confirm.set(!show_confirm()),
                        Icon { kind: IconKind::Memory, size: 15 }
                        span {
                            if sel_app_count > 0 || sel_svc_count > 0 {
                                {
                                    if lang.is_fa() {
                                        format!("بهینه‌سازی موارد انتخاب‌شده ({sel_app_count} برنامه • ~{})", format_bytes(estimated_bytes))
                                    } else {
                                        format!("Optimize Selected ({sel_app_count} apps • ~{})", format_bytes(estimated_bytes))
                                    }
                                }
                            } else {
                                {lang.t("Optimize RAM", "بهینه‌سازی رم")}
                            }
                        }
                    }

                    if let Some(ref sess) = session_opt {
                        if !sess.stopped_services.is_empty() {
                            button {
                                class: "wm-btn",
                                disabled: is_restoring(),
                                onclick: move |_| {
                                    is_restoring.set(true);
                                    let cur_lang = *ctx.lang.peek();
                                    spawn(async move {
                                        match crate::v2_commands::restore_ram_session_cmd().await {
                                            Ok(r) => {
                                                if r.session_cleared {
                                                    ctx.cached_ram_session.set(None);
                                                }
                                                let msg = if cur_lang.is_fa() {
                                                    format!("{} سرویس بازیابی شد.", r.restored_services.len())
                                                } else {
                                                    format!("Restored {} service(s).", r.restored_services.len())
                                                };
                                                ctx.push_toast(if r.failed_services.is_empty() { "success" } else { "info" }, msg);
                                                if let Ok(rep) = crate::v2_commands::scan_ram_optimizer_cmd().await {
                                                    ctx.cached_ram_report.set(Some(rep));
                                                }
                                            }
                                            Err(e) => ctx.push_toast("error", e),
                                        }
                                        is_restoring.set(false);
                                    });
                                },
                                Icon { kind: IconKind::Undo, size: 15 }
                                span {
                                    {
                                        if lang.is_fa() {
                                            format!("بازگردانی نشست ({} سرویس)", sess.stopped_services.len())
                                        } else {
                                            format!("Restore Session ({} svc)", sess.stopped_services.len())
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }

            // Auto RAM Guard Card (Tray & Background Safe Trim)
            div { class: "wm-guard-card wm-between wm-wrap",
                div { class: "wm-row", style: "gap: 10px; flex-wrap: wrap; align-items: center;",
                    label { class: "wm-row", style: "gap: 6px; align-items: center; cursor: pointer;",
                        input {
                            r#type: "checkbox",
                            checked: guard_settings.auto_ram_guard_enabled,
                            oninput: move |e| {
                                let mut s = ctx.settings.peek().clone();
                                s.auto_ram_guard_enabled = e.checked();
                                ctx.settings.set(s.clone());
                                spawn(async move {
                                    if let Err(err) = crate::v2_commands::save_v2_settings(s).await {
                                        ctx.push_toast("error", err);
                                    }
                                });
                            },
                        }
                        strong { class: "wm-text-xs", {lang.t("Auto RAM Guard", "نگهبان خودکار رم")} }
                    }
                    span { class: "wm-text-xs wm-text-secondary",
                        {lang.t("Threshold:", "آستانه:")}
                    }
                    select {
                        class: "wm-select wm-text-xs",
                        value: "{guard_settings.auto_ram_guard_threshold_pct}",
                        onchange: move |e| {
                            if let Ok(v) = e.value().parse::<u8>() {
                                let mut s = ctx.settings.peek().clone();
                                s.auto_ram_guard_threshold_pct = v;
                                ctx.settings.set(s.clone());
                                spawn(async move {
                                    let _ = crate::v2_commands::save_v2_settings(s).await;
                                });
                            }
                        },
                        for pct in [75u8, 80, 85, 90] {
                            option { value: "{pct}", selected: guard_settings.auto_ram_guard_threshold_pct == pct, "{pct}%" }
                        }
                    }
                    span { class: "wm-text-xs wm-text-secondary",
                        {lang.t("Cooldown:", "فاصله:")}
                    }
                    select {
                        class: "wm-select wm-text-xs",
                        value: "{guard_settings.auto_ram_guard_cooldown_mins}",
                        onchange: move |e| {
                            if let Ok(v) = e.value().parse::<u32>() {
                                let mut s = ctx.settings.peek().clone();
                                s.auto_ram_guard_cooldown_mins = v;
                                ctx.settings.set(s.clone());
                                spawn(async move {
                                    let _ = crate::v2_commands::save_v2_settings(s).await;
                                });
                            }
                        },
                        for m in [5u32, 10, 15, 30] {
                            option { value: "{m}", selected: guard_settings.auto_ram_guard_cooldown_mins == m, "{m}m" }
                        }
                    }
                    label { class: "wm-row wm-text-xs", style: "gap: 5px; align-items: center; cursor: pointer;",
                        input {
                            r#type: "checkbox",
                            checked: guard_settings.auto_ram_guard_flush_standby,
                            disabled: !elevated,
                            oninput: move |e| {
                                let mut s = ctx.settings.peek().clone();
                                s.auto_ram_guard_flush_standby = e.checked();
                                ctx.settings.set(s.clone());
                                spawn(async move {
                                    let _ = crate::v2_commands::save_v2_settings(s).await;
                                });
                            },
                        }
                        span { {lang.t("Flush Standby (Admin)", "تخلیه Standby")} }
                    }
                }
                div { class: "wm-row", style: "gap: 6px; flex-wrap: wrap;",
                    button {
                        class: "wm-btn wm-btn-sm",
                        disabled: guard_busy(),
                        onclick: move |_| {
                            guard_busy.set(true);
                            let cur_lang = *ctx.lang.peek();
                            spawn(async move {
                                match crate::v2_commands::flush_standby_elevated_cmd().await {
                                    Ok((ok, freed, msg_en, msg_fa)) => {
                                        let m = if cur_lang.is_fa() {
                                            format!("{msg_fa} ({})", format_bytes(freed))
                                        } else {
                                            format!("{msg_en} ({})", format_bytes(freed))
                                        };
                                        ctx.push_toast(if ok { "success" } else { "info" }, m);
                                        if let Ok(rep) = crate::v2_commands::scan_ram_optimizer_cmd().await {
                                            ctx.cached_ram_report.set(Some(rep));
                                        }
                                    }
                                    Err(e) => ctx.push_toast("error", e),
                                }
                                guard_busy.set(false);
                            });
                        },
                        Icon { kind: IconKind::Activity, size: 14 }
                        span {
                            if elevated {
                                {lang.t("Flush Standby", "تخلیه Standby")}
                            } else {
                                {lang.t("Flush Standby (UAC)", "تخلیه Standby (UAC)")}
                            }
                        }
                    }
                    button {
                        class: "wm-btn wm-btn-sm",
                        disabled: guard_busy(),
                        onclick: move |_| {
                            guard_busy.set(true);
                            let flush_sb = ctx.settings.peek().auto_ram_guard_flush_standby;
                            let cur_lang = *ctx.lang.peek();
                            spawn(async move {
                                match crate::v2_commands::run_auto_ram_guard_now_cmd(true, 0, flush_sb).await {
                                    Ok(Some(res)) => {
                                        let msg = if cur_lang.is_fa() {
                                            format!("نگهبان امن اجرا شد: {} آزاد شد ({} پردازش).", format_bytes(res.freed_bytes), res.trimmed_processes)
                                        } else {
                                            format!("Safe Guard trimmed {} bg process(es) ({} freed).", res.trimmed_processes, format_bytes(res.freed_bytes))
                                        };
                                        ctx.push_toast("success", msg);
                                        last_result.set(Some(res));
                                        if let Ok(rep) = crate::v2_commands::scan_ram_optimizer_cmd().await {
                                            ctx.cached_ram_report.set(Some(rep));
                                        }
                                    }
                                    Ok(None) => {}
                                    Err(e) => ctx.push_toast("error", e),
                                }
                                guard_busy.set(false);
                            });
                        },
                        Icon { kind: IconKind::ShieldCheck, size: 14 }
                        span { {lang.t("Safe Trim Now", "فشرده‌سازی امن همین الان")} }
                    }
                }
            }

            // Inline Confirmation & Strategy Options Panel
            if show_confirm() {
                div { class: "wm-ram-opts",
                    div { class: "wm-row", style: "justify-content: space-between; align-items: center;",
                        strong { {lang.t("Optimization Options & Confirmation", "تنظیمات و تایید بهینه‌سازی رم")} }
                        button {
                            class: "wm-btn wm-btn-ghost wm-btn-sm",
                            onclick: move |_| show_confirm.set(false),
                            Icon { kind: IconKind::X, size: 14 }
                        }
                    }
                    div { class: "wm-ram-opt-grid",
                        label { class: "wm-row", style: "gap: 6px; align-items: center; cursor: pointer;",
                            input { r#type: "checkbox", checked: opt_stop_linked(), oninput: move |e| opt_stop_linked.set(e.checked()) }
                            span { class: "wm-text-xs", {lang.t("Stop linked non-protected services", "توقف سرویس‌های وابسته غیراصلی")} }
                        }
                        label { class: "wm-row", style: "gap: 6px; align-items: center; cursor: pointer;",
                            input { r#type: "checkbox", checked: opt_set_manual(), oninput: move |e| opt_set_manual.set(e.checked()) }
                            span { class: "wm-text-xs", {lang.t("Set stopped services to Manual (reversible)", "تغییر استارت سرویس به دستی (قابل بازگردانی)")} }
                        }
                        label { class: "wm-row", style: "gap: 6px; align-items: center; cursor: pointer;",
                            input { r#type: "checkbox", checked: opt_force_headless(), oninput: move |e| opt_force_headless.set(e.checked()) }
                            span { class: "wm-text-xs", {lang.t("Terminate headless background PIDs", "بستن کامل پردازش‌های بی‌ پنجره پس‌زمینه")} }
                        }
                        label { class: "wm-row", style: "gap: 6px; align-items: center; cursor: pointer;",
                            input { r#type: "checkbox", checked: opt_flush_standby(), disabled: !elevated, oninput: move |e| opt_flush_standby.set(e.checked()) }
                            span { class: "wm-text-xs", {lang.t("Flush Standby Cache (Admin)", "تخلیه Standby Cache (نیاز به Admin)")} }
                        }
                        label { class: "wm-row", style: "gap: 6px; align-items: center; cursor: pointer;",
                            input { r#type: "checkbox", checked: opt_trim_bg(), oninput: move |e| opt_trim_bg.set(e.checked()) }
                            span { class: "wm-text-xs", {lang.t("Trim background working sets (skip foreground)", "فشرده‌سازی حافظه پس‌زمینه (به‌جز پنجره فعلی)")} }
                        }
                    }
                    div { class: "wm-row", style: "justify-content: flex-end; gap: 8px;",
                        button {
                            class: "wm-btn wm-btn-sm",
                            onclick: move |_| show_confirm.set(false),
                            {lang.t("Cancel", "انصراف")}
                        }
                        button {
                            class: "wm-btn wm-btn-primary wm-btn-sm",
                            disabled: is_optimizing(),
                            onclick: move |_| {
                                let req = RamOptimizeRequest {
                                    app_ids: selected_apps.read().iter().cloned().collect(),
                                    service_names: selected_services.read().iter().cloned().collect(),
                                    stop_linked_services: opt_stop_linked(),
                                    set_services_manual: opt_set_manual(),
                                    force_close_headless: opt_force_headless(),
                                    flush_standby_cache: opt_flush_standby() && elevated,
                                    trim_background_working_sets: opt_trim_bg(),
                                };
                                is_optimizing.set(true);
                                show_confirm.set(false);
                                let cur_lang = *ctx.lang.peek();
                                spawn(async move {
                                    match crate::v2_commands::optimize_ram_cmd(req).await {
                                        Ok(res) => {
                                            if let Some(s) = res.session.clone() {
                                                ctx.cached_ram_session.set(Some(s));
                                            }
                                            let msg = if cur_lang.is_fa() {
                                                format!("{} رم آزاد شد.", format_bytes(res.freed_bytes))
                                            } else {
                                                format!("Reclaimed {} of RAM.", format_bytes(res.freed_bytes))
                                            };
                                            ctx.push_toast("success", msg);
                                            last_result.set(Some(res));
                                            selected_apps.write().clear();
                                            selected_services.write().clear();
                                            if let Ok(rep) = crate::v2_commands::scan_ram_optimizer_cmd().await {
                                                ctx.cached_ram_report.set(Some(rep));
                                            }
                                        }
                                        Err(e) => ctx.push_toast("error", e),
                                    }
                                    is_optimizing.set(false);
                                });
                            },
                            {lang.t("Confirm & Optimize", "تایید و اجرا")}
                        }
                    }
                }
            }

            // Filter Pills & Search
            div { class: "wm-row", style: "justify-content: space-between; gap: 10px; flex-wrap: wrap; align-items: center;",
                div { class: "wm-row", style: "gap: 6px; flex-wrap: wrap;",
                    for (f, en, fa) in [
                        (RamFilter::All, "All", "همه"),
                        (RamFilter::Safe, "Safe to Close", "امن"),
                        (RamFilter::Suspicious, "Suspicious", "مشکوک"),
                        (RamFilter::Network, "Network", "شبکه"),
                        (RamFilter::Leaking, "Leaking", "نشت رم"),
                        (RamFilter::Hogs, "Resource Hogs", "پرمصرف‌ها"),
                        (RamFilter::Active, "Active Apps", "برنامه‌های فعال"),
                        (RamFilter::Services, "Services", "سرویس‌ها"),
                        (RamFilter::KeepRunning, "Keep Running", "لیست سفید"),
                        (RamFilter::Protected, "Protected", "قفل‌شده"),
                    ] {
                        {
                            let cls = if filter() == f { "wm-btn wm-btn-primary wm-btn-sm" } else { "wm-btn wm-btn-sm" };
                            rsx! {
                                button {
                                    key: "{en}",
                                    class: "{cls}",
                                    onclick: move |_| filter.set(f),
                                    "{lang.t(en, fa)}"
                                }
                            }
                        }
                    }
                }
                input {
                    class: "wm-input",
                    style: "min-width: 220px; max-width: 300px;",
                    r#type: "text",
                    placeholder: lang.t("Search apps, paths, services...", "جستجوی برنامه، مسیر، سرویس..."),
                    value: "{search()}",
                    oninput: move |e| search.set(e.value()),
                }
            }

            // Main List Area
            if is_loading() && report_opt.is_none() {
                div { class: "wm-card wm-text-secondary",
                    {lang.t("Scanning running processes, Authenticode signatures & Windows services...", "در حال اسکن پردازش‌ها، امضای دیجیتال آفلاین و سرویس‌های ویندوز...")}
                }
            } else if let Some(ref rep) = report_opt {
                {
                    let q = search().trim().to_lowercase();
                    let cur_filter = filter();

                    let visible_apps: Vec<RamAppCandidate> = if cur_filter == RamFilter::Services {
                        Vec::new()
                    } else {
                        rep.apps
                            .iter()
                            .filter(|a| {
                                let match_filter = match cur_filter {
                                    RamFilter::All => true,
                                    RamFilter::Safe => a.safety_tier == RamSafetyTier::Safe && !a.is_keep_running,
                                    RamFilter::Suspicious => a.safety_tier == RamSafetyTier::Suspicious,
                                    RamFilter::Network => a.external_connections_count > 0 || !a.network_endpoints.is_empty(),
                                    RamFilter::Leaking => a.is_potential_leak,
                                    RamFilter::Hogs => {
                                        a.cpu_percent >= 2.0
                                            || a.disk_read_bytes.saturating_add(a.disk_write_bytes) >= 256 * 1024
                                            || a.gpu_memory_bytes >= 32 * 1024 * 1024
                                    }
                                    RamFilter::Active => a.safety_tier == RamSafetyTier::CheckFirst,
                                    RamFilter::KeepRunning => a.is_keep_running,
                                    RamFilter::Protected => a.safety_tier == RamSafetyTier::Protected,
                                    RamFilter::Services => false,
                                };
                                if !match_filter {
                                    return false;
                                }
                                if q.is_empty() {
                                    return true;
                                }
                                a.app_name.to_lowercase().contains(&q)
                                    || a.exe_name.to_lowercase().contains(&q)
                                    || a.exe_path.to_lowercase().contains(&q)
                                    || a.linked_services.iter().any(|s| {
                                        s.service_name.to_lowercase().contains(&q)
                                            || s.display_name.to_lowercase().contains(&q)
                                    })
                            })
                            .cloned()
                            .collect()
                    };

                    let visible_services: Vec<LinkedServiceInfo> = if matches!(cur_filter, RamFilter::All | RamFilter::Services | RamFilter::Protected) {
                        rep.standalone_services
                            .iter()
                            .filter(|s| {
                                if cur_filter == RamFilter::Protected && !s.is_protected {
                                    return false;
                                }
                                if q.is_empty() {
                                    return true;
                                }
                                s.service_name.to_lowercase().contains(&q)
                                    || s.display_name.to_lowercase().contains(&q)
                                    || s.binary_path.to_lowercase().contains(&q)
                            })
                            .cloned()
                            .collect()
                    } else {
                        Vec::new()
                    };

                    let no_matches = visible_apps.is_empty() && visible_services.is_empty();
                    rsx! {
                        if !visible_apps.is_empty() {
                            div { class: "wm-stack-sm",
                                for app in visible_apps {
                                    {
                                        let app_id = app.id.clone();
                                        let app_id_chk = app.id.clone();
                                        let app_id_exp = app.id.clone();
                                        let exe_keep = app.exe_name.clone();
                                        let exe_open = app.exe_path.clone();
                                        let is_checked = selected_apps.read().contains(&app_id);
                                        let is_expanded = expanded_apps.read().contains(&app_id);
                                        let (sig_cls, sig_txt) = sig_label(app.signature_status, lang);
                                        let svc_count = app.linked_services.len();
                                        let can_select = app.can_close;

                                        rsx! {
                                            div { key: "{app_id}", class: "wm-ram-row",
                                                div { class: "wm-ram-row-head",
                                                    input {
                                                        r#type: "checkbox",
                                                        checked: is_checked,
                                                        disabled: !can_select,
                                                        oninput: move |_| {
                                                            let mut set = selected_apps.write();
                                                            if set.contains(&app_id_chk) {
                                                                set.remove(&app_id_chk);
                                                            } else {
                                                                set.insert(app_id_chk.clone());
                                                            }
                                                        }
                                                    }

                                                    div { class: "wm-col", style: "flex: 1; min-width: 180px;",
                                                        div { class: "wm-row", style: "gap: 6px; align-items: center; flex-wrap: wrap;",
                                                            strong { "{app.app_name}" }
                                                            span { class: "wm-text-xs wm-text-tertiary", "({app.process_count})" }
                                                            span { class: "{tier_badge_class(app.safety_tier)}", "{tier_label(app.safety_tier, lang)}" }
                                                            span { class: "{sig_cls}", "{sig_txt}" }
                                                            span { class: "wm-badge wm-badge-protected",
                                                                if app.has_visible_window {
                                                                    {lang.t("Window", "پنجره باز")}
                                                                } else {
                                                                    {lang.t("Background", "پس‌زمینه")}
                                                                }
                                                            }
                                                            if app.is_keep_running {
                                                                span { class: "wm-badge wm-badge-quit", {lang.t("Keep Running", "همیشه باز")} }
                                                            }
                                                            if svc_count > 0 {
                                                                span { class: "wm-badge wm-badge-quit",
                                                                    {format!("{} {}", svc_count, lang.t("svc", "سرویس"))}
                                                                }
                                                            }
                                                            if app.external_connections_count > 0 {
                                                                span { class: "wm-badge wm-badge-net ltr-block",
                                                                    Icon { kind: IconKind::Network, size: 11 }
                                                                    span { {format!("{} ext", app.external_connections_count)} }
                                                                }
                                                            }
                                                            if app.is_potential_leak {
                                                                span { class: "wm-badge wm-badge-leak ltr-block",
                                                                    {format!("+{} • {:.1} MB/m", format_bytes(app.leak_delta_bytes.max(0) as u64), app.leak_rate_mb_per_min)}
                                                                }
                                                            }
                                                            if app.disk_read_bytes.saturating_add(app.disk_write_bytes) >= 256 * 1024 {
                                                                span { class: "wm-badge wm-badge-io ltr-block",
                                                                    {format!("IO {}", format_bytes(app.disk_read_bytes.saturating_add(app.disk_write_bytes)))}
                                                                }
                                                            }
                                                            if app.gpu_memory_bytes >= 32 * 1024 * 1024 {
                                                                span { class: "wm-badge wm-badge-net ltr-block",
                                                                    {format!("GPU {}", format_bytes(app.gpu_memory_bytes))}
                                                                }
                                                            }
                                                        }
                                                        div { class: "wm-text-xs wm-text-secondary wm-truncate",
                                                            "{lang.t(&app.reason_en, &app.reason_fa)}"
                                                        }
                                                    }

                                                    div { class: "wm-col", style: "align-items: flex-end; min-width: 90px;",
                                                        strong { "{format_bytes(app.memory_bytes)}" }
                                                        span { class: "wm-text-xs wm-text-tertiary", "CPU {app.cpu_percent:.1}%" }
                                                    }

                                                    div { class: "wm-row", style: "gap: 4px;",
                                                        if app.safety_tier != RamSafetyTier::Protected {
                                                            button {
                                                                class: if app.is_keep_running { "wm-btn wm-btn-primary wm-btn-sm wm-btn-icon" } else { "wm-btn wm-btn-ghost wm-btn-sm wm-btn-icon" },
                                                                title: lang.t("Keep Running whitelist", "افزودن/حذف از لیست همیشه باز"),
                                                                onclick: move |_| run_toggle_keep(exe_keep.clone()),
                                                                Icon { kind: IconKind::Pin, size: 14 }
                                                            }
                                                        }
                                                        if !exe_open.is_empty() {
                                                            button {
                                                                class: "wm-btn wm-btn-ghost wm-btn-sm wm-btn-icon",
                                                                title: lang.t("Open file location", "باز کردن مسیر فایل"),
                                                                onclick: move |_| open_path_async(ctx, exe_open.clone()),
                                                                Icon { kind: IconKind::FolderOpen, size: 14 }
                                                            }
                                                        }
                                                        button {
                                                            class: "wm-btn wm-btn-ghost wm-btn-sm wm-btn-icon",
                                                            title: lang.t("Show details & services", "نمایش جزئیات و سرویس‌ها"),
                                                            onclick: move |_| {
                                                                let mut set = expanded_apps.write();
                                                                if set.contains(&app_id_exp) {
                                                                    set.remove(&app_id_exp);
                                                                } else {
                                                                    set.insert(app_id_exp.clone());
                                                                }
                                                            },
                                                            Icon {
                                                                kind: if is_expanded { IconKind::ChevronDown } else { IconKind::ChevronRight },
                                                                size: 14
                                                            }
                                                        }
                                                    }
                                                }

                                                if is_expanded {
                                                    div { class: "wm-ram-row-details",
                                                        div { class: "wm-text-xs",
                                                            strong { {format!("{}: ", lang.t("Executable", "مسیر فایل"))} }
                                                            span { class: "ltr-block wm-text-secondary",
                                                                if app.exe_path.is_empty() { "{app.exe_name}" } else { "{app.exe_path}" }
                                                            }
                                                        }
                                                        div { class: "wm-text-xs wm-text-secondary",
                                                            "PIDs: "
                                                            span { class: "ltr-block",
                                                                {app.pids.iter().take(12).map(|p| p.to_string()).collect::<Vec<_>>().join(", ")}
                                                            }
                                                        }
                                                        if !app.network_endpoints.is_empty() {
                                                            div { class: "wm-stack-sm",
                                                                div { class: "wm-text-xs",
                                                                    strong {
                                                                        {format!("{} ({})", lang.t("Live TCP/UDP Connections", "اتصالات زنده شبکه TCP/UDP"), app.network_endpoints.len())}
                                                                    }
                                                                }
                                                                for (idx, ep) in app.network_endpoints.iter().take(12).enumerate() {
                                                                    div { key: "{app_id}-ep-{idx}", class: "wm-net-row ltr-block",
                                                                        span { class: if ep.is_external { "wm-badge wm-badge-net" } else { "wm-badge wm-badge-protected" }, "{ep.protocol}" }
                                                                        span { class: "wm-mono wm-xs", "{ep.local_addr}:{ep.local_port}" }
                                                                        span { class: "wm-xs wm-text-tertiary", "→" }
                                                                        span { class: "wm-mono wm-xs", "{ep.remote_addr}:{ep.remote_port}" }
                                                                        span { class: "wm-badge wm-badge-neutral", "{ep.state}" }
                                                                    }
                                                                }
                                                            }
                                                        }
                                                        if !app.linked_services.is_empty() {
                                                            div { class: "wm-stack-sm",
                                                                div { class: "wm-text-xs",
                                                                    strong { {lang.t("Linked Windows Services", "سرویس‌های ویندوز وابسته")} }
                                                                }
                                                                for svc in app.linked_services.clone() {
                                                                    {
                                                                        let sn_stop = svc.service_name.clone();
                                                                        let sn_man = svc.service_name.clone();
                                                                        let sn_start = svc.service_name.clone();
                                                                        let busy = svc_busy() == svc.service_name;
                                                                        rsx! {
                                                                            div { key: "{svc.service_name}", class: "wm-ram-svc-row",
                                                                                div { class: "wm-col", style: "flex: 1; min-width: 180px;",
                                                                                    div { class: "wm-row", style: "gap: 6px; align-items: center; flex-wrap: wrap;",
                                                                                        strong { class: "wm-text-xs", "{svc.display_name}" }
                                                                                        span { class: "wm-text-xs wm-text-tertiary ltr-block", "({svc.service_name})" }
                                                                                        span { class: "{tier_badge_class(svc.safety_tier)}", "{tier_label(svc.safety_tier, lang)}" }
                                                                                        span { class: "wm-badge wm-badge-protected", "{svc.start_type}" }
                                                                                    }
                                                                                    div { class: "wm-text-xs wm-text-tertiary ltr-block wm-truncate", "{svc.binary_path}" }
                                                                                }
                                                                                if !svc.is_protected {
                                                                                    div { class: "wm-row", style: "gap: 4px;",
                                                                                        button {
                                                                                            class: "wm-btn wm-btn-sm",
                                                                                            disabled: busy || !elevated,
                                                                                            onclick: move |_| run_service_action(sn_stop.clone(), "stop".to_string()),
                                                                                            {lang.t("Stop", "توقف")}
                                                                                        }
                                                                                        button {
                                                                                            class: "wm-btn wm-btn-sm",
                                                                                            disabled: busy || !elevated,
                                                                                            onclick: move |_| run_service_action(sn_man.clone(), "manual".to_string()),
                                                                                            {lang.t("Manual", "دستی")}
                                                                                        }
                                                                                        button {
                                                                                            class: "wm-btn wm-btn-ghost wm-btn-sm",
                                                                                            disabled: busy || !elevated,
                                                                                            onclick: move |_| run_service_action(sn_start.clone(), "start".to_string()),
                                                                                            {lang.t("Start", "شروع")}
                                                                                        }
                                                                                    }
                                                                                } else {
                                                                                    Icon { kind: IconKind::Lock, size: 14 }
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

                        if !visible_services.is_empty() {
                            div { class: "wm-card wm-stack-sm",
                                h3 { class: "wm-card-title",
                                    {lang.t("Running Windows Services", "سرویس‌های در حال اجرای ویندوز")}
                                    span { class: "wm-text-xs wm-text-tertiary", " ({visible_services.len()})" }
                                }
                                div { class: "wm-stack-sm",
                                    for svc in visible_services.into_iter().take(120) {
                                        {
                                            let sn_chk = svc.service_name.clone();
                                            let sn_stop = svc.service_name.clone();
                                            let sn_man = svc.service_name.clone();
                                            let sn_start = svc.service_name.clone();
                                            let checked = selected_services.read().contains(&sn_chk);
                                            let busy = svc_busy() == svc.service_name;
                                            rsx! {
                                                div { key: "{svc.service_name}", class: "wm-ram-svc-row",
                                                    input {
                                                        r#type: "checkbox",
                                                        checked,
                                                        disabled: svc.is_protected,
                                                        oninput: move |_| {
                                                            let mut set = selected_services.write();
                                                            if set.contains(&sn_chk) {
                                                                set.remove(&sn_chk);
                                                            } else {
                                                                set.insert(sn_chk.clone());
                                                            }
                                                        }
                                                    }
                                                    div { class: "wm-col", style: "flex: 1; min-width: 180px;",
                                                        div { class: "wm-row", style: "gap: 6px; align-items: center; flex-wrap: wrap;",
                                                            strong { class: "wm-text-xs", "{svc.display_name}" }
                                                            span { class: "wm-text-xs wm-text-tertiary ltr-block", "({svc.service_name})" }
                                                            span { class: "{tier_badge_class(svc.safety_tier)}", "{tier_label(svc.safety_tier, lang)}" }
                                                            span { class: "wm-badge wm-badge-protected", "{svc.start_type}" }
                                                        }
                                                        div { class: "wm-text-xs wm-text-secondary", "{lang.t(&svc.reason_en, &svc.reason_fa)}" }
                                                    }
                                                    if !svc.is_protected {
                                                        div { class: "wm-row", style: "gap: 4px;",
                                                            button {
                                                                class: "wm-btn wm-btn-sm",
                                                                disabled: busy || !elevated,
                                                                onclick: move |_| run_service_action(sn_stop.clone(), "stop".to_string()),
                                                                {lang.t("Stop", "توقف")}
                                                            }
                                                            button {
                                                                class: "wm-btn wm-btn-sm",
                                                                disabled: busy || !elevated,
                                                                onclick: move |_| run_service_action(sn_man.clone(), "manual".to_string()),
                                                                {lang.t("Manual", "دستی")}
                                                            }
                                                            button {
                                                                class: "wm-btn wm-btn-ghost wm-btn-sm",
                                                                disabled: busy || !elevated,
                                                                onclick: move |_| run_service_action(sn_start.clone(), "start".to_string()),
                                                                {lang.t("Start", "شروع")}
                                                            }
                                                        }
                                                    } else {
                                                        Icon { kind: IconKind::Lock, size: 14 }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }

                        if no_matches {
                            div { class: "wm-card wm-text-secondary",
                                {lang.t("No matching processes or services for the current filter.", "هیچ پردازش یا سرویسی با فیلتر فعلی مطابقت ندارد.")}
                            }
                        }
                    }
                }
            }
        }
    }
}
