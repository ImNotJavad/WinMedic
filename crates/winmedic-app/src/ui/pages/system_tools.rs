use crate::scanners::context_menu::{
    ContextMenuEntry, ContextMenuKind, ContextMenuScope,
};
use crate::scanners::debloat_privacy::DebloatCategory;
use crate::scanners::file_locksmith::FileLocksmithReport;
use crate::scanners::ram_optimizer::SignatureStatus;
use crate::ui::icons::{Icon, IconKind};
use crate::ui::open_path_async;
use crate::ui::state::{use_app_ctx, Lang};
use dioxus::prelude::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ToolSubTab {
    Locksmith,
    Debloat,
    ContextMenu,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DebloatFilter {
    All,
    Privacy,
    Ads,
    Start,
    Telemetry,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CtxFilter {
    All,
    ThirdParty,
    ModernWin11,
    Orphaned,
    Disabled,
}

fn scope_label(scope: ContextMenuScope, lang: Lang) -> &'static str {
    match scope {
        ContextMenuScope::AllFiles => lang.t("All Files (*)", "همه فایل‌ها (*)"),
        ContextMenuScope::Directory => lang.t("Directory", "پوشه‌ها"),
        ContextMenuScope::DirectoryBackground => lang.t("Folder Background", "پس‌زمینه پوشه"),
        ContextMenuScope::Folder => lang.t("Folder", "پوشه"),
    }
}

fn debloat_cat_label(cat: DebloatCategory, lang: Lang) -> &'static str {
    match cat {
        DebloatCategory::Privacy => lang.t("Privacy", "حریم خصوصی"),
        DebloatCategory::AdsSuggestions => lang.t("Ads & Tips", "تبلیغات و پیشنهادها"),
        DebloatCategory::Telemetry => lang.t("Telemetry", "تله‌متری"),
        DebloatCategory::StartTaskbar => lang.t("Start & Taskbar", "استارت و تسکبار"),
    }
}

fn sig_badge(sig: SignatureStatus, lang: Lang) -> (&'static str, &'static str) {
    match sig {
        SignatureStatus::Signed => ("wm-badge wm-badge-safe", lang.t("Signed", "امضاشده")),
        SignatureStatus::Unsigned => ("wm-badge wm-badge-check", lang.t("Unsigned", "بدون امضا")),
        SignatureStatus::Invalid => ("wm-badge wm-badge-danger", lang.t("Invalid Sig", "امضا نامعتبر")),
        SignatureStatus::Unknown => ("wm-badge wm-badge-protected", lang.t("Unknown", "نامشخص")),
    }
}

#[component]
pub fn SystemToolsPage() -> Element {
    let mut ctx = use_app_ctx();
    let lang = (ctx.lang)();
    let elevated = ctx
        .system_overview
        .read()
        .as_ref()
        .map(|s| s.is_admin)
        .unwrap_or_else(|| (ctx.is_elevated)());

    let mut subtab = use_signal(|| ToolSubTab::Locksmith);

    // File Locksmith state
    let mut lock_path = use_signal(String::new);
    let mut lock_loading = use_signal(|| false);
    let mut lock_busy_pid = use_signal(|| Option::<u32>::None);
    let mut lock_report = use_signal(|| Option::<FileLocksmithReport>::None);

    // Debloat & Privacy state
    let mut debloat_loading = use_signal(|| false);
    let mut debloat_busy = use_signal(|| false);
    let mut debloat_filter = use_signal(|| DebloatFilter::All);

    // Context Menu Cleaner state
    let mut ctx_loading = use_signal(|| false);
    let mut ctx_busy = use_signal(String::new);
    let mut ctx_filter = use_signal(|| CtxFilter::ThirdParty);
    let mut ctx_search = use_signal(String::new);

    let mut run_debloat_scan = move || {
        if *debloat_loading.peek() {
            return;
        }
        debloat_loading.set(true);
        spawn(async move {
            match crate::v2_commands::scan_debloat_tweaks_cmd().await {
                Ok(rep) => ctx.cached_debloat.set(Some(rep)),
                Err(e) => ctx.push_toast("error", e),
            }
            debloat_loading.set(false);
        });
    };

    let mut run_ctx_scan = move || {
        if *ctx_loading.peek() {
            return;
        }
        ctx_loading.set(true);
        spawn(async move {
            match crate::v2_commands::scan_context_menu_cmd().await {
                Ok(rep) => ctx.cached_context_menu.set(Some(rep)),
                Err(e) => ctx.push_toast("error", e),
            }
            ctx_loading.set(false);
        });
    };

    let mut run_lock_inspect = move |path: String| {
        if path.trim().is_empty() || *lock_loading.peek() {
            return;
        }
        lock_loading.set(true);
        spawn(async move {
            match crate::v2_commands::inspect_file_locks_cmd(path).await {
                Ok(rep) => lock_report.set(Some(rep)),
                Err(e) => ctx.push_toast("error", e),
            }
            lock_loading.set(false);
        });
    };

    // Lazy load Debloat / Context Menu when switched to
    use_effect(move || {
        match subtab() {
            ToolSubTab::Debloat => {
                if ctx.cached_debloat.peek().is_none() && !*debloat_loading.peek() {
                    run_debloat_scan();
                }
            }
            ToolSubTab::ContextMenu => {
                if ctx.cached_context_menu.peek().is_none() && !*ctx_loading.peek() {
                    run_ctx_scan();
                }
            }
            ToolSubTab::Locksmith => {}
        }
    });

    let debloat_opt = ctx.cached_debloat.read().clone();
    let ctx_opt = ctx.cached_context_menu.read().clone();

    rsx! {
        div { class: "wm-page wm-stack",
            // Subtab Bar
            div { class: "wm-card wm-row", style: "gap: 8px; flex-wrap: wrap; align-items: center;",
                button {
                    class: if subtab() == ToolSubTab::Locksmith { "wm-pill-tab active" } else { "wm-pill-tab" },
                    onclick: move |_| subtab.set(ToolSubTab::Locksmith),
                    Icon { kind: IconKind::Lock, size: 14 }
                    span { {lang.t("File Locksmith", "باز کردن قفل فایل")} }
                }
                button {
                    class: if subtab() == ToolSubTab::Debloat { "wm-pill-tab active" } else { "wm-pill-tab" },
                    onclick: move |_| subtab.set(ToolSubTab::Debloat),
                    Icon { kind: IconKind::Sliders, size: 14 }
                    span { {lang.t("Win11 Debloat & Privacy", "بهینه‌سازی و حریم خصوصی ویندوز ۱۱")} }
                }
                button {
                    class: if subtab() == ToolSubTab::ContextMenu { "wm-pill-tab active" } else { "wm-pill-tab" },
                    onclick: move |_| subtab.set(ToolSubTab::ContextMenu),
                    Icon { kind: IconKind::Wrench, size: 14 }
                    span { {lang.t("Context Menu Cleaner", "مدیریت منوی راست‌کلیک")} }
                }
            }

            match subtab() {
                ToolSubTab::Locksmith => rsx! {
                    div { class: "wm-card-pad wm-stack",
                        div { class: "wm-stack-sm",
                            h2 { class: "wm-card-title", {lang.t("Who's Locking This File or Folder?", "کدام برنامه این فایل یا پوشه را قفل کرده؟")} }
                            p { class: "wm-text-xs wm-text-secondary",
                                {lang.t("Uses Win32 Restart Manager to identify running processes holding handles without risking system stability.", "با استفاده از Win32 Restart Manager پردازش‌هایی که فایل یا پوشه را باز نگه داشته‌اند شناسایی می‌کند.")}
                            }
                        }

                        div { class: "wm-row", style: "gap: 8px; flex-wrap: wrap; align-items: center;",
                            input {
                                class: "wm-input wm-grow",
                                style: "min-width: 240px;",
                                r#type: "text",
                                placeholder: lang.t("Paste file or folder path (e.g. C:\\path\\to\\file)...", "مسیر فایل یا پوشه را وارد کنید..."),
                                value: "{lock_path()}",
                                oninput: move |e| lock_path.set(e.value()),
                            }
                            button {
                                class: "wm-btn wm-btn-sm",
                                onclick: move |_| {
                                    spawn(async move {
                                        let picked = tokio::task::spawn_blocking(|| {
                                            rfd::FileDialog::new().pick_file()
                                        }).await.ok().flatten();
                                        if let Some(p) = picked {
                                            let s = p.to_string_lossy().to_string();
                                            lock_path.set(s.clone());
                                            run_lock_inspect(s);
                                        }
                                    });
                                },
                                Icon { kind: IconKind::FileBox, size: 14 }
                                span { {lang.t("Pick File", "انتخاب فایل")} }
                            }
                            button {
                                class: "wm-btn wm-btn-sm",
                                onclick: move |_| {
                                    spawn(async move {
                                        let picked = tokio::task::spawn_blocking(|| {
                                            rfd::FileDialog::new().pick_folder()
                                        }).await.ok().flatten();
                                        if let Some(p) = picked {
                                            let s = p.to_string_lossy().to_string();
                                            lock_path.set(s.clone());
                                            run_lock_inspect(s);
                                        }
                                    });
                                },
                                Icon { kind: IconKind::FolderOpen, size: 14 }
                                span { {lang.t("Pick Folder", "انتخاب پوشه")} }
                            }
                            button {
                                class: "wm-btn wm-btn-primary wm-btn-sm",
                                disabled: lock_loading() || lock_path().trim().is_empty(),
                                onclick: move |_| run_lock_inspect(lock_path.peek().clone()),
                                Icon { kind: IconKind::Search, size: 14, class: if lock_loading() { "wm-spin" } else { "" } }
                                span { {lang.t("Inspect Locks", "بررسی قفل‌ها")} }
                            }
                        }

                        if let Some(rep) = lock_report() {
                            div { class: "wm-stack-sm",
                                div { class: "wm-between wm-wrap",
                                    div { class: "wm-text-xs wm-text-secondary",
                                        {format!("{} {} • {}ms{}", rep.scanned_files_count, lang.t("file(s) checked", "فایل بررسی شد"), rep.duration_ms, if rep.truncated { lang.t(" (capped at 64 files)", " (محدود به ۶۴ فایل)") } else { "" })}
                                    }
                                    if rep.lockers.is_empty() {
                                        div { class: "wm-row", style: "gap: 8px; align-items: center; flex-wrap: wrap;",
                                            span { class: "wm-badge wm-badge-safe",
                                                {lang.t("No active locks found", "هیچ قفل فعالی پیدا نشد")}
                                            }
                                            button {
                                                class: "wm-btn wm-btn-sm",
                                                disabled: lock_loading(),
                                                title: lang.t(
                                                    "Grant Administrators Full Control on stubborn leftover folders (uses On-Demand UAC if needed).",
                                                    "دریافت مالکیت پوشه‌های بقایای سرسخت با دسترسی Administrators (در صورت نیاز با تایید UAC).",
                                                ),
                                                onclick: move |_| {
                                                    let p = lock_path.peek().trim().to_string();
                                                    if p.is_empty() {
                                                        return;
                                                    }
                                                    lock_loading.set(true);
                                                    let cur_lang = *ctx.lang.peek();
                                                    spawn(async move {
                                                        match crate::v2_commands::take_ownership_cmd(p).await {
                                                            Ok(res) => {
                                                                let msg = if cur_lang.is_fa() { res.message_fa } else { res.message_en };
                                                                ctx.push_toast("success", msg);
                                                            }
                                                            Err(e) => ctx.push_toast("error", e),
                                                        }
                                                        lock_loading.set(false);
                                                    });
                                                },
                                                Icon { kind: IconKind::ShieldCheck, size: 13 }
                                                span { {lang.t("Take Ownership", "اخذ مالکیت")} }
                                            }
                                            button {
                                                class: "wm-btn wm-btn-danger wm-btn-sm",
                                                disabled: lock_loading(),
                                                onclick: move |_| {
                                                    let p = lock_path.peek().trim().to_string();
                                                    if p.is_empty() {
                                                        return;
                                                    }
                                                    lock_loading.set(true);
                                                    let cur_lang = *ctx.lang.peek();
                                                    spawn(async move {
                                                        match crate::v2_commands::trash_unlocked_path_cmd(p).await {
                                                            Ok(res) if res.succeeded_count > 0 => {
                                                                lock_report.set(None);
                                                                lock_path.set(String::new());
                                                                ctx.push_toast(
                                                                    "success",
                                                                    cur_lang.t(
                                                                        "Moved safely to Windows Recycle Bin (recoverable via Put Back).",
                                                                        "با موفقیت به سطل بازیافت ویندوز منتقل شد (قابل بازگردانی با Put Back).",
                                                                    ),
                                                                );
                                                                let nl = ctx.ledger_revision.peek().wrapping_add(1);
                                                                ctx.ledger_revision.set(nl);
                                                            }
                                                            Ok(res) => {
                                                                let reason = res
                                                                    .messages
                                                                    .first()
                                                                    .map(|m| if cur_lang.is_fa() { m.reason_fa.clone() } else { m.reason_en.clone() })
                                                                    .unwrap_or_else(|| "Skipped.".to_string());
                                                                ctx.push_toast("error", reason);
                                                            }
                                                            Err(e) => ctx.push_toast("error", e),
                                                        }
                                                        lock_loading.set(false);
                                                    });
                                                },
                                                Icon { kind: IconKind::Trash, size: 13 }
                                                span { {lang.t("Move to Recycle Bin", "انتقال به سطل بازیافت")} }
                                            }
                                        }
                                    } else {
                                        span { class: "wm-badge wm-badge-check",
                                            {format!("{} {}", rep.lockers.len(), lang.t("locking process(es)", "پردازش قفل‌کننده"))}
                                        }
                                    }
                                }

                                for locker in rep.lockers {
                                    {
                                        let pid = locker.pid;
                                        let busy = lock_busy_pid() == Some(pid);
                                        let (s_cls, s_lbl) = sig_badge(locker.signature_status, lang);
                                        let exe_open = locker.exe_path.clone();
                                        let cur_path = lock_path.peek().clone();
                                        let cur_path2 = cur_path.clone();
                                        rsx! {
                                            div { key: "{pid}", class: "wm-tool-card wm-stack-sm",
                                                div { class: "wm-between wm-wrap",
                                                    div { class: "wm-row", style: "gap: 8px; flex-wrap: wrap; align-items: center;",
                                                        strong { "{locker.app_name}" }
                                                        span { class: "wm-badge wm-badge-protected ltr-block", "PID {pid}" }
                                                        span { class: "{s_cls}", "{s_lbl}" }
                                                        if locker.is_protected {
                                                            span { class: "wm-badge wm-badge-danger", {lang.t("Protected OS", "سیستمی قفل‌شده")} }
                                                        }
                                                        if locker.lock_source == "nt_handle" {
                                                            span { class: "wm-badge wm-badge-io", "NT Handle" }
                                                        } else if locker.lock_source == "both" {
                                                            span { class: "wm-badge wm-badge-io", "RM + NT Handle" }
                                                        } else {
                                                            span { class: "wm-badge wm-badge-neutral", "Restart Mgr" }
                                                        }
                                                        if let Some(ref par) = locker.parent_app_name {
                                                            span { class: "wm-text-xs wm-text-tertiary",
                                                                {format!("{}: {par}", lang.t("Parent", "والد"))}
                                                            }
                                                        }
                                                    }

                                                    div { class: "wm-row", style: "gap: 6px; flex-wrap: wrap;",
                                                        if !exe_open.is_empty() {
                                                            button {
                                                                class: "wm-btn wm-btn-ghost wm-btn-sm",
                                                                onclick: move |_| open_path_async(ctx, exe_open.clone()),
                                                                Icon { kind: IconKind::FolderOpen, size: 13 }
                                                                span { {lang.t("Location", "مسیر")} }
                                                            }
                                                        }
                                                        if locker.can_close {
                                                            button {
                                                                class: "wm-btn wm-btn-sm",
                                                                disabled: busy,
                                                                onclick: move |_| {
                                                                    lock_busy_pid.set(Some(pid));
                                                                    let re_p = cur_path.clone();
                                                                    let cur_lang = *ctx.lang.peek();
                                                                    spawn(async move {
                                                                        match crate::v2_commands::unlock_locking_process_cmd(pid, false).await {
                                                                            Ok(r) => {
                                                                                let msg = if cur_lang.is_fa() { r.message_fa } else { r.message_en };
                                                                                ctx.push_toast(if r.closed { "success" } else { "info" }, msg);
                                                                                if let Ok(updated) = crate::v2_commands::inspect_file_locks_cmd(re_p).await {
                                                                                    lock_report.set(Some(updated));
                                                                                }
                                                                            }
                                                                            Err(e) => ctx.push_toast("error", e),
                                                                        }
                                                                        lock_busy_pid.set(None);
                                                                    });
                                                                },
                                                                {lang.t("Close Gracefully", "بستن امن")}
                                                            }
                                                            button {
                                                                class: "wm-btn wm-btn-danger wm-btn-sm",
                                                                disabled: busy,
                                                                onclick: move |_| {
                                                                    lock_busy_pid.set(Some(pid));
                                                                    let re_p = cur_path2.clone();
                                                                    let cur_lang = *ctx.lang.peek();
                                                                    spawn(async move {
                                                                        match crate::v2_commands::unlock_locking_process_cmd(pid, true).await {
                                                                            Ok(r) => {
                                                                                let msg = if cur_lang.is_fa() { r.message_fa } else { r.message_en };
                                                                                ctx.push_toast(if r.closed { "success" } else { "error" }, msg);
                                                                                if let Ok(updated) = crate::v2_commands::inspect_file_locks_cmd(re_p).await {
                                                                                    lock_report.set(Some(updated));
                                                                                }
                                                                            }
                                                                            Err(e) => ctx.push_toast("error", e),
                                                                        }
                                                                        lock_busy_pid.set(None);
                                                                    });
                                                                },
                                                                {lang.t("Force Close", "بستن اجباری")}
                                                            }
                                                        }
                                                    }
                                                }

                                                if !locker.exe_path.is_empty() {
                                                    div { class: "wm-xs wm-mono wm-truncate ltr-block wm-text-secondary", "{locker.exe_path}" }
                                                }
                                                div { class: "wm-stack-sm", style: "gap: 2px;",
                                                    for lf in locker.locked_files.iter().take(6) {
                                                        div { key: "{lf}", class: "wm-xs wm-mono wm-truncate ltr-block wm-text-tertiary", "↳ {lf}" }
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

                ToolSubTab::Debloat => rsx! {
                    div { class: "wm-card-pad wm-stack",
                        div { class: "wm-between wm-wrap",
                            div {
                                h2 { class: "wm-card-title", {lang.t("Windows 11 Debloat & Privacy (Reversible)", "بهینه‌سازی و حریم خصوصی ویندوز ۱۱ (قابل بازگردانی)")} }
                                p { class: "wm-text-xs wm-text-secondary",
                                    {lang.t("Every tweak saves a .reg backup and exact prior state before editing so you can restore anytime.", "پیش از اعمال هر تغییر، بکاپ .reg و وضعیت دقیق قبلی ذخیره می‌شود تا هر زمان قابل بازگردانی باشد.")}
                                }
                            }
                            div { class: "wm-row", style: "gap: 6px; flex-wrap: wrap;",
                                button {
                                    class: "wm-btn wm-btn-primary wm-btn-sm",
                                    disabled: debloat_busy(),
                                    onclick: move |_| {
                                        let ids: Vec<String> = ctx
                                            .cached_debloat
                                            .peek()
                                            .as_ref()
                                            .map(|r| {
                                                r.tweaks
                                                    .iter()
                                                    .filter(|t| !t.requires_admin && !t.is_applied)
                                                    .map(|t| t.id.clone())
                                                    .collect()
                                            })
                                            .unwrap_or_default();
                                        if ids.is_empty() {
                                            ctx.push_toast("info", lang.t("All recommended user tweaks are already applied.", "همه بهینه‌سازی‌های ایمن کاربر از قبل اعمال شده‌اند."));
                                            return;
                                        }
                                        debloat_busy.set(true);
                                        let cur_lang = *ctx.lang.peek();
                                        spawn(async move {
                                            match crate::v2_commands::apply_debloat_tweaks_cmd(ids).await {
                                                Ok(r) => {
                                                    let msg = if cur_lang.is_fa() {
                                                        format!("{} تنظیم اعمال شد ({} خطا).", r.succeeded.len(), r.errors.len())
                                                    } else {
                                                        format!("Applied {} tweak(s) ({} error(s)).", r.succeeded.len(), r.errors.len())
                                                    };
                                                    ctx.push_toast(if r.errors.is_empty() { "success" } else { "info" }, msg);
                                                    if let Ok(rep) = crate::v2_commands::scan_debloat_tweaks_cmd().await {
                                                        ctx.cached_debloat.set(Some(rep));
                                                    }
                                                }
                                                Err(e) => ctx.push_toast("error", e),
                                            }
                                            debloat_busy.set(false);
                                        });
                                    },
                                    Icon { kind: IconKind::Sparkles, size: 14 }
                                    span { {lang.t("Apply Recommended (User)", "اعمال پیشنهادی (امن)")} }
                                }
                                button {
                                    class: "wm-btn wm-btn-sm",
                                    disabled: debloat_busy(),
                                    onclick: move |_| {
                                        debloat_busy.set(true);
                                        let cur_lang = *ctx.lang.peek();
                                        spawn(async move {
                                            match crate::v2_commands::restore_debloat_tweaks_cmd(vec![]).await {
                                                Ok(r) => {
                                                    let msg = if cur_lang.is_fa() {
                                                        format!("{} تنظیم به حالت پیش‌فرض بازگردانده شد.", r.succeeded.len())
                                                    } else {
                                                        format!("Restored {} tweak(s) to saved defaults.", r.succeeded.len())
                                                    };
                                                    ctx.push_toast(if r.errors.is_empty() { "success" } else { "info" }, msg);
                                                    if let Ok(rep) = crate::v2_commands::scan_debloat_tweaks_cmd().await {
                                                        ctx.cached_debloat.set(Some(rep));
                                                    }
                                                }
                                                Err(e) => ctx.push_toast("error", e),
                                            }
                                            debloat_busy.set(false);
                                        });
                                    },
                                    Icon { kind: IconKind::Undo, size: 14 }
                                    span { {lang.t("Restore All Saved", "بازگردانی همه")} }
                                }
                                button {
                                    class: "wm-btn wm-btn-sm",
                                    disabled: debloat_busy(),
                                    onclick: move |_| {
                                        let cur_lang = *ctx.lang.peek();
                                        spawn(async move {
                                            match crate::v2_commands::restart_file_explorer_cmd().await {
                                                Ok(_) => ctx.push_toast("success", cur_lang.t("File Explorer restarted.", "File Explorer مجدداً راه‌اندازی شد.")),
                                                Err(e) => ctx.push_toast("error", e),
                                            }
                                        });
                                    },
                                    Icon { kind: IconKind::Refresh, size: 14 }
                                    span { {lang.t("Restart Explorer", "ری‌استارت Explorer")} }
                                }
                                button {
                                    class: "wm-btn wm-btn-ghost wm-btn-sm wm-btn-icon",
                                    disabled: debloat_loading(),
                                    onclick: move |_| run_debloat_scan(),
                                    Icon { kind: IconKind::Refresh, size: 14, class: if debloat_loading() { "wm-spin" } else { "" } }
                                }
                            }
                        }

                        div { class: "wm-row", style: "gap: 6px; flex-wrap: wrap;",
                            for (f, en, fa) in [
                                (DebloatFilter::All, "All", "همه"),
                                (DebloatFilter::Privacy, "Privacy", "حریم خصوصی"),
                                (DebloatFilter::Ads, "Ads & Tips", "تبلیغات و پیشنهادها"),
                                (DebloatFilter::Start, "Start & Taskbar", "استارت و تسکبار"),
                                (DebloatFilter::Telemetry, "Telemetry", "تله‌متری"),
                            ] {
                                button {
                                    key: "{en}",
                                    class: if debloat_filter() == f { "wm-btn wm-btn-primary wm-btn-sm" } else { "wm-btn wm-btn-sm" },
                                    onclick: move |_| debloat_filter.set(f),
                                    "{lang.t(en, fa)}"
                                }
                            }
                        }

                        if let Some(ref rep) = debloat_opt {
                            div { class: "wm-text-xs wm-text-secondary",
                                {format!("{} / {} {}", rep.applied_count, rep.total_count, lang.t("tweaks currently applied", "تنظیم در حال حاضر فعال است"))}
                            }
                            div { class: "wm-stack-sm",
                                for tw in rep.tweaks.iter().filter(|t| match debloat_filter() {
                                    DebloatFilter::All => true,
                                    DebloatFilter::Privacy => t.category == DebloatCategory::Privacy,
                                    DebloatFilter::Ads => t.category == DebloatCategory::AdsSuggestions,
                                    DebloatFilter::Start => t.category == DebloatCategory::StartTaskbar,
                                    DebloatFilter::Telemetry => t.category == DebloatCategory::Telemetry,
                                }).cloned().collect::<Vec<_>>() {
                                    {
                                        let id_apply = tw.id.clone();
                                        let id_restore = tw.id.clone();
                                        let needs_admin_lock = tw.requires_admin && !elevated;
                                        let os_req_badge = if !tw.applicable {
                                            Some(lang.t(
                                                tw.os_requirement_en.as_deref().unwrap_or("Windows 11+ only"),
                                                tw.os_requirement_fa.as_deref().unwrap_or("مخصوص ویندوز ۱۱ به بعد"),
                                            ))
                                        } else {
                                            None
                                        };
                                        rsx! {
                                            div { key: "{tw.id}", class: "wm-tool-card",
                                                div { class: "wm-between wm-wrap",
                                                    div { class: "wm-col", style: "flex: 1; min-width: 240px; gap: 4px;",
                                                        div { class: "wm-row", style: "gap: 6px; flex-wrap: wrap; align-items: center;",
                                                            strong { "{lang.t(&tw.title_en, &tw.title_fa)}" }
                                                            span { class: "wm-badge wm-badge-neutral", "{debloat_cat_label(tw.category, lang)}" }
                                                            if let Some(req_lbl) = os_req_badge {
                                                                span { class: "wm-badge wm-badge-protected", "{req_lbl}" }
                                                            } else if tw.is_applied {
                                                                span { class: "wm-badge wm-badge-safe", {lang.t("Applied", "فعال‌شده")} }
                                                            } else {
                                                                span { class: "wm-badge wm-badge-protected", {lang.t("Default", "پیش‌فرض")} }
                                                            }
                                                            if tw.requires_admin {
                                                                span { class: "wm-badge wm-badge-quit", {lang.t("Admin", "مدیر")} }
                                                            }
                                                        }
                                                        div { class: "wm-text-xs wm-text-secondary", "{lang.t(&tw.description_en, &tw.description_fa)}" }
                                                        div { class: "wm-xs wm-mono wm-truncate ltr-block wm-text-tertiary", "{tw.registry_preview}" }
                                                    }
                                                    div { class: "wm-row", style: "gap: 6px;",
                                                        if !tw.applicable {
                                                            button {
                                                                class: "wm-btn wm-btn-sm",
                                                                disabled: true,
                                                                span { {lang.t("N/A on this OS", "غیرقابل اجرا در این نسخه")} }
                                                            }
                                                        } else if !tw.is_applied {
                                                            button {
                                                                class: "wm-btn wm-btn-primary wm-btn-sm",
                                                                disabled: debloat_busy(),
                                                                onclick: move |_| {
                                                                    debloat_busy.set(true);
                                                                    let tid = id_apply.clone();
                                                                    spawn(async move {
                                                                        match crate::v2_commands::apply_debloat_tweaks_smart_cmd(vec![tid]).await {
                                                                            Ok(r) if r.errors.is_empty() => {
                                                                                ctx.push_toast("success", lang.t("Tweak applied with .reg backup.", "تنظیم با بکاپ .reg اعمال شد."));
                                                                            }
                                                                            Ok(r) => ctx.push_toast("error", r.errors.join(" | ")),
                                                                            Err(e) => ctx.push_toast("error", e),
                                                                        }
                                                                        if let Ok(rep) = crate::v2_commands::scan_debloat_tweaks_cmd().await {
                                                                            ctx.cached_debloat.set(Some(rep));
                                                                        }
                                                                        debloat_busy.set(false);
                                                                    });
                                                                },
                                                                span {
                                                                    if needs_admin_lock {
                                                                        {lang.t("Apply (UAC)", "اعمال (UAC)")}
                                                                    } else {
                                                                        {lang.t("Apply", "اعمال")}
                                                                    }
                                                                }
                                                            }
                                                        } else {
                                                            button {
                                                                class: "wm-btn wm-btn-sm",
                                                                disabled: debloat_busy() || needs_admin_lock,
                                                                onclick: move |_| {
                                                                    debloat_busy.set(true);
                                                                    let tid = id_restore.clone();
                                                                    spawn(async move {
                                                                        match crate::v2_commands::restore_debloat_tweaks_cmd(vec![tid]).await {
                                                                            Ok(r) if r.errors.is_empty() => {
                                                                                ctx.push_toast("success", lang.t("Tweak restored.", "تنظیم بازگردانی شد."));
                                                                            }
                                                                            Ok(r) => ctx.push_toast("error", r.errors.join(" | ")),
                                                                            Err(e) => ctx.push_toast("error", e),
                                                                        }
                                                                        if let Ok(rep) = crate::v2_commands::scan_debloat_tweaks_cmd().await {
                                                                            ctx.cached_debloat.set(Some(rep));
                                                                        }
                                                                        debloat_busy.set(false);
                                                                    });
                                                                },
                                                                Icon { kind: IconKind::Undo, size: 13 }
                                                                span { {lang.t("Restore", "بازگردانی")} }
                                                            }
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        } else {
                            div { class: "wm-text-secondary wm-small",
                                {lang.t("Scanning Windows 11 privacy & debloat settings...", "در حال بررسی تنظیمات ویندوز ۱۱...")}
                            }
                        }
                    }
                },

                ToolSubTab::ContextMenu => rsx! {
                    div { class: "wm-card-pad wm-stack",
                        div { class: "wm-between wm-wrap",
                            div {
                                h2 { class: "wm-card-title", {lang.t("Explorer Context Menu Cleaner", "مدیریت منوی راست‌کلیک اکسپلورر")} }
                                p { class: "wm-text-xs wm-text-secondary",
                                    {lang.t("Safely disable or remove cluttered / orphaned right-click entries. Every change creates a .reg backup first.", "گزینه‌های اضافه یا بدون برنامه منوی راست‌کلیک را با بکاپ خودکار .reg غیرفعال یا حذف کنید.")}
                                }
                            }
                            div { class: "wm-row", style: "gap: 6px; flex-wrap: wrap;",
                                button {
                                    class: "wm-btn wm-btn-sm",
                                    onclick: move |_| {
                                        let cur_lang = *ctx.lang.peek();
                                        spawn(async move {
                                            match crate::v2_commands::restart_file_explorer_cmd().await {
                                                Ok(_) => ctx.push_toast("success", cur_lang.t("File Explorer restarted.", "File Explorer مجدداً راه‌اندازی شد.")),
                                                Err(e) => ctx.push_toast("error", e),
                                            }
                                        });
                                    },
                                    Icon { kind: IconKind::Refresh, size: 14 }
                                    span { {lang.t("Restart Explorer", "ری‌استارت Explorer")} }
                                }
                                button {
                                    class: "wm-btn wm-btn-sm",
                                    disabled: ctx_loading(),
                                    onclick: move |_| run_ctx_scan(),
                                    Icon { kind: IconKind::Refresh, size: 14, class: if ctx_loading() { "wm-spin" } else { "" } }
                                    span { {lang.t("Rescan", "اسکن مجدد")} }
                                }
                            }
                        }

                        div { class: "wm-between wm-wrap",
                            div { class: "wm-row", style: "gap: 6px; flex-wrap: wrap;",
                                for (f, en, fa) in [
                                    (CtxFilter::ThirdParty, "3rd-Party", "سایر برنامه‌ها"),
                                    (CtxFilter::ModernWin11, "Modern Win11", "مدرن (MSIX)"),
                                    (CtxFilter::Orphaned, "Orphaned", "یتیم / خراب"),
                                    (CtxFilter::Disabled, "Disabled", "غیرفعال"),
                                    (CtxFilter::All, "All", "همه"),
                                ] {
                                    button {
                                        key: "{en}",
                                        class: if ctx_filter() == f { "wm-btn wm-btn-primary wm-btn-sm" } else { "wm-btn wm-btn-sm" },
                                        onclick: move |_| ctx_filter.set(f),
                                        "{lang.t(en, fa)}"
                                    }
                                }
                            }
                            input {
                                class: "wm-input",
                                style: "min-width: 200px; max-width: 280px;",
                                r#type: "text",
                                placeholder: lang.t("Filter menu items...", "جستجوی گزینه منو..."),
                                value: "{ctx_search()}",
                                oninput: move |e| ctx_search.set(e.value()),
                            }
                        }

                        if let Some(ref rep) = ctx_opt {
                            {
                                let q = ctx_search().trim().to_lowercase();
                                let items: Vec<ContextMenuEntry> = rep.entries.iter().filter(|e| {
                                    let match_f = match ctx_filter() {
                                        CtxFilter::All => true,
                                        CtxFilter::ThirdParty => !e.is_protected,
                                        CtxFilter::ModernWin11 => e.kind == ContextMenuKind::ModernAppx,
                                        CtxFilter::Orphaned => e.is_orphaned,
                                        CtxFilter::Disabled => e.is_disabled,
                                    };
                                    if !match_f {
                                        return false;
                                    }
                                    if q.is_empty() {
                                        return true;
                                    }
                                    e.label.to_lowercase().contains(&q)
                                        || e.name.to_lowercase().contains(&q)
                                        || e.target_path.to_lowercase().contains(&q)
                                }).cloned().collect();

                                rsx! {
                                    div { class: "wm-text-xs wm-text-secondary",
                                        {format!("{}: {} • {}: {} • {}: {}", lang.t("Showing", "نمایش"), items.len(), lang.t("Orphaned", "یتیم"), rep.orphaned_count, lang.t("Disabled", "غیرفعال"), rep.disabled_count)}
                                    }
                                    if items.is_empty() {
                                        div { class: "wm-small wm-text-secondary",
                                            {lang.t("No context menu entries match this filter.", "هیچ گزینه‌ای با این فیلتر یافت نشد.")}
                                        }
                                    } else {
                                        div { class: "wm-stack-sm",
                                            for entry in items.into_iter().take(120) {
                                                {
                                                    let e_toggle = entry.clone();
                                                    let e_del = entry.clone();
                                                    let p_open = entry.target_path.clone();
                                                    let busy = ctx_busy() == entry.id;
                                                    let next_enabled = entry.is_disabled;
                                                    let needs_admin_for_toggle = entry.kind == ContextMenuKind::ShellCommand && entry.requires_admin && !elevated;
                                                    let needs_admin_for_del = entry.requires_admin && !elevated;
                                                    rsx! {
                                                        div { key: "{entry.id}", class: "wm-tool-card",
                                                            div { class: "wm-between wm-wrap",
                                                                div { class: "wm-col", style: "flex: 1; min-width: 240px; gap: 3px;",
                                                                    div { class: "wm-row", style: "gap: 6px; flex-wrap: wrap; align-items: center;",
                                                                        strong { "{entry.label}" }
                                                                        span { class: "wm-badge wm-badge-neutral", "{scope_label(entry.scope, lang)}" }
                                                                        span { class: "wm-badge wm-badge-quit",
                                                                            {match entry.kind {
                                                                                ContextMenuKind::ShellCommand => "shell",
                                                                                ContextMenuKind::ShellExHandler => "shellex",
                                                                                ContextMenuKind::ModernAppx => "MSIX",
                                                                            }}
                                                                        }
                                                                        if entry.is_orphaned {
                                                                            span { class: "wm-badge wm-badge-suspicious", {lang.t("Orphaned", "یتیم")} }
                                                                        }
                                                                        if entry.is_disabled {
                                                                            span { class: "wm-badge wm-badge-check", {lang.t("Disabled", "غیرفعال")} }
                                                                        }
                                                                        if entry.is_protected {
                                                                            span { class: "wm-badge wm-badge-protected", {lang.t("Protected", "قفل‌شده")} }
                                                                        }
                                                                    }
                                                                    div { class: "wm-xs wm-mono wm-truncate ltr-block wm-text-tertiary",
                                                                        if !entry.target_path.is_empty() { "{entry.target_path}" } else { "{entry.hive}\\{entry.subkey}" }
                                                                    }
                                                                }
                                                                div { class: "wm-row", style: "gap: 6px;",
                                                                    if !p_open.is_empty() {
                                                                        button {
                                                                            class: "wm-btn wm-btn-ghost wm-btn-sm wm-btn-icon",
                                                                            onclick: move |_| open_path_async(ctx, p_open.clone()),
                                                                            Icon { kind: IconKind::FolderOpen, size: 13 }
                                                                        }
                                                                    }
                                                                    if !entry.is_protected {
                                                                        button {
                                                                            class: "wm-btn wm-btn-sm",
                                                                            disabled: busy || needs_admin_for_toggle,
                                                                            onclick: move |_| {
                                                                                let eid = e_toggle.id.clone();
                                                                                ctx_busy.set(eid);
                                                                                let en = next_enabled;
                                                                                let item = e_toggle.clone();
                                                                                spawn(async move {
                                                                                    match crate::v2_commands::toggle_context_menu_cmd(item, en).await {
                                                                                        Ok(msg) => {
                                                                                            ctx.push_toast("success", msg);
                                                                                            if let Ok(rep) = crate::v2_commands::scan_context_menu_cmd().await {
                                                                                                ctx.cached_context_menu.set(Some(rep));
                                                                                            }
                                                                                        }
                                                                                        Err(e) => ctx.push_toast("error", e),
                                                                                    }
                                                                                    ctx_busy.set(String::new());
                                                                                });
                                                                            },
                                                                            {if next_enabled { lang.t("Enable", "فعال") } else { lang.t("Disable", "غیرفعال") }}
                                                                        }
                                                                        if entry.kind != ContextMenuKind::ModernAppx {
                                                                            button {
                                                                                class: "wm-btn wm-btn-danger wm-btn-sm",
                                                                                disabled: busy || needs_admin_for_del,
                                                                                onclick: move |_| {
                                                                                    let eid = e_del.id.clone();
                                                                                    ctx_busy.set(eid);
                                                                                    let item = e_del.clone();
                                                                                    spawn(async move {
                                                                                        match crate::v2_commands::delete_context_menu_cmd(item).await {
                                                                                            Ok(msg) => {
                                                                                                ctx.push_toast("success", msg);
                                                                                                if let Ok(rep) = crate::v2_commands::scan_context_menu_cmd().await {
                                                                                                    ctx.cached_context_menu.set(Some(rep));
                                                                                                }
                                                                                            }
                                                                                            Err(e) => ctx.push_toast("error", e),
                                                                                        }
                                                                                        ctx_busy.set(String::new());
                                                                                    });
                                                                                },
                                                                                Icon { kind: IconKind::Trash, size: 13 }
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
                        } else {
                            div { class: "wm-text-secondary wm-small",
                                {lang.t("Scanning Windows Explorer context menu entries...", "در حال اسکن گزینه‌های منوی راست‌کلیک...")}
                            }
                        }
                    }
                },
            }
        }
    }
}
