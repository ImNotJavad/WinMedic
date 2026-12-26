use crate::ui::icons::{Icon, IconKind};
use crate::ui::state::{use_app_ctx, Lang, NavTab};
use dioxus::prelude::*;

#[component]
pub fn HeaderBar(on_refresh: EventHandler<()>) -> Element {
    let mut ctx = use_app_ctx();
    let mut exporting = use_signal(|| false);
    let mut elevating = use_signal(|| false);

    let lang = (ctx.lang)();
    let dark = (ctx.dark_mode)();
    let active = (ctx.active_tab)();
    let queue_len = ctx.queue.read().len();
    let has_report = ctx.scan_report.read().is_some();
    let elevated = ctx
        .system_overview
        .read()
        .as_ref()
        .map(|s| s.is_admin)
        .unwrap_or_else(|| (ctx.is_elevated)());

    let (title_en, title_fa, sub_en, sub_fa) = match active {
        NavTab::Overview => (
            "Overview",
            "نمای کلی فضای دیسک",
            "Where your Windows storage went and what can be reclaimed safely",
            "نقشه یکپارچه فضای ویندوز و میزان فضای ایمن قابل آزادسازی",
        ),
        NavTab::AppCaches => (
            "App Caches & Temp",
            "کش برنامه‌ها و تمپ",
            "Browser & app caches grouped safely with SQLite compaction",
            "کش مرورگرها و برنامه‌ها همراه با فشرده‌سازی امن دیتابیس‌های SQLite",
        ),
        NavTab::DevAi => (
            "Dev & AI Tools",
            "ابزارهای توسعه و هوش مصنوعی",
            "46+ marker-verified build artifacts, 18+ toolchains, AI models, Worktrees & WSL2",
            "آرتیفکت‌های پروژه تأییدشده، ابزارهای توسعه، مدل‌های AI، گیت و WSL2",
        ),
        NavTab::LargeFiles => (
            "Large Files & Duplicates",
            "فایل‌های حجیم و تکراری",
            "Installers, VMs, verified SHA-256 moves, OneDrive offload & 3-stage duplicates",
            "فایل‌های نصب، ماشین‌های مجازی، انتقال با SHA-256، تخلیه OneDrive و تکراری‌ها",
        ),
        NavTab::AppsCli => (
            "Apps & CLI Tools",
            "برنامه‌ها و ابزارهای CLI",
            "Deep App Uninstaller with Shared-File Protection + Winget/Scoop/Cargo/npm",
            "حذف کامل برنامه‌ها با محافظت از فایل‌های اشتراکی + مدیریت پکیج‌های CLI",
        ),
        NavTab::DiskExplorer => (
            "Disk Explorer",
            "اکسپلورر هوشمند دیسک",
            "Instant SQLite whole-disk index, squarified treemap, Everything Else & growth",
            "ایندکس کل دیسک با SQLite، نقشه درختی، تفکیک سایر فضاها و ردیابی رشد",
        ),
        NavTab::RamOptimizer => (
            "RAM & Services Optimizer",
            "بهینه‌ساز رم و سرویس‌ها",
            "Real RAM breakdown, live TCP/UDP network, leak watcher, profiles & Auto RAM Guard",
            "تفکیک واقعی رم، شبکه زنده TCP/UDP، ردیاب نشت حافظه، پروفایل‌ها و نگهبان خودکار رم",
        ),
        NavTab::SystemTools => (
            "Windows Toolkit",
            "ابزارهای پیشرفته ویندوز",
            "File Locksmith, reversible Windows 11 Debloat & Privacy, and Context Menu Cleaner",
            "شناسایی قفل فایل، بهینه‌سازی قابل‌بازگشت ویندوز ۱۱ و پاک‌ساز منوی راست‌کلیک",
        ),
        NavTab::WindowsHealth => (
            "Windows Health & Repair",
            "سلامت و ترمیم ویندوز",
            "SFC/DISM, Registry backups, Network Doctor, SMART hardware, Startup & Live Monitor",
            "ترمیم هسته، بکاپ رجیستری، عیب‌یاب شبکه، SMART سخت‌افزار، استارتاپ و مانیتور زنده",
        ),
        NavTab::Settings => (
            "Settings & History",
            "تنظیمات و تاریخچه پاک‌سازی",
            "Put Back from Recycle Bin, Auto-Clean Dry-Run, System Tray, CLI & Year Recap",
            "بازگردانی از سطل بازیافت، زمان‌بندی پاک‌سازی، System Tray، CLI و گزارش سالانه",
        ),
    };

    rsx! {
        header { class: "wm-header",
            div { class: "wm-header-title-wrap",
                h1 { class: "wm-header-title", "{lang.t(title_en, title_fa)}" }
                p {
                    class: "wm-header-subtitle",
                    title: "{lang.t(sub_en, sub_fa)}",
                    "{lang.t(sub_en, sub_fa)}"
                }
            }

            div { class: "wm-header-actions",
                if !elevated {
                    button {
                        class: "wm-btn wm-btn-sm",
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
                        Icon { kind: IconKind::ShieldAlert, size: 14 }
                        span { "{lang.t(\"Run as Admin\", \"دسترسی مدیر\")}" }
                    }
                }

                if has_report {
                    button {
                        class: "wm-btn wm-btn-sm",
                        disabled: exporting(),
                        title: "{lang.t(\"Export latest diagnostic scan report as JSON\", \"خروجی گرفتن از آخرین گزارش اسکن با فرمت JSON\")}",
                        onclick: move |_| {
                            let Some(rep) = ctx.scan_report.peek().clone() else {
                                return;
                            };
                            let cur_lang = *ctx.lang.peek();
                            exporting.set(true);
                            spawn(async move {
                                let res = tokio::task::spawn_blocking(move || {
                                    let json = serde_json::to_string_pretty(&rep)
                                        .map_err(|e| format!("Failed to serialize report: {e}"))?;
                                    crate::export_report_file(json)
                                })
                                .await;
                                match res {
                                    Ok(Ok(path)) => {
                                        let msg = if cur_lang.is_fa() {
                                            format!("گزارش JSON ذخیره شد ← {path}")
                                        } else {
                                            format!("Report exported -> {path}")
                                        };
                                        ctx.push_toast("success", msg);
                                    }
                                    Ok(Err(e)) => ctx.push_toast("error", e),
                                    Err(e) => ctx.push_toast("error", format!("Export failed: {e}")),
                                }
                                exporting.set(false);
                            });
                        },
                        Icon { kind: IconKind::Download, size: 14 }
                        span { "{lang.t(\"Export JSON\", \"خروجی JSON\")}" }
                    }
                }

                button {
                    class: "wm-btn wm-btn-sm",
                    onclick: move |_| ctx.inspector_open.set(true),
                    Icon { kind: IconKind::Trash, size: 14 }
                    span { "{lang.t(\"Cleanup List\", \"سبد پاک‌سازی\")}" }
                    if queue_len > 0 {
                        span { class: "wm-badge wm-badge-safe", "{queue_len}" }
                    }
                }

                button {
                    class: "wm-btn wm-btn-ghost wm-btn-icon",
                    title: "{lang.t(\"Refresh (Ctrl+R)\", \"بروزرسانی (Ctrl+R)\")}",
                    aria_label: "{lang.t(\"Refresh overview\", \"بروزرسانی نمای کلی\")}",
                    onclick: move |_| on_refresh.call(()),
                    Icon { kind: IconKind::Refresh, size: 15 }
                }

                button {
                    class: "wm-btn wm-btn-ghost wm-btn-icon",
                    title: "{lang.t(\"Toggle Theme\", \"تغییر پوسته\")}",
                    aria_label: "{lang.t(\"Toggle light or dark theme\", \"تغییر پوسته روشن یا تیره\")}",
                    onclick: move |_| {
                        ctx.dark_mode.set(!dark);
                        ctx.persist_ui_prefs();
                    },
                    Icon { kind: if dark { IconKind::Sun } else { IconKind::Moon }, size: 15 }
                }

                button {
                    class: "wm-btn wm-btn-sm",
                    aria_label: "{lang.t(\"Switch language\", \"تغییر زبان\")}",
                    onclick: move |_| {
                        let next = if lang == Lang::En { Lang::Fa } else { Lang::En };
                        ctx.lang.set(next);
                        ctx.persist_ui_prefs();
                    },
                    Icon { kind: IconKind::Globe, size: 14 }
                    span { "{lang.t(\"فارسی\", \"EN\")}" }
                }
            }
        }
    }
}
