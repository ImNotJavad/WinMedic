use crate::ui::icons::{Icon, IconKind};
use crate::ui::state::{use_app_ctx, NavTab};
use dioxus::prelude::*;

fn to_persian_digits(s: &str) -> String {
    s.chars()
        .map(|c| match c {
            '0'..='9' => char::from_u32(0x06F0 + (c as u32 - '0' as u32)).unwrap_or(c),
            other => other,
        })
        .collect()
}

#[component]
pub fn Sidebar() -> Element {
    let mut ctx = use_app_ctx();
    let lang = (ctx.lang)();
    let active = (ctx.active_tab)();
    let elevated = ctx
        .system_overview
        .read()
        .as_ref()
        .map(|s| s.is_admin)
        .unwrap_or_else(|| (ctx.is_elevated)());
    let health_issues_count = ctx
        .scan_report
        .read()
        .as_ref()
        .map(|r| r.issues.iter().filter(|i| i.status != "fixed").count())
        .unwrap_or(0);
    let ram_suspicious_count = ctx
        .cached_ram_report
        .read()
        .as_ref()
        .map(|r| r.suspicious_count)
        .unwrap_or(0);
    let update_available = ctx
        .update_status
        .read()
        .as_ref()
        .is_some_and(|u| u.update_available);
    let pkg_ver = env!("CARGO_PKG_VERSION");
    let brand_sub = if lang.is_fa() {
        format!("نسخه {} • خالص Rust", to_persian_digits(pkg_ver))
    } else {
        format!("v{pkg_ver} • Pure Rust Suite")
    };

    let items: [(NavTab, IconKind, &str, &str); 9] = [
        (NavTab::Overview, IconKind::Overview, "Overview", "نمای کلی فضا"),
        (NavTab::AppCaches, IconKind::Layers, "App Caches", "کش برنامه‌ها و تمپ"),
        (NavTab::DevAi, IconKind::Code, "Dev & AI Tools", "توسعه و هوش مصنوعی"),
        (NavTab::LargeFiles, IconKind::FileBox, "Large Files", "فایل‌های حجیم و تکراری"),
        (NavTab::AppsCli, IconKind::Package, "Apps & CLI", "برنامه‌ها و Uninstaller"),
        (NavTab::DiskExplorer, IconKind::HardDrive, "Disk Explorer", "اکسپلورر دیسک"),
        (NavTab::RamOptimizer, IconKind::Memory, "RAM & Services", "بهینه‌ساز رم و سرویس‌ها"),
        (NavTab::SystemTools, IconKind::Wrench, "Windows Toolkit", "ابزارهای ویندوز"),
        (NavTab::WindowsHealth, IconKind::HeartPulse, "Windows Health", "سلامت و ترمیم ویندوز"),
    ];

    rsx! {
        aside { class: "wm-sidebar",
            div { class: "wm-brand",
                div { class: "wm-brand-icon",
                    Icon { kind: IconKind::ShieldCheck, size: 18 }
                }
                div {
                    div { class: "wm-brand-name", "WinMedic" }
                    div { class: "wm-brand-sub", "{brand_sub}" }
                }
            }

            nav {
                class: "wm-nav-list",
                role: "navigation",
                aria_label: "{lang.t(\"Primary navigation\", \"منوی اصلی\")}",
                for (tab, icon, en, fa) in items {
                    {
                        let is_active = active == tab;
                        let cls = if is_active { "wm-nav-item active" } else { "wm-nav-item" };
                        let badge = if tab == NavTab::WindowsHealth && health_issues_count > 0 {
                            Some(health_issues_count.to_string())
                        } else if tab == NavTab::RamOptimizer && ram_suspicious_count > 0 {
                            Some(ram_suspicious_count.to_string())
                        } else {
                            None
                        };
                        rsx! {
                            button {
                                key: "{en}",
                                class: "{cls}",
                                aria_current: if is_active { "page" } else { "false" },
                                onclick: move |_| ctx.active_tab.set(tab),
                                Icon { kind: icon, size: 16 }
                                span { class: "wm-truncate", "{lang.t(en, fa)}" }
                                if let Some(b) = badge {
                                    span { class: "wm-nav-badge", "{b}" }
                                }
                            }
                        }
                    }
                }
            }

            div { class: "wm-sidebar-footer",
                button {
                    class: if active == NavTab::Settings { "wm-nav-item active" } else { "wm-nav-item" },
                    aria_current: if active == NavTab::Settings { "page" } else { "false" },
                    onclick: move |_| ctx.active_tab.set(NavTab::Settings),
                    Icon { kind: IconKind::Settings, size: 15 }
                    span { class: "wm-truncate", "{lang.t(\"Settings & History\", \"تنظیمات و تاریخچه\")}" }
                    if update_available {
                        span { class: "wm-nav-badge wm-nav-badge-alert", "{lang.t(\"NEW\", \"جدید\")}" }
                    }
                }
                button {
                    class: "wm-nav-item",
                    onclick: move |_| ctx.ignore_modal_open.set(true),
                    Icon { kind: IconKind::EyeOff, size: 15 }
                    span { "{lang.t(\"Ignore List\", \"فهرست نادیده‌گیری\")}" }
                }
                div {
                    class: if elevated { "wm-status-pill admin" } else { "wm-status-pill standard" },
                    Icon { kind: if elevated { IconKind::ShieldCheck } else { IconKind::ShieldAlert }, size: 14 }
                    span {
                        if elevated {
                            "{lang.t(\"Administrator\", \"دسترسی مدیر (Admin)\")}"
                        } else {
                            "{lang.t(\"Standard User\", \"کاربر استاندارد\")}"
                        }
                    }
                }
            }
        }
    }
}
