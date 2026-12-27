pub mod components;
pub mod format;
pub mod icons;
pub mod pages;
pub mod state;

use crate::models::{FixBatchRequest, FixSelection, IssueCategory, RiskLevel};
use crate::ui::components::cleanup_inspector::CleanupInspector;
use crate::ui::components::floating_cleanup_dock::FloatingCleanupDock;
use crate::ui::components::header_bar::HeaderBar;
use crate::ui::components::modals::{
    CelebrationOverlay, FixConfirmModal, IgnoreListModal, LiveExecutionPanel, OnboardingFlow,
    ToastContainer, YearRecapModal,
};
use crate::ui::components::removal_sheet::RemovalSheet;
use crate::ui::components::sidebar::Sidebar;
use crate::ui::format::format_bytes;
use crate::ui::icons::{Icon, IconKind};
use crate::ui::pages::app_caches::AppCachesPage;
use crate::ui::pages::apps::AppsPage;
use crate::ui::pages::dev_ai::DevAiPage;
use crate::ui::pages::disk_explorer::DiskExplorerPage;
use crate::ui::pages::large_files::LargeFilesPage;
use crate::ui::pages::overview::OverviewPage;
use crate::ui::pages::ram_optimizer::RamOptimizerPage;
use crate::ui::pages::settings_history::SettingsHistoryPage;
use crate::ui::pages::system_tools::SystemToolsPage;
use crate::ui::pages::windows_health_hub::WindowsHealthHubPage;
use crate::ui::state::{
    AppCtx, FixConfirmItemSummary, FixConfirmKind, FixConfirmRequest, Lang, NavTab,
};
use dioxus::html::HasFileData;
use dioxus::prelude::*;
use dioxus_desktop::{Config, LogicalSize, WindowBuilder};
use std::path::Path;
use uuid::Uuid;

pub const TOKENS_CSS: &str = include_str!("../../../../assets/styles/tokens.css");
pub const APP_CSS: &str = include_str!("../../../../assets/styles/app.css");

/// 100% offline embedded head — zero external font/CDN network requests on startup!
pub fn build_custom_head() -> String {
    format!(
        r#"<meta charset="utf-8"/>
<meta name="viewport" content="width=device-width, initial-scale=1.0"/>
<style>
{TOKENS_CSS}
{APP_CSS}
</style>"#
    )
}

static INSTANCE_RX: std::sync::OnceLock<
    std::sync::Mutex<
        Option<tokio::sync::mpsc::UnboundedReceiver<crate::automation::single_instance::InstanceCommand>>,
    >,
> = std::sync::OnceLock::new();

static INSTANCE_GUARD: std::sync::OnceLock<crate::automation::single_instance::SingleInstanceGuard> =
    std::sync::OnceLock::new();

pub fn launch_desktop() {
    let args: Vec<String> = std::env::args().collect();
    let is_demo = crate::automation::cli::parse_demo_flag(&args);
    let is_minimized = crate::automation::cli::parse_minimized_flag(&args);
    let elevated = crate::utils::elevation::is_elevated();
    let settings = crate::automation::settings::load_settings();

    // Enforce Single-Instance per user/elevation/demo: if already running, focus existing window & exit
    let guard = crate::automation::single_instance::SingleInstanceGuard::acquire(elevated, is_demo);
    if !guard.is_primary {
        let cmd = match crate::automation::cli::parse_inspect_arg(&args) {
            Some(p) => crate::automation::single_instance::InstanceCommand::Inspect(p),
            None => crate::automation::single_instance::InstanceCommand::Focus,
        };
        let _ = guard.notify_primary(&cmd);
        return;
    }
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    guard.start_listener(tx);
    let _ = INSTANCE_RX.set(std::sync::Mutex::new(Some(rx)));
    let _ = INSTANCE_GUARD.set(guard);

    let webview_dir = winmedic_platform::app_paths::app_data_dir().join(if elevated {
        "WebView2-admin"
    } else {
        "WebView2"
    });
    let _ = std::fs::create_dir_all(&webview_dir);

    let ver = env!("CARGO_PKG_VERSION");
    let title = if is_demo {
        format!("WinMedic v{ver} — DEMO MODE (Synthetic Read-Only Data)")
    } else {
        format!("WinMedic v{ver} — Pure Rust Windows Storage & Repair")
    };
    let mut window_builder = WindowBuilder::new()
        .with_title(title)
        .with_inner_size(LogicalSize::new(1280.0, 820.0))
        .with_min_inner_size(LogicalSize::new(1024.0, 680.0))
        .with_resizable(true);
    if is_minimized && settings.tray_enabled {
        window_builder = window_builder.with_visible(false);
    }

    let cfg = Config::new()
        .with_data_directory(webview_dir)
        .with_custom_head(build_custom_head())
        .with_menu(None)
        .with_window(window_builder);

    dioxus_desktop::launch::launch(WinMedicApp, vec![], vec![Box::new(cfg)]);
}

#[derive(Props, Clone, PartialEq)]
pub struct PreviewProps {
    pub initial_lang: Lang,
    pub initial_dark: bool,
    pub initial_tab: NavTab,
}

#[component]
pub fn WinMedicApp() -> Element {
    rsx! {
        WinMedicShell {
            override_preview: None,
        }
    }
}

#[component]
pub fn WinMedicPreviewApp(props: PreviewProps) -> Element {
    rsx! {
        WinMedicShell {
            override_preview: Some(props),
        }
    }
}

pub fn open_path_async(mut ctx: AppCtx, path: String) {
    spawn(async move {
        let res = tokio::task::spawn_blocking(move || crate::open_in_explorer(path)).await;
        match res {
            Ok(Err(e)) => ctx.push_toast("error", e),
            Err(e) => ctx.push_toast("error", format!("Open Explorer failed: {e}")),
            Ok(Ok(())) => {}
        }
    });
}

pub fn open_backups_folder_async(mut ctx: AppCtx) {
    spawn(async move {
        let res = tokio::task::spawn_blocking(crate::open_backups_folder).await;
        match res {
            Ok(Err(e)) => ctx.push_toast("error", e),
            Err(e) => ctx.push_toast("error", format!("Open backups folder failed: {e}")),
            Ok(Ok(())) => {}
        }
    });
}

pub fn trigger_refresh_overview(mut ctx: AppCtx) {
    let drive = ctx.active_drive.peek().clone();
    spawn(async move {
        if let Ok(ov) = crate::get_system_overview().await {
            ctx.is_elevated.set(ov.is_admin);
            ctx.system_overview.set(Some(ov));
        }
        if let Ok(bd) = crate::v2_commands::get_disk_overview_breakdown(Some(drive.clone())).await {
            ctx.disk_breakdown.set(Some(bd));
        }
        if let Ok(gr) = crate::v2_commands::get_growth_report(drive, 7).await {
            ctx.growth_report.set(Some(gr));
        }
    });
}

pub fn trigger_category_scan(mut ctx: AppCtx, categories: Vec<IssueCategory>) {
    if *ctx.is_scanning.peek() {
        return;
    }
    let deep = *ctx.deep_dism.peek();
    ctx.is_scanning.set(true);
    ctx.live_logs.write().clear();
    spawn(async move {
        match crate::run_diagnostic_scan(categories, deep).await {
            Ok(rep) => {
                ctx.scan_report.set(Some(rep));
                trigger_refresh_overview(ctx);
            }
            Err(e) => ctx.push_toast("error", e),
        }
        ctx.is_scanning.set(false);
        ctx.active_progress.set(None);
    });
}

fn trigger_full_scan(ctx: AppCtx) {
    trigger_category_scan(ctx, vec![]);
}

fn trigger_index_drive(mut ctx: AppCtx) {
    if *ctx.is_indexing.peek() {
        return;
    }
    let drive = ctx.active_drive.peek().clone();
    let lang = *ctx.lang.peek();
    ctx.is_indexing.set(true);
    spawn(async move {
        match crate::v2_commands::build_disk_index_cmd(drive).await {
            Ok(stats) => {
                let msg = if lang.is_fa() {
                    format!(
                        "{} پوشه و {} فایل در {} میلی‌ثانیه ایندکس شد.",
                        stats.indexed_dirs, stats.indexed_files, stats.duration_ms
                    )
                } else {
                    format!(
                        "Indexed {} dirs & {} files in {} ms.",
                        stats.indexed_dirs, stats.indexed_files, stats.duration_ms
                    )
                };
                ctx.push_toast("success", msg);
                trigger_refresh_overview(ctx);
            }
            Err(e) => ctx.push_toast("error", e),
        }
        ctx.is_indexing.set(false);
    });
}

pub fn request_safe_clean_confirm(mut ctx: AppCtx) {
    if *ctx.is_executing.peek() || *ctx.is_scanning.peek() {
        return;
    }
    let elevated = ctx
        .system_overview
        .peek()
        .as_ref()
        .map(|s| s.is_admin)
        .unwrap_or_else(|| *ctx.is_elevated.peek());
    let report = ctx.scan_report.peek().clone();
    let mut items = Vec::new();
    let mut total_bytes = 0u64;
    let mut has_registry = false;
    let mut requires_admin = false;

    if let Some(rep) = report {
        for iss in rep.issues.iter().filter(|i| {
            i.auto_fixable && i.risk_level == RiskLevel::Safe && i.status != "fixed"
        }) {
            let (cat_en, cat_fa) = match iss.category {
                IssueCategory::CoreHealth => ("Core", "هسته"),
                IssueCategory::Registry => {
                    has_registry = true;
                    ("Registry", "رجیستری")
                }
                IssueCategory::TempFiles => ("Temp", "تمپ"),
                IssueCategory::DeletedLeftovers => ("Leftovers", "باقی‌مانده‌ها"),
                IssueCategory::DevCaches => ("Dev", "توسعه"),
            };
            if iss.requires_admin {
                requires_admin = true;
            }
            total_bytes = total_bytes.saturating_add(iss.reclaimable_bytes);
            items.push(FixConfirmItemSummary {
                id: iss.id.clone(),
                title_en: iss.title_en.clone(),
                title_fa: iss.title_fa.clone(),
                category_label_en: cat_en.to_string(),
                category_label_fa: cat_fa.to_string(),
                risk_level: iss.risk_level.clone(),
                reclaimable_bytes: iss.reclaimable_bytes,
                requires_admin: iss.requires_admin,
            });
        }
    }

    let subtitle_en = if items.is_empty() {
        "Runs a quick diagnostic scan (if needed) and cleans only Safe, auto-fixable items.".to_string()
    } else {
        "Review Safe items before cleaning. Registry keys are backed up automatically.".to_string()
    };
    let subtitle_fa = if items.is_empty() {
        "در صورت نیاز یک اسکن سریع اجرا کرده و تنها موارد ایمن را پاک‌سازی می‌کند.".to_string()
    } else {
        "پیش از پاک‌سازی موارد ایمن را بررسی کنید. از کلیدهای رجیستری بکاپ خودکار گرفته می‌شود.".to_string()
    };

    ctx.fix_confirm.set(Some(FixConfirmRequest {
        request_id: Uuid::new_v4().to_string(),
        kind: FixConfirmKind::SafeClean,
        title_en: "Confirm 1-Click Safe Clean".to_string(),
        title_fa: "تایید پاک‌سازی ایمن ۱-کلیکی".to_string(),
        subtitle_en,
        subtitle_fa,
        items,
        total_reclaimable_bytes: total_bytes,
        show_restore_point_toggle: true,
        default_restore_point: has_registry && elevated,
        show_registry_backup_toggle: true,
        default_registry_backup: true,
        requires_admin,
    }));
}

fn execute_fix_confirm(
    mut ctx: AppCtx,
    req: FixConfirmRequest,
    create_restore_point: bool,
    backup_registry: bool,
) {
    if *ctx.is_executing.peek() {
        return;
    }
    let cur_lang = *ctx.lang.peek();
    ctx.is_executing.set(true);
    ctx.live_logs.write().clear();

    spawn(async move {
        match req.kind {
            FixConfirmKind::SafeClean => match crate::run_safe_clean(create_restore_point, backup_registry).await {
                Ok(res) => {
                    ctx.last_fix_result.set(Some(res));
                    if let Some(updated) = crate::get_cached_scan_report() {
                        ctx.scan_report.set(Some(updated));
                    }
                    let nc = ctx.cleanup_revision.peek().wrapping_add(1);
                    ctx.cleanup_revision.set(nc);
                    trigger_refresh_overview(ctx);
                }
                Err(e) => ctx.push_toast("error", e),
            },
            FixConfirmKind::SelectedIssues { selections } => {
                let fix_req = FixBatchRequest {
                    selections: selections
                        .into_iter()
                        .map(|(issue_id, selected_item_ids)| FixSelection {
                            issue_id,
                            selected_item_ids,
                        })
                        .collect(),
                    create_restore_point,
                    backup_registry,
                };
                match crate::apply_selected_fixes(fix_req).await {
                    Ok(res) => {
                        let fixed = res.total_items_fixed;
                        let freed = format_bytes(res.total_freed_bytes);
                        ctx.last_fix_result.set(Some(res));
                        if let Some(updated) = crate::get_cached_scan_report() {
                            ctx.scan_report.set(Some(updated));
                        }
                        let msg = if cur_lang.is_fa() {
                            format!("{fixed} مورد رفع شد ({freed} آزاد شد).")
                        } else {
                            format!("Fixed {fixed} item(s) ({freed} freed).")
                        };
                        ctx.push_toast("success", msg);
                        let nc = ctx.cleanup_revision.peek().wrapping_add(1);
                        ctx.cleanup_revision.set(nc);
                        let nl = ctx.ledger_revision.peek().wrapping_add(1);
                        ctx.ledger_revision.set(nl);
                        trigger_refresh_overview(ctx);
                    }
                    Err(e) => ctx.push_toast("error", e),
                }
            }
            FixConfirmKind::StandaloneTool { tool_name } => {
                match crate::run_standalone_tool(tool_name, create_restore_point).await {
                    Ok(r) => {
                        let msg = if cur_lang.is_fa() { r.message_fa } else { r.message_en };
                        ctx.push_toast(if r.success { "success" } else { "error" }, msg);
                        trigger_refresh_overview(ctx);
                    }
                    Err(e) => ctx.push_toast("error", e),
                }
            }
            FixConfirmKind::NetworkReset { component } => {
                match crate::reset_network_component(component).await {
                    Ok(r) => {
                        let msg = if cur_lang.is_fa() { r.message_fa } else { r.message_en };
                        ctx.push_toast(if r.success { "success" } else { "error" }, msg);
                    }
                    Err(e) => ctx.push_toast("error", e),
                }
            }
            FixConfirmKind::AutoCleanNow => match crate::v2_commands::execute_auto_clean_cmd().await {
                Ok(r) => {
                    let freed = format_bytes(r.freed_bytes);
                    let cnt = r.succeeded_count;
                    let msg = if cur_lang.is_fa() {
                        format!("پاک‌سازی خودکار {freed} آزاد کرد ({cnt} مورد).")
                    } else {
                        format!("Auto-Clean freed {freed} ({cnt} item(s)).")
                    };
                    ctx.push_toast("success", msg);
                    let nl = ctx.ledger_revision.peek().wrapping_add(1);
                    ctx.ledger_revision.set(nl);
                    let nc = ctx.cleanup_revision.peek().wrapping_add(1);
                    ctx.cleanup_revision.set(nc);
                    trigger_refresh_overview(ctx);
                }
                Err(e) => ctx.push_toast("error", e),
            },
            FixConfirmKind::DismCleanup => match crate::v2_commands::run_dism_component_cleanup().await {
                Ok(r) => {
                    let msg = if cur_lang.is_fa() { r.message_fa } else { r.message_en };
                    ctx.push_toast(if r.success { "success" } else { "error" }, msg);
                    trigger_refresh_overview(ctx);
                }
                Err(e) => ctx.push_toast("error", e),
            },
            FixConfirmKind::SystemSlimming { action_kind } => {
                let res = match action_kind.as_str() {
                    "clean_windows_old" => crate::v2_commands::clean_windows_old_cmd().await,
                    "clean_delivery_opt" => crate::v2_commands::clean_delivery_opt_cmd().await,
                    "clean_crash_dumps" => crate::v2_commands::clean_crash_dumps_cmd().await,
                    "clean_driver_store" => crate::v2_commands::clean_superseded_drivers_cmd().await,
                    "hibernation_reduce" => crate::v2_commands::reduce_hibernation_cmd().await,
                    _ => crate::v2_commands::run_dism_component_cleanup().await,
                };
                match res {
                    Ok(r) => {
                        let msg = if cur_lang.is_fa() { r.message_fa } else { r.message_en };
                        ctx.push_toast(if r.success { "success" } else { "error" }, msg);
                        trigger_refresh_overview(ctx);
                    }
                    Err(e) => ctx.push_toast("error", e),
                }
            }
        }
        ctx.is_executing.set(false);
        ctx.active_progress.set(None);
    });
}

fn trigger_put_back(mut ctx: AppCtx, batch_id: String) {
    let lang = *ctx.lang.peek();
    spawn(async move {
        match crate::v2_commands::put_back_cleanup_batch(batch_id).await {
            Ok(res) => {
                let msg = if lang.is_fa() {
                    format!(
                        "{} مورد به مسیر اصلی بازگردانده شد ({} مورد به‌دلیل تداخل فایل جدیدتر حفظ شد).",
                        res.restored_count, res.skipped_conflict_count
                    )
                } else {
                    format!(
                        "Restored {} item(s) to original paths ({} skipped to avoid overwriting newer files).",
                        res.restored_count, res.skipped_conflict_count
                    )
                };
                ctx.push_toast("success", msg);
                let next_led = ctx.ledger_revision.peek().wrapping_add(1);
                ctx.ledger_revision.set(next_led);
                let next_clean = ctx.cleanup_revision.peek().wrapping_add(1);
                ctx.cleanup_revision.set(next_clean);
                trigger_refresh_overview(ctx);
            }
            Err(e) => {
                ctx.push_toast("error", e);
                let next_led = ctx.ledger_revision.peek().wrapping_add(1);
                ctx.ledger_revision.set(next_led);
            }
        }
    });
}

#[component]
fn WinMedicShell(override_preview: Option<PreviewProps>) -> Element {
    let override_tuple = override_preview
        .as_ref()
        .map(|ov| (ov.initial_lang, ov.initial_dark, ov.initial_tab));
    let mut ctx = use_context_provider(move || AppCtx::init_with_override(override_tuple));
    let mut drag_depth = use_signal(|| 0i32);

    let is_ssr = override_preview.is_some();
    let desktop_win = try_consume_context::<dioxus_desktop::DesktopContext>();
    let has_desktop = desktop_win.is_some();

    // One-shot startup tray initialization
    use_hook(move || {
        if !is_ssr && has_desktop && ctx.settings.peek().tray_enabled {
            let _ = crate::tray::setup_desktop_tray();
        }
    });

    // One-shot startup listeners (reads NO signals reactively so it NEVER leaks duplicate tasks!)
    let mut started = use_signal(|| false);
    use_effect(move || {
        if is_ssr || *started.peek() {
            return;
        }
        started.set(true);

        // Handle `--demo` synthetic showcase mode (zero host mutations) & optional `--inspect <path>`
        let args: Vec<String> = std::env::args().collect();
        if crate::automation::cli::parse_minimized_flag(&args) && !ctx.settings.peek().tray_enabled
        {
            if let Some(win) = desktop_win.as_ref() {
                win.set_minimized(true);
            }
        }
        let is_demo = crate::automation::cli::parse_demo_flag(&args);
        if is_demo {
            ctx.demo_mode.set(true);
            ctx.show_onboarding.set(false);
            ctx.system_overview.set(Some(crate::automation::demo_data::demo_system_overview()));
            ctx.disk_breakdown.set(Some(crate::automation::demo_data::demo_disk_breakdown()));
            ctx.cached_steam_games.set(Some(crate::automation::demo_data::demo_steam_games()));
            ctx.lifetime_freed_bytes.set(48u64 * 1024 * 1024 * 1024);
        } else {
            spawn(async move {
                if let Ok(total) = crate::v2_commands::load_lifetime_freed_bytes_cmd().await {
                    ctx.lifetime_freed_bytes.set(total);
                }
            });
            if let Some(inspect_path) = crate::automation::cli::parse_inspect_arg(&args) {
                spawn(async move {
                    if let Ok(items) = crate::v2_commands::inspect_dropped_paths(vec![inspect_path]).await {
                        if !items.is_empty() {
                            ctx.add_queue_items(items);
                            ctx.inspector_open.set(true);
                        }
                    }
                });
            }
        }

        // Non-blocking startup GitHub release check (respects auto_check_updates, --demo, SSR, & test env guard)
        if !*ctx.demo_mode.peek()
            && ctx.settings.peek().auto_check_updates
            && std::env::var("WINMEDIC_DISABLE_UPDATE_CHECK").as_deref() != Ok("1")
            && !*ctx.is_checking_updates.peek()
        {
            ctx.is_checking_updates.set(true);
            spawn(async move {
                let res = crate::v2_commands::check_for_updates_cmd().await;
                ctx.is_checking_updates.set(false);
                if let Ok(res) = res {
                    if res.update_available {
                        let latest = res.latest_version.clone().unwrap_or_default();
                        ctx.update_alert_dismissed.set(false);
                        ctx.update_status.set(Some(res));
                        let cur_lang = *ctx.lang.peek();
                        let msg = if cur_lang.is_fa() {
                            format!(
                                "نسخه جدید WinMedic v{latest} در مخزن {} منتشر شده است.",
                                crate::utils::update_check::REPO_SLUG
                            )
                        } else {
                            format!(
                                "WinMedic v{latest} is available on {}.",
                                crate::utils::update_check::REPO_SLUG
                            )
                        };
                        ctx.push_toast("info", msg);
                    } else {
                        ctx.update_status.set(Some(res));
                    }
                }
            });
        }

        // Single-instance IPC listener: bring window to front or inspect path sent by a 2nd launch
        if let Some(win_ipc) = desktop_win.clone() {
            if let Some(lock) = INSTANCE_RX.get() {
                if let Ok(mut guard) = lock.lock() {
                    if let Some(mut ipc_rx) = guard.take() {
                        spawn(async move {
                            while let Some(cmd) = ipc_rx.recv().await {
                                win_ipc.set_minimized(false);
                                win_ipc.set_visible(true);
                                win_ipc.set_focus();
                                if let crate::automation::single_instance::InstanceCommand::Inspect(path) = cmd {
                                    if let Ok(items) = crate::v2_commands::inspect_dropped_paths(vec![path]).await {
                                        if !items.is_empty() {
                                            ctx.add_queue_items(items);
                                            ctx.inspector_open.set(true);
                                        }
                                    }
                                }
                            }
                        });
                    }
                }
            }
        }

        // Single broadcast progress listener — safely recovers from RecvError::Lagged!
        spawn(async move {
            let mut rx = crate::subscribe_progress();
            loop {
                match rx.recv().await {
                    Ok(ev) => {
                        if let Some(line) = ev.log_line.clone() {
                            let mut logs = ctx.live_logs.write();
                            logs.push(line);
                            if logs.len() > 200 {
                                logs.remove(0);
                            }
                        }
                        ctx.active_progress.set(Some(ev));
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                }
            }
        });

        // Single native Windows System Tray menu event listener (when tray enabled)
        if let Some(win) = desktop_win.clone() {
            if ctx.settings.peek().tray_enabled {
                spawn(async move {
                    let rx = dioxus_desktop::trayicon::menu::MenuEvent::receiver();
                    loop {
                        while let Ok(ev) = rx.try_recv() {
                            match ev.id.0.as_str() {
                                "open" => {
                                    win.set_minimized(false);
                                    win.set_visible(true);
                                    win.set_focus();
                                }
                                "safe_clean" => {
                                    win.set_minimized(false);
                                    win.set_visible(true);
                                    win.set_focus();
                                    request_safe_clean_confirm(ctx);
                                }
                                "ram_trim" => {
                                    let cur_lang = *ctx.lang.peek();
                                    let flush_sb = ctx.settings.peek().auto_ram_guard_flush_standby;
                                    spawn(async move {
                                        if let Ok(Some(res)) =
                                            crate::v2_commands::run_auto_ram_guard_now_cmd(
                                                true, 0, flush_sb,
                                            )
                                            .await
                                        {
                                            let freed = format_bytes(res.freed_bytes);
                                            let msg = if cur_lang.is_fa() {
                                                format!("بهینه‌سازی سریع رم: {freed} آزاد شد ({} پردازش).", res.trimmed_processes)
                                            } else {
                                                format!("Quick RAM Trim freed {freed} ({} process(es)).", res.trimmed_processes)
                                            };
                                            ctx.push_toast("success", msg);
                                        }
                                    });
                                }
                                "rescan" => {
                                    win.set_minimized(false);
                                    win.set_visible(true);
                                    win.set_focus();
                                    trigger_full_scan(ctx);
                                }
                                "quit" => {
                                    crate::utils::crash_log::mark_exiting();
                                    std::process::exit(0);
                                }
                                _ => {}
                            }
                        }
                        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
                    }
                });
            }
        }

        // One-shot background Auto RAM Guard loop (safe-only working-set trim + optional standby flush)
        spawn(async move {
            let mut last_run: Option<std::time::Instant> = None;
            loop {
                tokio::time::sleep(std::time::Duration::from_secs(30)).await;
                let s = ctx.settings.peek().clone();
                if !s.auto_ram_guard_enabled || *ctx.demo_mode.peek() {
                    continue;
                }
                if s.idle_battery_guard_enabled && crate::automation::idle_power::is_on_battery_power() {
                    continue;
                }
                let cooldown = std::time::Duration::from_secs(
                    (s.auto_ram_guard_cooldown_mins.clamp(2, 120) as u64) * 60,
                );
                if last_run
                    .map(|t| t.elapsed() < cooldown)
                    .unwrap_or(false)
                {
                    continue;
                }
                let cur_lang = *ctx.lang.peek();
                if let Ok(Some(res)) = crate::v2_commands::run_auto_ram_guard_now_cmd(
                    false,
                    s.auto_ram_guard_threshold_pct,
                    s.auto_ram_guard_flush_standby,
                )
                .await
                {
                    last_run = Some(std::time::Instant::now());
                    let freed = format_bytes(res.freed_bytes);
                    let msg = if cur_lang.is_fa() {
                        format!(
                            "نگهبان خودکار رم فعال شد: {freed} آزاد شد ({} پردازش فشرده شد).",
                            res.trimmed_processes
                        )
                    } else {
                        format!(
                            "Auto RAM Guard freed {freed} ({} background process(es) trimmed).",
                            res.trimmed_processes
                        )
                    };
                    ctx.push_toast("info", msg);
                }
            }
        });

        // Real-time Uninstall Leftover Watcher (native Win32 RegNotifyChangeKeyValue, zero polling)
        spawn(async move {
            let mut active_flag: Option<std::sync::Arc<std::sync::atomic::AtomicBool>> = None;
            let mut rx_opt: Option<
                tokio::sync::mpsc::UnboundedReceiver<
                    crate::automation::leftover_watcher::DetectedUninstallEvent,
                >,
            > = None;
            loop {
                let want = ctx.settings.peek().leftover_watcher_enabled && !*ctx.demo_mode.peek();
                match (want, active_flag.is_some()) {
                    (true, false) => {
                        let flag = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
                        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
                        let _ = crate::automation::leftover_watcher::spawn_leftover_watcher(
                            flag.clone(),
                            tx,
                        );
                        active_flag = Some(flag);
                        rx_opt = Some(rx);
                    }
                    (false, true) => {
                        if let Some(flag) = active_flag.take() {
                            flag.store(false, std::sync::atomic::Ordering::Relaxed);
                        }
                        rx_opt = None;
                    }
                    _ => {}
                }

                if let Some(rx) = rx_opt.as_mut() {
                    while let Ok(ev) = rx.try_recv() {
                        let cur_lang = *ctx.lang.peek();
                        let msg = if cur_lang.is_fa() {
                            format!(
                                "برنامه «{}» حذف شد — {} بقایا شناسایی شد.",
                                ev.app_name,
                                format_bytes(ev.total_bytes)
                            )
                        } else {
                            format!(
                                "`{}` was uninstalled — {} of leftovers found.",
                                ev.app_name,
                                format_bytes(ev.total_bytes)
                            )
                        };
                        ctx.detected_uninstall_alerts.write().push(ev);
                        ctx.push_toast("info", msg);
                    }
                }
                tokio::time::sleep(std::time::Duration::from_millis(800)).await;
            }
        });

        // Idle + AC-Power aware Weekly Cache Reminder loop (never auto-deletes; max 1 reminder/day)
        spawn(async move {
            loop {
                tokio::time::sleep(std::time::Duration::from_secs(300)).await;
                if *ctx.demo_mode.peek() || *ctx.is_scanning.peek() || *ctx.is_executing.peek() {
                    continue;
                }
                let s = ctx.settings.peek().clone();
                if !s.weekly_cache_reminder_enabled {
                    continue;
                }
                if !crate::automation::idle_power::can_send_reminder(&s, chrono::Utc::now()) {
                    continue;
                }
                if s.idle_battery_guard_enabled
                    && !crate::automation::idle_power::can_run_idle_background_check(
                        crate::automation::idle_power::DEFAULT_MIN_IDLE_MS,
                    )
                {
                    continue;
                }
                if let Ok(rep) = crate::v2_commands::scan_app_caches_v2().await {
                    if rep.total_reclaimable_bytes >= (1u64 << 30) {
                        let cur_lang = *ctx.lang.peek();
                        let msg = if cur_lang.is_fa() {
                            format!(
                                "یادآور هفتگی: {} کش قابل پاک‌سازی ایمن شناسایی شد.",
                                format_bytes(rep.total_reclaimable_bytes)
                            )
                        } else {
                            format!(
                                "Weekly Reminder: {} of safe app & browser caches ready to review.",
                                format_bytes(rep.total_reclaimable_bytes)
                            )
                        };
                        let mut next = ctx.settings.peek().clone();
                        next.last_reminder_sent_at = Some(chrono::Utc::now().to_rfc3339());
                        ctx.settings.set(next.clone());
                        let _ = crate::v2_commands::save_v2_settings(next).await;
                        ctx.push_toast("info", msg);
                    }
                }
            }
        });
    });

    // Dedicated drive-refresh effect (subscribes ONLY to active_drive)
    use_effect(move || {
        if is_ssr || *ctx.demo_mode.peek() {
            return;
        }
        let _drive = (ctx.active_drive)();
        trigger_refresh_overview(ctx);
    });

    // Sync <html> dir/lang/dark/high-contrast so `position: fixed` (dock/toasts) & `body` match RTL & Dark Mode!
    use_effect(move || {
        if is_ssr {
            return;
        }
        let l = (ctx.lang)();
        let d = (ctx.dark_mode)();
        let hc = (ctx.high_contrast)();
        let js = format!(
            "document.documentElement.dir='{}';document.documentElement.lang='{}';document.documentElement.classList.toggle('dark',{});document.documentElement.classList.toggle('high-contrast',{});",
            l.dir(),
            l.code(),
            if d { "true" } else { "false" },
            if hc { "true" } else { "false" },
        );
        let _ = document::eval(&js);
    });

    let lang = (ctx.lang)();
    let dark = (ctx.dark_mode)();
    let hc = (ctx.high_contrast)();
    let active = (ctx.active_tab)();

    let root_classes = format!(
        "wm-root {}{}{}",
        if dark { "dark " } else { "" },
        if hc { "high-contrast " } else { "" },
        if drag_depth() > 0 { "wm-drag-active" } else { "" }
    );

    let has_blocking_modal = move || -> bool {
        *ctx.removal_sheet_open.peek()
            || ctx.fix_confirm.peek().is_some()
            || *ctx.show_onboarding.peek()
            || *ctx.ignore_modal_open.peek()
            || *ctx.year_recap_open.peek()
            || ctx.celebration.peek().is_some()
    };

    rsx! {
        div {
            class: "{root_classes}",
            dir: "{lang.dir()}",
            lang: "{lang.code()}",
            tabindex: "0",
            ondragenter: move |evt| {
                evt.prevent_default();
                if !has_blocking_modal() {
                    drag_depth.set(drag_depth().saturating_add(1));
                }
            },
            ondragover: move |evt| {
                evt.prevent_default();
            },
            ondragleave: move |_| {
                drag_depth.set(drag_depth().saturating_sub(1).max(0));
            },
            ondrop: move |evt| {
                evt.prevent_default();
                drag_depth.set(0);
                if has_blocking_modal() {
                    return;
                }
                let paths: Vec<String> = evt
                    .files()
                    .into_iter()
                    .map(|f| f.path().to_string_lossy().to_string())
                    .filter(|p| !p.is_empty())
                    .collect();
                if !paths.is_empty() {
                    let cur_lang = *ctx.lang.peek();
                    spawn(async move {
                        match crate::v2_commands::inspect_dropped_paths(paths).await {
                            Ok(items) if !items.is_empty() => {
                                let n = items.len();
                                ctx.add_queue_items(items);
                                ctx.inspector_open.set(true);
                                let msg = if cur_lang.is_fa() {
                                    format!("{n} مورد به سبد پاک‌سازی اضافه شد.")
                                } else {
                                    format!("Added {n} dropped item(s) to Cleanup List.")
                                };
                                ctx.push_toast("info", msg);
                            }
                            Ok(_) => ctx.push_toast(
                                "info",
                                cur_lang.t(
                                    "No inspectable files or folders found in drop.",
                                    "فایل یا پوشه قابل بررسی در موارد رهاشده یافت نشد.",
                                ),
                            ),
                            Err(e) => ctx.push_toast("error", e),
                        }
                    });
                }
            },
            onkeydown: move |evt| {
                let blocking_modal = has_blocking_modal();
                let mods = evt.modifiers();
                if mods.ctrl() && !blocking_modal {
                    match evt.code() {
                        Code::Digit1 => { evt.prevent_default(); ctx.active_tab.set(NavTab::Overview); }
                        Code::Digit2 => { evt.prevent_default(); ctx.active_tab.set(NavTab::AppCaches); }
                        Code::Digit3 => { evt.prevent_default(); ctx.active_tab.set(NavTab::DevAi); }
                        Code::Digit4 => { evt.prevent_default(); ctx.active_tab.set(NavTab::LargeFiles); }
                        Code::Digit5 => { evt.prevent_default(); ctx.active_tab.set(NavTab::AppsCli); }
                        Code::Digit6 => { evt.prevent_default(); ctx.active_tab.set(NavTab::DiskExplorer); }
                        Code::Digit7 => { evt.prevent_default(); ctx.active_tab.set(NavTab::RamOptimizer); }
                        Code::Digit8 => { evt.prevent_default(); ctx.active_tab.set(NavTab::SystemTools); }
                        Code::Digit9 => { evt.prevent_default(); ctx.active_tab.set(NavTab::WindowsHealth); }
                        Code::Comma => { evt.prevent_default(); ctx.active_tab.set(NavTab::Settings); }
                        Code::KeyR => { evt.prevent_default(); trigger_refresh_overview(ctx); }
                        _ => {}
                    }
                } else if evt.code() == Code::Escape {
                    // Close ONLY the single topmost dismissible overlay
                    if ctx.celebration.peek().is_some() {
                        ctx.celebration.set(None);
                    } else if ctx.fix_confirm.peek().is_some() {
                        ctx.fix_confirm.set(None);
                    } else if *ctx.year_recap_open.peek() {
                        ctx.year_recap_open.set(false);
                    } else if *ctx.ignore_modal_open.peek() {
                        ctx.ignore_modal_open.set(false);
                    } else if *ctx.removal_sheet_open.peek() && !*ctx.is_executing.peek() {
                        ctx.removal_sheet_open.set(false);
                    } else if *ctx.inspector_open.peek() {
                        ctx.inspector_open.set(false);
                    } else if *ctx.show_onboarding.peek() {
                        ctx.show_onboarding.set(false);
                    }
                }
            },

            Sidebar {}

            div { class: "wm-main",
                HeaderBar { on_refresh: move |_| trigger_refresh_overview(ctx) }

                main { class: "wm-content",
                    LiveExecutionPanel {}

                    {
                        let update_banner = ctx
                            .update_status
                            .read()
                            .as_ref()
                            .filter(|u| u.update_available)
                            .cloned();
                        let dismissed = (ctx.update_alert_dismissed)();
                        if let Some(upd) = update_banner {
                            if !dismissed {
                                let latest = upd.latest_version.clone().unwrap_or_default();
                                let current = upd.current_version.clone();
                                let release_url = upd.release_url.clone();
                                rsx! {
                                    div {
                                        class: "wm-banner wm-banner-safe wm-between wm-wrap wm-update-banner",
                                        role: "status",
                                        div { class: "wm-row-sm wm-wrap wm-grow",
                                            Icon { kind: IconKind::Download, size: 15 }
                                            span { class: "wm-small wm-update-banner-text",
                                                {if lang.is_fa() {
                                                    format!("نسخه جدید WinMedic (v{latest}) در GitHub منتشر شد — نسخه فعلی: v{current}")
                                                } else {
                                                    format!("WinMedic v{latest} is available on GitHub (current: v{current})")
                                                }}
                                            }
                                        }
                                        div { class: "wm-row-sm wm-wrap wm-shrink-0",
                                            button {
                                                class: "wm-btn wm-btn-xs wm-btn-primary",
                                                onclick: move |_| ctx.active_tab.set(NavTab::Settings),
                                                span { "{lang.t(\"Go to Updates\", \"رفتن به بروزرسانی\")}" }
                                            }
                                            button {
                                                class: "wm-btn wm-btn-xs",
                                                onclick: move |_| {
                                                    let url = release_url.clone();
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
                                                span { "{lang.t(\"Open Release\", \"مشاهده در GitHub\")}" }
                                            }
                                            button {
                                                class: "wm-btn wm-btn-ghost wm-btn-xs",
                                                aria_label: "{lang.t(\"Dismiss update alert\", \"بستن هشدار بروزرسانی\")}",
                                                onclick: move |_| ctx.update_alert_dismissed.set(true),
                                                Icon { kind: IconKind::X, size: 12 }
                                            }
                                        }
                                    }
                                }
                            } else {
                                rsx! {}
                            }
                        } else {
                            rsx! {}
                        }
                    }

                    if (ctx.demo_mode)() {
                        div {
                            class: "wm-banner wm-banner-warn",
                            style: "margin: 10px 20px 0;",
                            Icon { kind: IconKind::Sparkles, size: 15 }
                            span { class: "wm-xs", style: "color: inherit;",
                                "{lang.t(\"DEMO MODE active — showing synthetic sample data. Nothing on this PC is modified.\", \"حالت دمو فعال است — داده‌های آزمایشی نمایش داده می‌شوند و هیچ تغییری روی سیستم اعمال نمی‌شود.\")}"
                            }
                        }
                    }

                    {
                        let alerts = ctx.detected_uninstall_alerts.read().clone();
                        rsx! {
                            for ev in alerts {
                                {
                                    let ev_id = ev.id.clone();
                                    let ev_id_dismiss = ev.id.clone();
                                    let paths_for_q = ev.leftover_paths.clone();
                                    let app_n = ev.app_name.clone();
                                    rsx! {
                                        div {
                                            key: "alert-{ev_id}",
                                            class: "wm-banner wm-banner-warn wm-between wm-wrap",
                                            style: "margin: 10px 20px 0;",
                                            div { class: "wm-row-sm wm-wrap",
                                                Icon { kind: IconKind::Trash, size: 15 }
                                                span { class: "wm-xs", style: "color: inherit;",
                                                    {if lang.is_fa() {
                                                        format!("«{}» حذف شد: {} پوشه باقی‌مانده ({})", app_n, paths_for_q.len(), format_bytes(ev.total_bytes))
                                                    } else {
                                                        format!("`{}` uninstalled: {} leftover folder(s) ({})", app_n, paths_for_q.len(), format_bytes(ev.total_bytes))
                                                    }}
                                                }
                                            }
                                            div { class: "wm-row-sm",
                                                button {
                                                    class: "wm-btn wm-btn-xs",
                                                    onclick: move |_| {
                                                        for p in paths_for_q.iter() {
                                                            let is_dir = std::path::Path::new(p).is_dir();
                                                            let lbl = std::path::Path::new(p)
                                                                .file_name()
                                                                .map(|n| n.to_string_lossy().to_string())
                                                                .unwrap_or_else(|| p.clone());
                                                            ctx.toggle_queue_item(crate::safety::verdict::CleanupQueueItem {
                                                                id: format!("watch_{p}"),
                                                                path: p.clone(),
                                                                label: lbl,
                                                                size_bytes: 0,
                                                                category: "deleted_leftovers".to_string(),
                                                                verdict: crate::safety::verdict::SafetyVerdict::CheckFirst {
                                                                    reason_en: "Leftover detected immediately after app uninstall — moves to Recycle Bin.".to_string(),
                                                                    reason_fa: "بقایای شناسایی‌شده پس از حذف برنامه — انتقال امن به سطل بازیافت.".to_string(),
                                                                },
                                                                knowledge_id: None,
                                                                deletion_mode: crate::safety::verdict::DeletionMode::RecycleBin,
                                                                native_command: None,
                                                                is_dir,
                                                                source_tab: "disk_explorer".to_string(),
                                                                row_note_en: None,
                                                                row_note_fa: None,
                                                            });
                                                        }
                                                        ctx.detected_uninstall_alerts.write().retain(|a| a.id != ev_id);
                                                    },
                                                    span { "{lang.t(\"Queue Leftovers\", \"افزودن به سبد\")}" }
                                                }
                                                button {
                                                    class: "wm-btn wm-btn-ghost wm-btn-xs",
                                                    onclick: move |_| {
                                                        ctx.detected_uninstall_alerts.write().retain(|a| a.id != ev_id_dismiss);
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

                    match active {
                        NavTab::Overview => rsx! {
                            OverviewPage {
                                on_scan_system: move |_| trigger_full_scan(ctx),
                                on_index_drive: move |_| trigger_index_drive(ctx),
                                on_safe_clean: move |_| request_safe_clean_confirm(ctx),
                            }
                        },
                        NavTab::AppCaches => rsx! { AppCachesPage {} },
                        NavTab::DevAi => rsx! { DevAiPage {} },
                        NavTab::LargeFiles => rsx! { LargeFilesPage {} },
                        NavTab::AppsCli => rsx! { AppsPage {} },
                        NavTab::DiskExplorer => rsx! { DiskExplorerPage {} },
                        NavTab::RamOptimizer => rsx! { RamOptimizerPage {} },
                        NavTab::SystemTools => rsx! { SystemToolsPage {} },
                        NavTab::WindowsHealth => rsx! {
                            WindowsHealthHubPage {
                                on_scan_all: move |_| trigger_full_scan(ctx),
                                on_safe_clean: move |_| request_safe_clean_confirm(ctx),
                            }
                        },
                        NavTab::Settings => rsx! {
                            SettingsHistoryPage {
                                on_put_back: move |bid| trigger_put_back(ctx, bid),
                            }
                        },
                    }
                }
            }

            FloatingCleanupDock {}
            CleanupInspector {}
            RemovalSheet { on_completed: move |_| trigger_refresh_overview(ctx) }
            FixConfirmModal {
                on_confirm: move |(req, rp, reg)| execute_fix_confirm(ctx, req, rp, reg),
            }
            CelebrationOverlay { on_put_back: move |bid| trigger_put_back(ctx, bid) }
            YearRecapModal {}
            IgnoreListModal {}
            OnboardingFlow {}
            ToastContainer {}
        }
    }
}

/// Renders standalone HTML snapshots of our pure-Rust Dioxus UI (using `dioxus-ssr`)
/// for deterministic visual verification across EN Dark, EN Light, FA RTL, and sub-pages.
pub fn render_ssr_preview_html(lang: Lang, dark: bool, tab: NavTab) -> String {
    let mut vdom = VirtualDom::new_with_props(
        WinMedicPreviewApp,
        PreviewProps {
            initial_lang: lang,
            initial_dark: dark,
            initial_tab: tab,
        },
    );
    vdom.rebuild_in_place();
    let body = dioxus_ssr::render(&vdom);
    let head = build_custom_head();
    let html_cls = if dark { "dark" } else { "" };
    let ver = env!("CARGO_PKG_VERSION");
    format!(
        "<!doctype html><html lang=\"{}\" dir=\"{}\" class=\"{html_cls}\"><head><title>WinMedic v{ver} Pure Rust</title>{head}</head><body><div id=\"main\">{body}</div></body></html>",
        lang.code(),
        lang.dir()
    )
}

/// Writes SSR preview HTML files for all core states into `out_dir`.
pub fn export_preview_suite(out_dir: &Path) -> Result<Vec<String>, String> {
    std::fs::create_dir_all(out_dir).map_err(|e| format!("Cannot create preview dir: {e}"))?;
    let cases = [
        ("en-dark-overview.html", Lang::En, true, NavTab::Overview),
        ("en-light-overview.html", Lang::En, false, NavTab::Overview),
        ("fa-rtl-dark-overview.html", Lang::Fa, true, NavTab::Overview),
        ("en-dark-dev-ai.html", Lang::En, true, NavTab::DevAi),
        ("en-dark-disk-explorer.html", Lang::En, true, NavTab::DiskExplorer),
        ("en-dark-ram-optimizer.html", Lang::En, true, NavTab::RamOptimizer),
        ("fa-rtl-dark-ram-optimizer.html", Lang::Fa, true, NavTab::RamOptimizer),
        ("en-dark-system-tools.html", Lang::En, true, NavTab::SystemTools),
        ("fa-rtl-dark-system-tools.html", Lang::Fa, true, NavTab::SystemTools),
        ("en-dark-windows-health.html", Lang::En, true, NavTab::WindowsHealth),
        ("fa-rtl-dark-windows-health.html", Lang::Fa, true, NavTab::WindowsHealth),
        ("en-dark-settings.html", Lang::En, true, NavTab::Settings),
        ("fa-rtl-dark-settings.html", Lang::Fa, true, NavTab::Settings),
    ];
    let mut written = Vec::new();
    for (fname, lang, dark, tab) in cases {
        let html = render_ssr_preview_html(lang, dark, tab);
        let p = out_dir.join(fname);
        std::fs::write(&p, html).map_err(|e| format!("Failed writing {}: {e}", p.display()))?;
        written.push(p.to_string_lossy().to_string());
    }
    Ok(written)
}
