use crate::safety::verdict::SafetyVerdict;
use crate::ui::components::safety_mark::SafetyMark;
use crate::ui::format::format_bytes;
use crate::ui::icons::{Icon, IconKind};
use crate::ui::open_path_async;
use crate::ui::state::{use_app_ctx, Lang};
use dioxus::prelude::*;
use std::collections::{HashMap, HashSet};

fn localize_related_kind(kind: &str, lang: Lang) -> &'static str {
    match kind {
        "install" => lang.t("Install Dir", "پوشه نصب"),
        "appdata_local" => lang.t("AppData Local", "داده محلی (Local)"),
        "appdata_roaming" => lang.t("AppData Roaming", "تنظیمات (Roaming)"),
        "programdata" => lang.t("ProgramData", "داده مشترک (ProgramData)"),
        _ => lang.t("Related", "مرتبط"),
    }
}

#[component]
pub fn AppsPage() -> Element {
    let mut ctx = use_app_ctx();
    let lang = (ctx.lang)();
    let mut subtab = use_signal(|| "apps");
    let mut query = use_signal(String::new);
    let mut loading_apps = use_signal(|| false);
    let mut loading_cli = use_signal(|| false);
    let mut expanded_id = use_signal(|| Option::<String>::None);
    let mut busy_id = use_signal(|| Option::<String>::None);
    let mut confirm_uninstall_id = use_signal(|| Option::<String>::None);
    // Explicit per-app opt-in map of leftover paths selected by the user (app.id -> lowercased paths)
    let mut selected_leftovers = use_signal(HashMap::<String, HashSet<String>>::new);

    let mut load_apps = move || {
        if *loading_apps.peek() {
            return;
        }
        loading_apps.set(true);
        spawn(async move {
            match crate::v2_commands::scan_installed_apps_cmd().await {
                Ok(list) => ctx.cached_apps.set(Some(list)),
                Err(e) => ctx.push_toast("error", e),
            }
            loading_apps.set(false);
        });
    };

    let mut load_cli = move || {
        if *loading_cli.peek() {
            return;
        }
        loading_cli.set(true);
        spawn(async move {
            match crate::v2_commands::scan_cli_tools_cmd().await {
                Ok(list) => ctx.cached_cli_tools.set(Some(list)),
                Err(e) => ctx.push_toast("error", e),
            }
            loading_cli.set(false);
        });
    };

    // Reuse cached installed apps across tab switches
    let mut did_init = use_signal(|| false);
    use_effect(move || {
        if *did_init.peek() {
            return;
        }
        did_init.set(true);
        if ctx.cached_apps.peek().is_none() {
            load_apps();
        }
    });

    let q_low = query().to_lowercase();
    let app_list = ctx.cached_apps.read().clone().unwrap_or_default();
    let cli_list = ctx.cached_cli_tools.read().clone().unwrap_or_default();
    let active_loading = if subtab() == "apps" {
        loading_apps()
    } else {
        loading_cli()
    };

    rsx! {
        div { class: "wm-container",
            div { class: "wm-card-pad wm-between wm-wrap",
                div { class: "wm-row-sm wm-grow",
                    Icon { kind: IconKind::Search, size: 15 }
                    input {
                        class: "wm-input wm-grow",
                        placeholder: "{lang.t(\"Search apps, suites, or CLI packages...\", \"جست‌وجوی برنامه‌ها، مجموعه‌ها یا پکیج‌های CLI...\")}",
                        value: "{query()}",
                        oninput: move |e| query.set(e.value()),
                        onkeydown: move |e| e.stop_propagation(),
                    }
                }
                button {
                    class: "wm-btn wm-btn-primary wm-btn-sm",
                    disabled: active_loading,
                    onclick: move |_| {
                        confirm_uninstall_id.set(None);
                        if subtab() == "apps" { load_apps(); } else { load_cli(); }
                    },
                    Icon { kind: IconKind::Refresh, size: 14, class: if active_loading { "wm-spin" } else { "" } }
                    span { "{lang.t(\"Refresh\", \"بروزرسانی\")}" }
                }
            }

            div { class: "wm-pill-tabs",
                button {
                    class: if subtab() == "apps" { "wm-pill-tab active" } else { "wm-pill-tab" },
                    onclick: move |_| {
                        confirm_uninstall_id.set(None);
                        subtab.set("apps");
                    },
                    Icon { kind: IconKind::Package, size: 13 }
                    span { "{lang.t(\"Installed Apps\", \"برنامه‌های نصب‌شده\")} ({app_list.len()})" }
                }
                button {
                    class: if subtab() == "cli" { "wm-pill-tab active" } else { "wm-pill-tab" },
                    onclick: move |_| {
                        confirm_uninstall_id.set(None);
                        subtab.set("cli");
                        if ctx.cached_cli_tools.peek().is_none() && !*loading_cli.peek() {
                            load_cli();
                        }
                    },
                    Icon { kind: IconKind::Terminal, size: 13 }
                    span { "{lang.t(\"CLI Tools\", \"ابزارهای CLI\")} ({cli_list.len()})" }
                }
            }

            if subtab() == "apps" {
                if loading_apps() && ctx.cached_apps.read().is_none() {
                    div { class: "wm-empty", "{lang.t(\"Scanning installed Windows applications and shared-file relationships...\", \"در حال اسکن برنامه‌های نصب‌شده و بررسی فایل‌های اشتراکی...\")}" }
                } else {
                    {
                        let filtered: Vec<_> = app_list
                            .into_iter()
                            .filter(|a| {
                                q_low.is_empty()
                                    || a.name.to_lowercase().contains(&q_low)
                                    || a.publisher.to_lowercase().contains(&q_low)
                                    || a.suite_name.as_deref().unwrap_or("").to_lowercase().contains(&q_low)
                            })
                            .take(150)
                            .collect();
                        if filtered.is_empty() {
                            rsx! { div { class: "wm-empty", "{lang.t(\"No installed apps match your search.\", \"برنامه‌ای با این جست‌وجو یافت نشد.\")}" } }
                        } else {
                            rsx! {
                                div { class: "wm-card wm-list",
                                    for app in filtered {
                                        {
                                            let aid = app.id.clone();
                                            let is_open = expanded_id().as_deref() == Some(aid.as_str());
                                            let aid_toggle = aid.clone();
                                            let aid_confirm = aid.clone();
                                            let aid_expand_on_confirm = aid.clone();
                                            let is_confirming = confirm_uninstall_id().as_deref() == Some(aid.as_str());
                                            let shared_count = app.related_paths.iter().filter(|p| !p.shared_with.is_empty()).count();
                                            let has_uninstaller = app
                                                .uninstall_string
                                                .as_deref()
                                                .map(|s| !s.trim().is_empty())
                                                .unwrap_or(false);
                                            let selectable_leftovers: Vec<String> = app
                                                .related_paths
                                                .iter()
                                                .filter(|p| {
                                                    p.shared_with.is_empty()
                                                        && p.kind != "install"
                                                        && !matches!(p.verdict, SafetyVerdict::Protected { .. })
                                                })
                                                .map(|p| p.path.clone())
                                                .collect();
                                            let chosen_set = selected_leftovers
                                                .read()
                                                .get(&aid)
                                                .cloned()
                                                .unwrap_or_default();
                                            let opted_in_paths: Vec<String> = selectable_leftovers
                                                .iter()
                                                .filter(|p| chosen_set.contains(&p.to_lowercase()))
                                                .cloned()
                                                .collect();
                                            let opted_in_count = opted_in_paths.len();
                                            let has_selectable_leftovers = !selectable_leftovers.is_empty();
                                            let app_for_uninst = app.clone();
                                            let app_for_quit = app.clone();
                                            let is_busy = busy_id().as_deref() == Some(aid.as_str());
                                            rsx! {
                                                div { key: "{aid}", style: "border-bottom: 1px solid var(--wm-border-subtle);",
                                                    div { class: "wm-list-row",
                                                        button {
                                                            class: "wm-btn wm-btn-ghost wm-btn-icon",
                                                            style: "width: 24px; height: 24px;",
                                                            onclick: move |_| {
                                                                if expanded_id().as_deref() == Some(aid_toggle.as_str()) {
                                                                    expanded_id.set(None);
                                                                } else {
                                                                    expanded_id.set(Some(aid_toggle.clone()));
                                                                }
                                                            },
                                                            Icon {
                                                                kind: if is_open { IconKind::ChevronDown } else { IconKind::ChevronRight },
                                                                size: 14,
                                                                class: if is_open { "" } else { "wm-rtl-flip" },
                                                            }
                                                        }
                                                        div { class: "wm-grow wm-stack-sm", style: "gap: 2px;",
                                                            div { class: "wm-row-sm wm-wrap",
                                                                span { style: "font-weight: 600;", "{app.name}" }
                                                                if !app.version.is_empty() {
                                                                    span { class: "wm-badge wm-badge-neutral wm-mono", "v{app.version}" }
                                                                }
                                                                if let Some(suite) = app.suite_name.as_deref() {
                                                                    span { class: "wm-badge wm-badge-quit", "{suite}" }
                                                                }
                                                                if shared_count > 0 {
                                                                    span { class: "wm-badge wm-badge-check",
                                                                        "{lang.t(\"Shared files protected\", \"فایل اشتراکی محافظت‌شده\")}: {shared_count}"
                                                                    }
                                                                }
                                                                if app.is_running {
                                                                    span { class: "wm-badge wm-badge-quit", "{lang.t(\"Running\", \"در حال اجرا\")}" }
                                                                }
                                                                if !has_uninstaller {
                                                                    span { class: "wm-badge wm-badge-protected",
                                                                        "{lang.t(\"No native uninstaller\", \"بدون حذف‌کننده رسمی\")}"
                                                                    }
                                                                }
                                                            }
                                                            div { class: "wm-xs",
                                                                "{app.publisher}  •  {app.related_paths.len()} {lang.t(\"related path(s)\", \"مسیر مرتبط\")}"
                                                                if opted_in_count > 0 {
                                                                    "  •  {opted_in_count} {lang.t(\"leftover(s) selected\", \"باقی‌مانده انتخاب‌شده\")}"
                                                                }
                                                            }
                                                        }
                                                        span { class: "wm-bytes-col", "{format_bytes(app.total_footprint_bytes)}" }
                                                        if !has_uninstaller {
                                                            button {
                                                                class: "wm-btn wm-btn-xs",
                                                                disabled: true,
                                                                title: "{lang.t(\"No native uninstaller is registered for this app; uninstall disabled to avoid deleting AppData without uninstalling the app.\", \"حذف‌کننده رسمی برای این برنامه ثبت نشده است؛ برای جلوگیری از حذف AppData بدون حذف برنامه، این دکمه غیرفعال است.\")}",
                                                                Icon { kind: IconKind::Lock, size: 12 }
                                                                span { "{lang.t(\"No Uninstaller\", \"بدون حذف‌کننده\")}" }
                                                            }
                                                        } else if app.is_running {
                                                            div { class: "wm-row-sm",
                                                                button {
                                                                    class: "wm-btn wm-btn-xs",
                                                                    disabled: is_busy,
                                                                    title: "{lang.t(\"Close this app gracefully before uninstalling\", \"پیش از حذف، برنامه را به‌صورت ایمن ببندید\")}",
                                                                    onclick: move |_| {
                                                                        let an = app_for_quit.name.clone();
                                                                        let pids = app_for_quit.running_pids.clone();
                                                                        let id_b = app_for_quit.id.clone();
                                                                        let cur_lang = *ctx.lang.peek();
                                                                        busy_id.set(Some(id_b));
                                                                        spawn(async move {
                                                                            match crate::v2_commands::graceful_quit_app(an, vec![], pids).await {
                                                                                Ok(res) => {
                                                                                    let msg = if cur_lang.is_fa() { res.message_fa } else { res.message_en };
                                                                                    ctx.push_toast(if res.closed { "success" } else { "info" }, msg);
                                                                                    if res.closed {
                                                                                        load_apps();
                                                                                    }
                                                                                }
                                                                                Err(e) => ctx.push_toast("error", e),
                                                                            }
                                                                            busy_id.set(None);
                                                                        });
                                                                    },
                                                                    Icon { kind: IconKind::Power, size: 12 }
                                                                    span { "{lang.t(\"Quit App First\", \"ابتدا ببندید\")}" }
                                                                }
                                                            }
                                                        } else if is_confirming {
                                                            div { class: "wm-row-sm",
                                                                button {
                                                                    class: "wm-btn wm-btn-danger wm-btn-xs",
                                                                    disabled: is_busy,
                                                                    onclick: move |_| {
                                                                        let rec = app_for_uninst.clone();
                                                                        let paths = opted_in_paths.clone();
                                                                        let id_b = rec.id.clone();
                                                                        let id_clear = rec.id.clone();
                                                                        let cur_lang = *ctx.lang.peek();
                                                                        confirm_uninstall_id.set(None);
                                                                        busy_id.set(Some(id_b));
                                                                        spawn(async move {
                                                                            match crate::v2_commands::uninstall_app_cmd(rec, paths).await {
                                                                                Ok((en, fa)) => {
                                                                                    selected_leftovers.write().remove(&id_clear);
                                                                                    ctx.push_toast("success", if cur_lang.is_fa() { fa } else { en });
                                                                                    load_apps();
                                                                                }
                                                                                Err(e) => ctx.push_toast("error", e),
                                                                            }
                                                                            busy_id.set(None);
                                                                        });
                                                                    },
                                                                    "{lang.t(\"Confirm Uninstall\", \"تایید حذف\")} (+{opted_in_count})"
                                                                }
                                                                button {
                                                                    class: "wm-btn wm-btn-ghost wm-btn-xs",
                                                                    onclick: move |_| confirm_uninstall_id.set(None),
                                                                    "{lang.t(\"Cancel\", \"انصراف\")}"
                                                                }
                                                            }
                                                        } else {
                                                            button {
                                                                class: "wm-btn wm-btn-xs",
                                                                disabled: is_busy,
                                                                onclick: move |_| {
                                                                    confirm_uninstall_id.set(Some(aid_confirm.clone()));
                                                                    if has_selectable_leftovers {
                                                                        expanded_id.set(Some(aid_expand_on_confirm.clone()));
                                                                    }
                                                                },
                                                                Icon { kind: IconKind::Trash, size: 12 }
                                                                span { "{lang.t(\"Uninstall\", \"حذف کامل\")}" }
                                                            }
                                                        }
                                                    }

                                                    if is_open {
                                                        div {
                                                            style: "background: var(--wm-surface-base); padding-block: 10px 12px; padding-inline-start: 44px; padding-inline-end: 18px;",
                                                            class: "wm-stack-sm",
                                                            if app.is_running {
                                                                div { class: "wm-banner wm-banner-quit",
                                                                    Icon { kind: IconKind::AlertTriangle, size: 14 }
                                                                    span {
                                                                        "{lang.t(\"This application is currently running. Close it first before uninstalling to avoid locked files or partial removal.\", \"این برنامه هم‌اکنون در حال اجراست. پیش از حذف، ابتدا آن را ببندید تا از قفل شدن فایل‌ها و حذف ناقص جلوگیری شود.\")}"
                                                                    }
                                                                }
                                                            }
                                                            if has_selectable_leftovers {
                                                                div { class: "wm-xs",
                                                                    {lang.t(
                                                                        "Optional leftover folders (unchecked by default — check only folders you want moved to Recycle Bin after uninstall):",
                                                                        "پوشه‌های باقی‌مانده اختیاری (به‌صورت پیش‌فرض انتخاب‌نشده — فقط پوشه‌هایی را تیک بزنید که می‌خواهید پس از حذف به سطل بازیافت بروند):",
                                                                    )}
                                                                }
                                                            }
                                                            for rp in app.related_paths.iter() {
                                                                {
                                                                    let is_shared = !rp.shared_with.is_empty();
                                                                    let is_install = rp.kind == "install";
                                                                    let is_protected = matches!(rp.verdict, SafetyVerdict::Protected { .. });
                                                                    let can_select = !is_shared && !is_install && !is_protected;
                                                                    let p_key = rp.path.to_lowercase();
                                                                    let is_checked = can_select && chosen_set.contains(&p_key);
                                                                    let aid_chk = aid.clone();
                                                                    let p_key_chk = p_key.clone();
                                                                    let p_open = rp.path.clone();
                                                                    let shared_names = rp.shared_with.join(", ");
                                                                    rsx! {
                                                                        div { key: "{rp.path}", class: "wm-between wm-wrap", style: "gap: 8px;",
                                                                            div { class: "wm-row-sm wm-grow",
                                                                                input {
                                                                                    r#type: "checkbox",
                                                                                    class: "wm-checkbox",
                                                                                    checked: is_checked,
                                                                                    disabled: !can_select,
                                                                                    title: if can_select {
                                                                                        lang.t("Move this leftover folder to Recycle Bin after uninstall", "انتقال این پوشه به سطل بازیافت پس از حذف برنامه")
                                                                                    } else if is_shared {
                                                                                        lang.t("Protected — shared with other installed apps", "محافظت‌شده — مشترک با سایر برنامه‌های نصب‌شده")
                                                                                    } else {
                                                                                        lang.t("Managed by native uninstaller or protected", "تحت مدیریت حذف‌کننده رسمی یا محافظت‌شده")
                                                                                    },
                                                                                    onchange: move |_| {
                                                                                        if !can_select {
                                                                                            return;
                                                                                        }
                                                                                        let mut map = selected_leftovers.write();
                                                                                        let entry = map.entry(aid_chk.clone()).or_default();
                                                                                        if entry.contains(&p_key_chk) {
                                                                                            entry.remove(&p_key_chk);
                                                                                        } else {
                                                                                            entry.insert(p_key_chk.clone());
                                                                                        }
                                                                                    },
                                                                                }
                                                                                div { class: "wm-grow wm-stack-sm", style: "gap: 2px;",
                                                                                    div { class: "wm-row-sm wm-wrap",
                                                                                        span { class: "wm-badge wm-badge-neutral", "{localize_related_kind(&rp.kind, lang)}" }
                                                                                        SafetyMark { verdict: rp.verdict.clone() }
                                                                                        span { class: "wm-xs wm-mono wm-truncate ltr-block", "{rp.path}" }
                                                                                    }
                                                                                    if is_shared {
                                                                                        div { class: "wm-xs",
                                                                                            "{lang.t(\"Shared with\", \"مشترک با\")}: {shared_names}"
                                                                                        }
                                                                                    }
                                                                                }
                                                                            }
                                                                            div { class: "wm-row-sm wm-shrink-0",
                                                                                span { class: "wm-xs wm-tabular ltr-block", "{format_bytes(rp.size_bytes)}" }
                                                                                button {
                                                                                    class: "wm-btn wm-btn-ghost wm-btn-xs",
                                                                                    title: "{lang.t(\"Open in Explorer\", \"نمایش در Explorer\")}",
                                                                                    aria_label: "{lang.t(\"Open in Explorer\", \"نمایش در Explorer\")}",
                                                                                    onclick: move |_| open_path_async(ctx, p_open.clone()),
                                                                                    Icon { kind: IconKind::FolderOpen, size: 12 }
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
            } else {
                if loading_cli() && ctx.cached_cli_tools.read().is_none() {
                    div { class: "wm-empty", "{lang.t(\"Scanning Winget, Scoop, npm, Cargo, uv & Go packages...\", \"در حال اسکن پکیج‌های Winget، Scoop، npm، Cargo، uv و Go...\")}" }
                } else {
                    {
                        let filtered: Vec<_> = cli_list
                            .into_iter()
                            .filter(|p| {
                                q_low.is_empty()
                                    || p.name.to_lowercase().contains(&q_low)
                                    || p.manager.to_lowercase().contains(&q_low)
                            })
                            .collect();
                        if filtered.is_empty() {
                            rsx! { div { class: "wm-empty", "{lang.t(\"No CLI packages found.\", \"پکیج CLI یافت نشد.\")}" } }
                        } else {
                            rsx! {
                                div { class: "wm-card wm-list",
                                    for pkg in filtered {
                                        {
                                            let mgr_u = pkg.manager.clone();
                                            let name_u = pkg.name.clone();
                                            let mgr_r = pkg.manager.clone();
                                            let name_r = pkg.name.clone();
                                            let pid = pkg.id.clone();
                                            let pid2 = pkg.id.clone();
                                            let pid_confirm = format!("cli:{}", pkg.id);
                                            let pid_confirm_btn = pid_confirm.clone();
                                            let is_confirming = confirm_uninstall_id().as_deref() == Some(pid_confirm.as_str());
                                            let is_busy = busy_id().as_deref() == Some(pkg.id.as_str());
                                            rsx! {
                                                div { key: "{pkg.id}", class: "wm-list-row",
                                                    span { class: "wm-badge wm-badge-neutral", "{pkg.manager}" }
                                                    div { class: "wm-grow",
                                                        div { style: "font-weight: 600; font-size: 13px;", "{pkg.name}" }
                                                        div { class: "wm-xs wm-mono ltr-block",
                                                            "{pkg.version}"
                                                            if let Some(av) = pkg.available_version.as_deref() {
                                                                " → {av}"
                                                            }
                                                        }
                                                    }
                                                    div { class: "wm-row-sm",
                                                        if pkg.update_preview.is_some() && !is_confirming {
                                                            button {
                                                                class: "wm-btn wm-btn-xs",
                                                                disabled: is_busy,
                                                                onclick: move |_| {
                                                                    busy_id.set(Some(pid.clone()));
                                                                    let m = mgr_u.clone();
                                                                    let n = name_u.clone();
                                                                    let cur_lang = *ctx.lang.peek();
                                                                    spawn(async move {
                                                                        match crate::v2_commands::run_cli_package_action_cmd(m, n, "update".to_string()).await {
                                                                            Ok((en, fa)) => {
                                                                                ctx.push_toast("success", if cur_lang.is_fa() { fa } else { en });
                                                                                load_cli();
                                                                            }
                                                                            Err(e) => ctx.push_toast("error", e),
                                                                        }
                                                                        busy_id.set(None);
                                                                    });
                                                                },
                                                                "{lang.t(\"Update\", \"آپدیت\")}"
                                                            }
                                                        }
                                                        if is_confirming {
                                                            button {
                                                                class: "wm-btn wm-btn-danger wm-btn-xs",
                                                                disabled: is_busy,
                                                                onclick: move |_| {
                                                                    confirm_uninstall_id.set(None);
                                                                    busy_id.set(Some(pid2.clone()));
                                                                    let m = mgr_r.clone();
                                                                    let n = name_r.clone();
                                                                    let cur_lang = *ctx.lang.peek();
                                                                    spawn(async move {
                                                                        match crate::v2_commands::run_cli_package_action_cmd(m, n, "uninstall".to_string()).await {
                                                                            Ok((en, fa)) => {
                                                                                ctx.push_toast("success", if cur_lang.is_fa() { fa } else { en });
                                                                                load_cli();
                                                                            }
                                                                            Err(e) => ctx.push_toast("error", e),
                                                                        }
                                                                        busy_id.set(None);
                                                                    });
                                                                },
                                                                "{lang.t(\"Confirm\", \"تایید حذف\")}"
                                                            }
                                                            button {
                                                                class: "wm-btn wm-btn-ghost wm-btn-xs",
                                                                onclick: move |_| confirm_uninstall_id.set(None),
                                                                "{lang.t(\"Cancel\", \"انصراف\")}"
                                                            }
                                                        } else {
                                                            button {
                                                                class: "wm-btn wm-btn-ghost wm-btn-xs",
                                                                disabled: is_busy,
                                                                onclick: move |_| confirm_uninstall_id.set(Some(pid_confirm_btn.clone())),
                                                                "{lang.t(\"Uninstall\", \"حذف\")}"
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
