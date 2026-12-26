use crate::safety::verdict::{CleanupQueueItem, DeletionMode, SafetyVerdict};
use crate::ui::components::safety_mark::SafetyMark;
use crate::ui::format::format_bytes;
use crate::ui::icons::{Icon, IconKind};
use crate::ui::open_path_async;
use crate::ui::state::{use_app_ctx, Lang};
use dioxus::prelude::*;

fn localize_large_cat(cat: &str, lang: Lang) -> &'static str {
    match cat {
        "installer" => lang.t("Installer", "فایل نصب"),
        "vm" => lang.t("VM / ISO", "ماشین مجازی / ISO"),
        "archive" => lang.t("Archive", "آرشیو"),
        "video" => lang.t("Media", "رسانه"),
        "ai_model" => lang.t("AI Model", "مدل AI"),
        "incomplete" => lang.t("Incomplete", "دانلود ناتمام"),
        _ => lang.t("Other", "سایر"),
    }
}

#[component]
pub fn LargeFilesPage() -> Element {
    let mut ctx = use_app_ctx();
    let lang = (ctx.lang)();
    let mut subtab = use_signal(|| "large");
    let mut min_mb = use_signal(|| 100u64);
    let mut cat_filter = use_signal(|| "all".to_string());
    let mut loading_large = use_signal(|| false);
    let mut loading_dups = use_signal(|| false);
    let mut loading_steam = use_signal(|| false);
    let mut busy_path = use_signal(|| Option::<String>::None);

    let mut scan_large = move |threshold: u64| {
        if *loading_large.peek() {
            return;
        }
        let rev = *ctx.cleanup_revision.peek();
        loading_large.set(true);
        spawn(async move {
            match crate::v2_commands::scan_large_files_cmd(threshold, None).await {
                Ok(r) => ctx.cached_large_files.set(Some((rev, threshold, r))),
                Err(e) => ctx.push_toast("error", e),
            }
            loading_large.set(false);
        });
    };

    let mut scan_dups = move || {
        if *loading_dups.peek() {
            return;
        }
        let rev = *ctx.cleanup_revision.peek();
        loading_dups.set(true);
        spawn(async move {
            match crate::v2_commands::scan_duplicates_cmd(10, None).await {
                Ok(r) => ctx.cached_duplicates.set(Some((rev, r))),
                Err(e) => ctx.push_toast("error", e),
            }
            loading_dups.set(false);
        });
    };

    let mut scan_steam = move || {
        if *loading_steam.peek() {
            return;
        }
        loading_steam.set(true);
        spawn(async move {
            match crate::v2_commands::scan_unplayed_steam_games_cmd(60, 1u64 << 30).await {
                Ok(r) => ctx.cached_steam_games.set(Some(r)),
                Err(e) => ctx.push_toast("error", e),
            }
            loading_steam.set(false);
        });
    };

    // Reuse cached large files & duplicates across tab switches; rescan on cleanup_revision bump
    use_effect(move || {
        let rev = (ctx.cleanup_revision)();
        let thresh = *min_mb.peek();
        let large_fresh = ctx
            .cached_large_files
            .peek()
            .as_ref()
            .map(|(r, t, _)| *r == rev && *t == thresh)
            .unwrap_or(false);
        if !large_fresh {
            scan_large(thresh);
        }
        let dups_stale = ctx
            .cached_duplicates
            .peek()
            .as_ref()
            .map(|(r, _)| *r != rev)
            .unwrap_or(false);
        if dups_stale {
            scan_dups();
        }
    });

    let current_large = ctx.cached_large_files.read().as_ref().map(|(_, _, r)| r.clone());
    let current_dup = ctx.cached_duplicates.read().as_ref().map(|(_, r)| r.clone());
    let current_steam = ctx.cached_steam_games.read().clone();
    let is_busy_tab = match subtab() {
        "large" => loading_large(),
        "steam" => loading_steam(),
        _ => loading_dups(),
    };

    rsx! {
        div { class: "wm-container",
            div { class: "wm-card-pad wm-between wm-wrap",
                div { class: "wm-stack-sm", style: "gap: 4px;",
                    div { class: "wm-label",
                        if subtab() == "large" {
                            "{lang.t(\"Large Files, Installers & VMs\", \"فایل‌های حجیم، فایل‌های نصب و ماشین‌های مجازی\")}"
                        } else if subtab() == "steam" {
                            "{lang.t(\"Unplayed Steam Games (60+ Days / Never Played)\", \"بازی‌های Steam بازی‌نشده (بیش از ۶۰ روز / اجرا نشده)\")}"
                        } else {
                            "{lang.t(\"3-Stage Verified Duplicates (SHA-256)\", \"فایل‌های تکراری راستی‌آزمایی‌شده با SHA-256\")}"
                        }
                    }
                    div { class: "wm-hero-metric",
                        if subtab() == "large" {
                            "{format_bytes(current_large.as_ref().map(|r| r.total_bytes).unwrap_or(0))}"
                        } else if subtab() == "steam" {
                            "{format_bytes(current_steam.as_ref().map(|r| r.total_reclaimable_bytes).unwrap_or(0))}"
                        } else {
                            "{format_bytes(current_dup.as_ref().map(|r| r.total_reclaimable_bytes).unwrap_or(0))}"
                        }
                    }
                }

                div { class: "wm-row-sm wm-wrap",
                    if subtab() == "large" {
                        select {
                            class: "wm-select",
                            value: "{min_mb()}",
                            onchange: move |e| {
                                if let Ok(v) = e.value().parse::<u64>() {
                                    min_mb.set(v);
                                    scan_large(v);
                                }
                            },
                            option { value: "50", ">= 50 MB" }
                            option { value: "100", ">= 100 MB" }
                            option { value: "250", ">= 250 MB" }
                            option { value: "500", ">= 500 MB" }
                        }
                    }
                    button {
                        class: "wm-btn wm-btn-primary wm-btn-sm",
                        disabled: is_busy_tab,
                        onclick: move |_| {
                            match subtab() {
                                "large" => scan_large(min_mb()),
                                "steam" => scan_steam(),
                                _ => scan_dups(),
                            }
                        },
                        Icon { kind: IconKind::Refresh, size: 14, class: if is_busy_tab { "wm-spin" } else { "" } }
                        span { "{lang.t(\"Scan\", \"اسکن\")}" }
                    }
                }
            }

            div { class: "wm-pill-tabs",
                button {
                    class: if subtab() == "large" { "wm-pill-tab active" } else { "wm-pill-tab" },
                    onclick: move |_| subtab.set("large"),
                    Icon { kind: IconKind::FileBox, size: 13 }
                    span { "{lang.t(\"Large Files\", \"فایل‌های حجیم\")}" }
                }
                button {
                    class: if subtab() == "dups" { "wm-pill-tab active" } else { "wm-pill-tab" },
                    onclick: move |_| {
                        subtab.set("dups");
                        if ctx.cached_duplicates.peek().is_none() { scan_dups(); }
                    },
                    Icon { kind: IconKind::Layers, size: 13 }
                    span { "{lang.t(\"Duplicates (SHA-256)\", \"تکراری‌ها (SHA-256)\")}" }
                }
                button {
                    class: if subtab() == "steam" { "wm-pill-tab active" } else { "wm-pill-tab" },
                    onclick: move |_| {
                        subtab.set("steam");
                        if ctx.cached_steam_games.peek().is_none() { scan_steam(); }
                    },
                    Icon { kind: IconKind::Package, size: 13 }
                    span { "{lang.t(\"Unplayed Steam Games\", \"بازی‌های Steam بازی‌نشده\")}" }
                }
            }

            if subtab() == "large" {
                div { class: "wm-pill-tabs",
                    for (k, en, fa) in [
                        ("all", "All", "همه"),
                        ("installer", "Installers", "فایل‌های نصب"),
                        ("vm", "VMs & ISOs", "ماشین مجازی و ISO"),
                        ("archive", "Archives", "آرشیوها"),
                        ("video", "Media", "رسانه"),
                        ("ai_model", "AI Models", "مدل‌های AI"),
                        ("incomplete", "Incomplete", "دانلود ناتمام"),
                        ("other", "Other", "سایر"),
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

                if loading_large() && current_large.is_none() {
                    div { class: "wm-empty", "{lang.t(\"Scanning user folders for large files...\", \"در حال اسکن فایل‌های حجیم...\")}" }
                } else if let Some(rep) = current_large {
                    {
                        let filtered: Vec<_> = rep
                            .items
                            .iter()
                            .filter(|i| cat_filter() == "all" || i.category == cat_filter())
                            .cloned()
                            .collect();
                        if filtered.is_empty() {
                            rsx! { div { class: "wm-empty", "{lang.t(\"No files match this filter.\", \"فایلی با این فیلتر یافت نشد.\")}" } }
                        } else {
                            rsx! {
                                div { class: "wm-card wm-list",
                                    for item in filtered {
                                        {
                                            let is_protected = matches!(item.verdict, SafetyVerdict::Protected { .. });
                                            let queued = !is_protected && ctx.is_queued(&item.path);
                                            let installed_hint = item.installer_already_installed == Some(true);
                                            let q_item = CleanupQueueItem {
                                                id: item.id.clone(),
                                                path: item.path.clone(),
                                                label: item.name.clone(),
                                                size_bytes: item.size_bytes,
                                                category: "large_files".to_string(),
                                                verdict: item.verdict.clone(),
                                                knowledge_id: None,
                                                deletion_mode: DeletionMode::RecycleBin,
                                                native_command: None,
                                                is_dir: false,
                                                source_tab: "large_files".to_string(),
                                                row_note_en: if installed_hint { Some("App appears already installed.".to_string()) } else { None },
                                                row_note_fa: if installed_hint { Some("به‌نظر می‌رسد این برنامه قبلاً نصب شده است.".to_string()) } else { None },
                                            };
                                            let p_open = item.path.clone();
                                            let p_move = item.path.clone();
                                            let p_od = item.path.clone();
                                            let is_od = item.is_onedrive_local;
                                            let row_busy = busy_path().as_deref() == Some(item.path.as_str());
                                            rsx! {
                                                div { key: "{item.path.to_lowercase()}", class: "wm-list-row",
                                                    input {
                                                        r#type: "checkbox",
                                                        class: "wm-checkbox",
                                                        checked: queued,
                                                        disabled: is_protected,
                                                        onchange: move |_| {
                                                            if !is_protected {
                                                                ctx.toggle_queue_item(q_item.clone());
                                                            }
                                                        },
                                                    }
                                                    div { class: "wm-grow wm-stack-sm", style: "gap: 2px;",
                                                        div { class: "wm-row-sm wm-wrap",
                                                            span { style: "font-weight: 600;", "{item.name}" }
                                                            span { class: "wm-badge wm-badge-neutral", "{localize_large_cat(&item.category, lang)}" }
                                                            if installed_hint {
                                                                span { class: "wm-badge wm-badge-safe", "{lang.t(\"Already installed\", \"نصب‌شده\")}" }
                                                            }
                                                            if let (Some(ref en), Some(ref fa)) = (&item.friendly_disk_label_en, &item.friendly_disk_label_fa) {
                                                                span { class: "wm-badge wm-badge-net", "{lang.t(en, fa)}" }
                                                            }
                                                            SafetyMark { verdict: item.verdict.clone() }
                                                        }
                                                        div { class: "wm-xs wm-mono wm-truncate ltr-block", "{item.path}" }
                                                    }
                                                    span { class: "wm-bytes-col", "{format_bytes(item.size_bytes)}" }
                                                    div { class: "wm-row-sm",
                                                        if is_od {
                                                            button {
                                                                class: "wm-btn wm-btn-xs",
                                                                disabled: row_busy,
                                                                onclick: move |_| {
                                                                    let p = p_od.clone();
                                                                    busy_path.set(Some(p.clone()));
                                                                    spawn(async move {
                                                                        match crate::v2_commands::offload_onedrive_file_cmd(p).await {
                                                                            Ok((en, fa)) => {
                                                                                ctx.push_toast("success", if lang.is_fa() { fa } else { en });
                                                                                scan_large(*min_mb.peek());
                                                                            }
                                                                            Err(e) => ctx.push_toast("error", e),
                                                                        }
                                                                        busy_path.set(None);
                                                                    });
                                                                },
                                                                Icon { kind: IconKind::Cloud, size: 12 }
                                                                span { "{lang.t(\"Offload\", \"ابری\")}" }
                                                            }
                                                        }
                                                        button {
                                                            class: "wm-btn wm-btn-xs",
                                                            disabled: row_busy,
                                                            onclick: move |_| {
                                                                let src = p_move.clone();
                                                                busy_path.set(Some(src.clone()));
                                                                spawn(async move {
                                                                    if let Some(dest) = rfd::AsyncFileDialog::new().pick_folder().await {
                                                                        let d = dest.path().to_string_lossy().to_string();
                                                                        match crate::v2_commands::move_file_verified_cmd(src, d).await {
                                                                            Ok((dst, sz, _)) => {
                                                                                let msg = if lang.is_fa() {
                                                                                    format!("انتقال تأییدشده با SHA-256 ({}) به {dst}", format_bytes(sz))
                                                                                } else {
                                                                                    format!("SHA-256 verified move ({}) -> {dst}", format_bytes(sz))
                                                                                };
                                                                                ctx.push_toast("success", msg);
                                                                                scan_large(*min_mb.peek());
                                                                            }
                                                                            Err(e) => ctx.push_toast("error", e),
                                                                        }
                                                                    }
                                                                    busy_path.set(None);
                                                                });
                                                            },
                                                            Icon { kind: IconKind::Upload, size: 12 }
                                                            span { "{lang.t(\"Move\", \"انتقال\")}" }
                                                        }
                                                        button {
                                                            class: "wm-btn wm-btn-ghost wm-btn-icon",
                                                            aria_label: "{lang.t(\"Open in Explorer\", \"نمایش در Explorer\")}",
                                                            onclick: move |_| open_path_async(ctx, p_open.clone()),
                                                            Icon { kind: IconKind::FolderOpen, size: 14 }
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
            } else if subtab() == "steam" {
                if loading_steam() && current_steam.is_none() {
                    div { class: "wm-empty", "{lang.t(\"Scanning all Steam libraries across drives...\", \"در حال اسکن تمام کتابخانه‌های Steam در همه درایوها...\")}" }
                } else if let Some(rep) = current_steam {
                    if !rep.steam_detected {
                        div { class: "wm-empty", "{lang.t(\"No Steam installation detected on this PC.\", \"برنامه Steam روی این سیستم شناسایی نشد.\")}" }
                    } else if rep.unplayed_games.is_empty() {
                        div { class: "wm-empty", "{lang.t(\"All your installed Steam games (>= 1 GB) have been played within the last 60 days!\", \"همه بازی‌های بالای ۱ گیگ Steam در ۶۰ روز گذشته اجرا شده‌اند!\")}" }
                    } else {
                        div { class: "wm-card wm-list",
                            div { class: "wm-list-row", style: "background: var(--wm-fill-secondary);",
                                span { class: "wm-xs",
                                    "{rep.unplayed_games.len()} {lang.t(\"game(s) across\", \"بازی در\")} {rep.library_count} {lang.t(\"Steam library(s) — uninstalls cleanly via Steam itself\", \"کتابخانه Steam — حذف تمیز از طریق خود Steam\")}"
                                }
                            }
                            for game in rep.unplayed_games.iter() {
                                {
                                    let aid = game.app_id.clone();
                                    let ipath = game.install_path.clone();
                                    let detail = if game.never_played {
                                        lang.t("Never played", "هرگز اجرا نشده").to_string()
                                    } else if let Some(days) = game.days_since_played {
                                        if lang.is_fa() {
                                            format!("آخرین اجرا: {days} روز پیش")
                                        } else {
                                            format!("Last played {days} days ago")
                                        }
                                    } else {
                                        String::new()
                                    };
                                    rsx! {
                                        div { key: "steam-{game.app_id}", class: "wm-list-row",
                                            div { class: "wm-grow wm-stack-sm", style: "gap: 2px;",
                                                div { class: "wm-row-sm wm-wrap",
                                                    span { style: "font-weight: 600;", "{game.name}" }
                                                    span { class: "wm-badge wm-badge-check", "{detail}" }
                                                    span { class: "wm-badge wm-badge-neutral ltr-block", "AppID {game.app_id}" }
                                                }
                                                div { class: "wm-xs wm-mono wm-truncate ltr-block", "{game.install_path}" }
                                            }
                                            span { class: "wm-bytes-col", "{format_bytes(game.size_bytes)}" }
                                            div { class: "wm-row-sm",
                                                button {
                                                    class: "wm-btn wm-btn-danger wm-btn-xs",
                                                    onclick: move |_| {
                                                        let id = aid.clone();
                                                        let cur_lang = *ctx.lang.peek();
                                                        spawn(async move {
                                                            match crate::v2_commands::launch_steam_uninstall_cmd(id).await {
                                                                Ok(()) => ctx.push_toast("info", cur_lang.t("Opened Steam uninstall dialog.", "پنجره حذف رسمی Steam باز شد.")),
                                                                Err(e) => ctx.push_toast("error", e),
                                                            }
                                                        });
                                                    },
                                                    Icon { kind: IconKind::Trash, size: 12 }
                                                    span { "{lang.t(\"Uninstall in Steam\", \"حذف با Steam\")}" }
                                                }
                                                button {
                                                    class: "wm-btn wm-btn-ghost wm-btn-icon",
                                                    aria_label: "{lang.t(\"Open in Explorer\", \"نمایش در Explorer\")}",
                                                    onclick: move |_| open_path_async(ctx, ipath.clone()),
                                                    Icon { kind: IconKind::FolderOpen, size: 14 }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            } else if loading_dups() && current_dup.is_none() {
                div { class: "wm-empty", "{lang.t(\"Running 3-stage SHA-256 duplicate scan (skipping cloud placeholders & NTFS hardlinks)...\", \"در حال اسکن ۳-مرحله‌ای تکراری‌ها با SHA-256...\")}" }
            } else if let Some(rep) = current_dup {
                if rep.groups.is_empty() {
                    div { class: "wm-empty", "{lang.t(\"No exact SHA-256 duplicate files (>= 10 MB) found.\", \"فایل تکراری دقیق (بالای ۱۰ مگابایت) یافت نشد.\")}" }
                } else {
                    div { class: "wm-stack",
                        div { class: "wm-between wm-wrap",
                            div { class: "wm-small",
                                "{rep.groups.len()} {lang.t(\"duplicate group(s)\", \"گروه تکراری\")} • {format_bytes(rep.total_reclaimable_bytes)} {lang.t(\"reclaimable\", \"قابل آزادسازی\")}"
                                if rep.skipped_hardlinks > 0 {
                                    " • {rep.skipped_hardlinks} {lang.t(\"NTFS hardlink(s) skipped\", \"هاردلینک NTFS رد شد\")}"
                                }
                            }
                            button {
                                class: "wm-btn wm-btn-sm",
                                onclick: move |_| {
                                    let mut items = Vec::new();
                                    for g in &rep.groups {
                                        for f in &g.files {
                                            if !f.is_recommended_keeper {
                                                items.push(CleanupQueueItem {
                                                    id: format!("dup_{}", f.path),
                                                    path: f.path.clone(),
                                                    label: f.name.clone(),
                                                    size_bytes: g.size_bytes,
                                                    category: "duplicates".to_string(),
                                                    verdict: SafetyVerdict::CheckFirst {
                                                        reason_en: "Exact SHA-256 duplicate; keeper copy preserved.".to_string(),
                                                        reason_fa: "نسخه تکراری دقیق SHA-256؛ نسخه اصلی حفظ می‌شود.".to_string(),
                                                    },
                                                    knowledge_id: None,
                                                    deletion_mode: DeletionMode::RecycleBin,
                                                    native_command: None,
                                                    is_dir: false,
                                                    source_tab: "duplicates".to_string(),
                                                    row_note_en: Some("Smart Keeper copy remains untouched.".to_string()),
                                                    row_note_fa: Some("نسخه اصلی پیشنهادی دست‌نخورده باقی می‌ماند.".to_string()),
                                                });
                                            }
                                        }
                                    }
                                    let n = items.len();
                                    ctx.add_queue_items(items);
                                    ctx.push_toast("info", format!("{n} {}", lang.t("duplicate copies queued", "نسخه تکراری به سبد اضافه شد")));
                                },
                                "{lang.t(\"Queue Non-Keepers\", \"افزودن نسخه‌های اضافی\")}"
                            }
                        }

                        for g in rep.groups.iter() {
                            {
                                let short_hash: String = g.hash_sha256.chars().take(16).collect();
                                rsx! {
                                    div { key: "{g.hash_sha256}", class: "wm-card wm-list",
                                        div { class: "wm-list-row", style: "background: var(--wm-fill-secondary);",
                                            span { class: "wm-xs wm-mono ltr-block", "SHA-256: {short_hash}…" }
                                            span { class: "wm-grow" }
                                            span { class: "wm-bytes-col", "{format_bytes(g.size_bytes)} × {g.files.len()}" }
                                        }
                                        for f in g.files.iter() {
                                            {
                                                let queued = ctx.is_queued(&f.path);
                                                let q_item = CleanupQueueItem {
                                                    id: format!("dup_{}", f.path),
                                                    path: f.path.clone(),
                                                    label: f.name.clone(),
                                                    size_bytes: g.size_bytes,
                                                    category: "duplicates".to_string(),
                                                    verdict: SafetyVerdict::CheckFirst {
                                                        reason_en: "Exact SHA-256 duplicate copy.".to_string(),
                                                        reason_fa: "نسخه تکراری دقیق SHA-256.".to_string(),
                                                    },
                                                    knowledge_id: None,
                                                    deletion_mode: DeletionMode::RecycleBin,
                                                    native_command: None,
                                                    is_dir: false,
                                                    source_tab: "duplicates".to_string(),
                                                    row_note_en: None,
                                                    row_note_fa: None,
                                                };
                                                rsx! {
                                                    div { key: "{f.path.to_lowercase()}", class: "wm-list-row",
                                                        input {
                                                            r#type: "checkbox",
                                                            class: "wm-checkbox",
                                                            checked: queued,
                                                            disabled: f.is_recommended_keeper,
                                                            onchange: move |_| ctx.toggle_queue_item(q_item.clone()),
                                                        }
                                                        div { class: "wm-grow wm-stack-sm", style: "gap: 2px;",
                                                            div { class: "wm-row-sm",
                                                                span { style: "font-weight: 600;", "{f.name}" }
                                                                if f.is_recommended_keeper {
                                                                    span { class: "wm-badge wm-badge-safe", "{lang.t(\"Keep\", \"نسخه اصلی\")}" }
                                                                }
                                                            }
                                                            div { class: "wm-xs wm-mono wm-truncate ltr-block", "{f.path}" }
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
