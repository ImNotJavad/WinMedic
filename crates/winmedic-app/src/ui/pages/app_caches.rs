use crate::safety::verdict::{CleanupQueueItem, DeletionMode, SafetyVerdict};
use crate::scanners::app_caches::AppCacheGroup;
use crate::ui::components::safety_mark::{SafetyMark, WhatIsThisButton};
use crate::ui::format::format_bytes;
use crate::ui::icons::{Icon, IconKind};
use crate::ui::open_path_async;
use crate::ui::state::{use_app_ctx, Lang};
use dioxus::prelude::*;

fn localize_cache_cat(cat: &str, lang: Lang) -> &'static str {
    match cat {
        "browser" => lang.t("Browser", "مرورگر"),
        "app" => lang.t("App", "برنامه"),
        "system_temp" => lang.t("System Temp", "تمپ سیستم"),
        "shader" => lang.t("GPU Shaders", "شیدر گرافیکی"),
        _ => lang.t("Cache", "کش"),
    }
}

fn build_group_queue_items(g: &AppCacheGroup) -> Vec<CleanupQueueItem> {
    if !g.path_sizes.is_empty() {
        return g
            .path_sizes
            .iter()
            .enumerate()
            .map(|(idx, (p, sz))| CleanupQueueItem {
                id: format!("{}_{idx}", g.id),
                path: p.clone(),
                label: g.app_name.clone(),
                size_bytes: *sz,
                category: "app_caches".to_string(),
                verdict: g.verdict.clone(),
                knowledge_id: g.knowledge_id.clone(),
                deletion_mode: DeletionMode::RecycleBin,
                native_command: None,
                is_dir: true,
                source_tab: "app_caches".to_string(),
                row_note_en: Some("Regenerates automatically on next launch.".to_string()),
                row_note_fa: Some("در اجرای بعدی برنامه به‌صورت خودکار بازسازی می‌شود.".to_string()),
            })
            .collect();
    }
    let per_path = g.total_bytes / (g.paths.len().max(1) as u64);
    g.paths
        .iter()
        .enumerate()
        .map(|(idx, p)| CleanupQueueItem {
            id: format!("{}_{idx}", g.id),
            path: p.clone(),
            label: g.app_name.clone(),
            size_bytes: per_path,
            category: "app_caches".to_string(),
            verdict: g.verdict.clone(),
            knowledge_id: g.knowledge_id.clone(),
            deletion_mode: DeletionMode::RecycleBin,
            native_command: None,
            is_dir: true,
            source_tab: "app_caches".to_string(),
            row_note_en: Some("Regenerates automatically on next launch.".to_string()),
            row_note_fa: Some("در اجرای بعدی برنامه به‌صورت خودکار بازسازی می‌شود.".to_string()),
        })
        .collect()
}

#[component]
pub fn AppCachesPage() -> Element {
    let mut ctx = use_app_ctx();
    let lang = (ctx.lang)();
    let mut loading = use_signal(|| false);
    let mut expanded = use_signal(|| Option::<String>::None);
    let mut vacuuming = use_signal(|| Option::<String>::None);

    let mut run_scan = move || {
        if *loading.peek() {
            return;
        }
        let rev = *ctx.cleanup_revision.peek();
        loading.set(true);
        spawn(async move {
            match crate::v2_commands::scan_app_caches_v2().await {
                Ok(r) => ctx.cached_app_caches.set(Some((rev, r))),
                Err(e) => ctx.push_toast("error", e),
            }
            loading.set(false);
        });
    };

    // Reuse cached report across tab switches; rescan only on first load or cleanup_revision change
    use_effect(move || {
        let rev = (ctx.cleanup_revision)();
        let is_fresh = ctx
            .cached_app_caches
            .peek()
            .as_ref()
            .map(|(cached_rev, _)| *cached_rev == rev)
            .unwrap_or(false);
        if !is_fresh {
            run_scan();
        }
    });

    let current = ctx.cached_app_caches.read().as_ref().map(|(_, r)| r.clone());
    let total_bytes = current.as_ref().map(|r| r.total_reclaimable_bytes).unwrap_or(0);

    rsx! {
        div { class: "wm-container",
            div { class: "wm-card-pad wm-between wm-wrap",
                div { class: "wm-stack-sm", style: "gap: 4px;",
                    div { class: "wm-label", "{lang.t(\"App, Browser & SQLite Caches\", \"کش برنامه‌ها، مرورگرها و دیتابیس‌های SQLite\")}" }
                    div { class: "wm-hero-metric", "{format_bytes(total_bytes)}" }
                    div { class: "wm-xs",
                        "{lang.t(\"Passwords, cookies, logins, bookmarks & browser history are NEVER touched.\", \"پسوردها، کوکی‌ها، حساب‌ها، بوکمارک‌ها و تاریخچه مرورگر هرگز لمس نمی‌شوند.\")}"
                    }
                }

                div { class: "wm-row-sm",
                    if let Some(rep) = current.clone() {
                        button {
                            class: "wm-btn wm-btn-sm",
                            onclick: move |_| {
                                let mut items = Vec::new();
                                for g in &rep.groups {
                                    if matches!(g.verdict, SafetyVerdict::Safe) {
                                        items.extend(build_group_queue_items(g));
                                    }
                                }
                                let n = items.len();
                                ctx.add_queue_items(items);
                                ctx.push_toast(
                                    "info",
                                    format!("{n} {}", lang.t("safe cache path(s) added to Cleanup List", "مسیر کش ایمن به سبد پاک‌سازی اضافه شد")),
                                );
                            },
                            Icon { kind: IconKind::CheckCircle, size: 14 }
                            span { "{lang.t(\"Queue All Safe\", \"افزودن همه ایمن‌ها\")}" }
                        }
                    }

                    button {
                        class: "wm-btn wm-btn-primary wm-btn-sm",
                        disabled: loading(),
                        onclick: move |_| run_scan(),
                        Icon { kind: IconKind::Refresh, size: 14, class: if loading() { "wm-spin" } else { "" } }
                        span { "{lang.t(\"Rescan Caches\", \"اسکن مجدد\")}" }
                    }
                }
            }

            if loading() && current.is_none() {
                div { class: "wm-empty", "{lang.t(\"Scanning app and browser caches...\", \"در حال اسکن کش برنامه‌ها و مرورگرها...\")}" }
            } else if let Some(rep) = current {
                if rep.groups.is_empty() {
                    div { class: "wm-empty", "{lang.t(\"No large regenerable app caches detected.\", \"کش پرحجمی در برنامه‌ها یافت نشد.\")}" }
                } else {
                    div { class: "wm-card wm-list",
                        for group in rep.groups.iter() {
                            {
                                let gid = group.id.clone();
                                let is_open = expanded().as_deref() == Some(gid.as_str());
                                let gid_toggle = gid.clone();
                                let first_path = group.paths.first().cloned().unwrap_or_default();
                                let is_protected = matches!(group.verdict, SafetyVerdict::Protected { .. });
                                let all_queued = !is_protected && !group.paths.is_empty() && group.paths.iter().all(|p| ctx.is_queued(p));
                                let g_clone = group.clone();
                                rsx! {
                                    div { key: "{gid}", style: "border-bottom: 1px solid var(--wm-border-subtle);",
                                        div { class: "wm-list-row",
                                            input {
                                                r#type: "checkbox",
                                                class: "wm-checkbox",
                                                checked: all_queued,
                                                disabled: is_protected || group.paths.is_empty(),
                                                onchange: move |_| {
                                                    if is_protected {
                                                        return;
                                                    }
                                                    if all_queued {
                                                        for p in &g_clone.paths {
                                                            ctx.remove_queue_path(p);
                                                        }
                                                    } else {
                                                        ctx.add_queue_items(build_group_queue_items(&g_clone));
                                                    }
                                                },
                                            }
                                            button {
                                                class: "wm-btn wm-btn-ghost wm-btn-icon",
                                                style: "width: 24px; height: 24px;",
                                                onclick: move |_| {
                                                    if expanded().as_deref() == Some(gid_toggle.as_str()) {
                                                        expanded.set(None);
                                                    } else {
                                                        expanded.set(Some(gid_toggle.clone()));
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
                                                    span { style: "font-weight: 600;", "{group.app_name}" }
                                                    span { class: "wm-badge wm-badge-neutral", "{localize_cache_cat(&group.category, lang)}" }
                                                    span { class: "wm-badge wm-badge-neutral", "{group.file_count} {lang.t(\"files\", \"فایل\")}" }
                                                    SafetyMark { verdict: group.verdict.clone() }
                                                    if let Some(kid) = group.knowledge_id.clone() {
                                                        WhatIsThisButton { knowledge_id: kid }
                                                    }
                                                }
                                            }
                                            span { class: "wm-bytes-col", "{format_bytes(group.total_bytes)}" }
                                            if !first_path.is_empty() {
                                                button {
                                                    class: "wm-btn wm-btn-ghost wm-btn-icon",
                                                    aria_label: "{lang.t(\"Open in Explorer\", \"نمایش در Explorer\")}",
                                                    onclick: move |_| open_path_async(ctx, first_path.clone()),
                                                    Icon { kind: IconKind::FolderOpen, size: 14 }
                                                }
                                            }
                                        }

                                        if is_open {
                                            div { style: "background: var(--wm-surface-base); padding-block: 8px 10px; padding-inline-start: 44px; padding-inline-end: 18px;",
                                                for (p, sz) in group.path_sizes.iter() {
                                                    {
                                                        let p_open = p.clone();
                                                        rsx! {
                                                            div { key: "{p}", class: "wm-between", style: "padding: 4px 0; gap: 10px;",
                                                                span { class: "wm-xs wm-mono wm-truncate ltr-block", "{p}" }
                                                                div { class: "wm-row-sm wm-shrink-0",
                                                                    span { class: "wm-xs wm-tabular ltr-block", "{format_bytes(*sz)}" }
                                                                    button {
                                                                        class: "wm-btn wm-btn-ghost wm-btn-xs",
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

                if !rep.sqlite_candidates.is_empty() {
                    div { class: "wm-card-pad wm-stack",
                        div {
                            h2 { class: "wm-h2", "{lang.t(\"SQLite Database Compaction (Safe VACUUM)\", \"فشرده‌سازی دیتابیس‌های SQLite (VACUUM ایمن)\")}" }
                            div { class: "wm-xs",
                                "{lang.t(\"Header-only freelist scan — compacts unused pages only when the app is closed and 2.2× free space is available.\", \"بررسی هدر فایل بدون قفل کردن دیتابیس — تنها هنگام بسته بودن برنامه و وجود ۲.۲ برابر فضای آزاد فشرده‌سازی انجام می‌شود.\")}"
                            }
                        }
                        div { class: "wm-list",
                            for db in rep.sqlite_candidates.iter() {
                                {
                                    let p = db.db_path.clone();
                                    let is_vac = vacuuming().as_deref() == Some(p.as_str());
                                    rsx! {
                                        div { key: "{db.db_path.to_lowercase()}", class: "wm-list-row", style: "padding-inline: 0;",
                                            div { class: "wm-grow wm-stack-sm", style: "gap: 2px;",
                                                div { class: "wm-row-sm wm-wrap",
                                                    span { style: "font-weight: 600; font-size: 13px;", "{db.app_name}" }
                                                    SafetyMark { verdict: db.verdict.clone() }
                                                }
                                                div { class: "wm-xs wm-mono wm-truncate ltr-block", "{db.db_path}" }
                                            }
                                            div { style: "text-align: end;",
                                                div { class: "wm-tabular ltr-block", style: "font-weight: 600; font-size: 12.5px;", "~{format_bytes(db.reclaimable_bytes)}" }
                                                div { class: "wm-xs wm-tabular", "{lang.t(\"of\", \"از\")} " span { class: "ltr-block", "{format_bytes(db.file_size_bytes)}" } }
                                            }
                                            button {
                                                class: "wm-btn wm-btn-xs",
                                                disabled: is_vac,
                                                onclick: move |_| {
                                                    let path_run = p.clone();
                                                    vacuuming.set(Some(path_run.clone()));
                                                    spawn(async move {
                                                        match crate::v2_commands::compact_sqlite_db_cmd(path_run).await {
                                                            Ok((_, saved)) => {
                                                                ctx.push_toast("success", format!("{} {}", lang.t("SQLite compacted — saved", "دیتابیس فشرده شد — آزادسازی"), format_bytes(saved)));
                                                                run_scan();
                                                            }
                                                            Err(e) => ctx.push_toast("error", e),
                                                        }
                                                        vacuuming.set(None);
                                                    });
                                                },
                                                "{lang.t(\"Compact\", \"فشرده‌سازی\")}"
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
