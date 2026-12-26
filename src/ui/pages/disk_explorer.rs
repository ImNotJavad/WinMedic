use crate::index::everything_else::EverythingElseBucket;
use crate::index::growth::{DiskSnapshotInfo, GrowthReport, SnapshotDiffReport};
use crate::index::store::{ExplorerNodeReport, IndexedEntry, VolumeInfo};
use crate::safety::verdict::{CleanupQueueItem, DeletionMode, SafetyVerdict};
use crate::ui::components::safety_mark::SafetyMark;
use crate::ui::components::squarified_treemap::SquarifiedTreemap;
use crate::ui::format::{format_bytes, short_timestamp};
use crate::ui::icons::{Icon, IconKind};
use crate::ui::open_path_async;
use crate::ui::state::use_app_ctx;
use dioxus::prelude::*;

#[component]
pub fn DiskExplorerPage() -> Element {
    let mut ctx = use_app_ctx();
    let lang = (ctx.lang)();
    let mut subtab = use_signal(|| "explorer");
    let mut volumes = use_signal(Vec::<VolumeInfo>::new);
    let mut node = use_signal(|| Option::<ExplorerNodeReport>::None);
    let mut search_q = use_signal(String::new);
    let mut search_hits = use_signal(Vec::<IndexedEntry>::new);
    let mut search_seq = use_signal(|| 0u64);
    let mut node_seq = use_signal(|| 0u64);
    let mut growth_seq = use_signal(|| 0u64);
    let mut buckets = use_signal(Vec::<EverythingElseBucket>::new);
    let mut growth = use_signal(|| Option::<GrowthReport>::None);
    let mut growth_days = use_signal(|| 7u32);
    let mut snapshots = use_signal(Vec::<DiskSnapshotInfo>::new);
    let mut snap_label = use_signal(String::new);
    let mut snap_before = use_signal(String::new);
    let mut snap_after = use_signal(String::new);
    let mut snap_diff = use_signal(|| Option::<SnapshotDiffReport>::None);
    let mut snap_busy = use_signal(|| false);
    let mut diff_tab = use_signal(|| "grew");
    let mut loading = use_signal(|| false);

    let mut load_node = move |drive: String, path: Option<String>| {
        let seq = node_seq.peek().wrapping_add(1);
        node_seq.set(seq);
        loading.set(true);
        spawn(async move {
            match crate::v2_commands::browse_explorer_node_cmd(drive, path).await {
                Ok(n) => {
                    if *node_seq.peek() == seq {
                        node.set(Some(n));
                    }
                }
                Err(e) => {
                    if *node_seq.peek() == seq {
                        ctx.push_toast("error", e);
                    }
                }
            }
            if *node_seq.peek() == seq {
                loading.set(false);
            }
        });
    };

    let mut rebuild_index = move |drive: String| {
        if *ctx.is_indexing.peek() {
            return;
        }
        let cur_lang = *ctx.lang.peek();
        let days = *growth_days.peek();
        ctx.is_indexing.set(true);
        spawn(async move {
            match crate::v2_commands::build_disk_index_cmd(drive.clone()).await {
                Ok(stats) => {
                    let msg = if cur_lang.is_fa() {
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
                    if let Ok(vols) = crate::v2_commands::list_volumes().await {
                        volumes.set(vols);
                    }
                    load_node(drive.clone(), None);
                    if let Ok(b) = crate::v2_commands::get_everything_else_buckets(drive.clone()).await {
                        buckets.set(b);
                    }
                    if let Ok(gr) = crate::v2_commands::get_growth_report(drive, days).await {
                        growth.set(Some(gr.clone()));
                        ctx.growth_report.set(Some(gr));
                    }
                    crate::ui::trigger_refresh_overview(ctx);
                }
                Err(e) => ctx.push_toast("error", e),
            }
            ctx.is_indexing.set(false);
        });
    };

    // Single reactive loader watching active_drive and cleanup_revision with monotonic sequence guard
    use_effect(move || {
        let drive = (ctx.active_drive)();
        let _rev = (ctx.cleanup_revision)();
        let days = *growth_days.peek();
        let current_path = node
            .peek()
            .as_ref()
            .filter(|n| n.drive_root.eq_ignore_ascii_case(&drive))
            .map(|n| n.current_path.clone());
        let seq = node_seq.peek().wrapping_add(1);
        node_seq.set(seq);
        let gseq = growth_seq.peek().wrapping_add(1);
        growth_seq.set(gseq);
        loading.set(true);
        spawn(async move {
            if let Ok(vols) = crate::v2_commands::list_volumes().await {
                volumes.set(vols);
            }
            match crate::v2_commands::browse_explorer_node_cmd(drive.clone(), current_path).await {
                Ok(n) => {
                    if *node_seq.peek() == seq {
                        node.set(Some(n));
                    }
                }
                Err(e) => {
                    if *node_seq.peek() == seq {
                        ctx.push_toast("error", e);
                    }
                }
            }
            if *node_seq.peek() == seq {
                loading.set(false);
            }
            if let Ok(b) = crate::v2_commands::get_everything_else_buckets(drive.clone()).await {
                if *node_seq.peek() == seq {
                    buckets.set(b);
                }
            }
            if let Ok(g) = crate::v2_commands::get_growth_report(drive.clone(), days).await {
                if *growth_seq.peek() == gseq {
                    growth.set(Some(g));
                }
            }
            if let Ok(snaps) = crate::v2_commands::list_disk_snapshots_cmd(drive).await {
                if *growth_seq.peek() == gseq {
                    if snaps.len() >= 2 && snap_before.peek().is_empty() && snap_after.peek().is_empty() {
                        snap_after.set(snaps[0].snap_id.clone());
                        snap_before.set(snaps[1].snap_id.clone());
                    }
                    snapshots.set(snaps);
                }
            }
        });
    });

    let current_drive = (ctx.active_drive)();
    let current_node = node.read().clone();
    let is_indexing = (ctx.is_indexing)();

    rsx! {
        div { class: "wm-container",
            // Drive selector + Index + Export toolbar
            div { class: "wm-card-pad wm-between wm-wrap",
                div { class: "wm-row-sm wm-wrap",
                    select {
                        class: "wm-select",
                        style: "max-width: 100%;",
                        value: "{current_drive}",
                        onchange: move |e| {
                            let d = e.value();
                            let sseq = search_seq.peek().wrapping_add(1);
                            search_seq.set(sseq);
                            search_q.set(String::new());
                            search_hits.set(Vec::new());
                            ctx.active_drive.set(d);
                        },
                        if volumes().is_empty() {
                            option { value: "C:\\", selected: current_drive.eq_ignore_ascii_case("C:\\"), "C:\\" }
                        } else {
                            for v in volumes() {
                                {
                                    let is_sel = v.root_path.eq_ignore_ascii_case(&current_drive);
                                    rsx! {
                                        option {
                                            key: "{v.volume_id}",
                                            value: "{v.root_path}",
                                            selected: is_sel,
                                            "{v.root_path} {v.label} ({format_bytes(v.free_bytes)} {lang.t(\"free\", \"آزاد\")})"
                                            if !v.is_connected { " [{lang.t(\"Offline\", \"آفلاین\")}]" }
                                        }
                                    }
                                }
                            }
                        }
                    }

                    button {
                        class: "wm-btn wm-btn-primary wm-btn-sm",
                        disabled: is_indexing,
                        onclick: move |_| rebuild_index(ctx.active_drive.peek().clone()),
                        Icon { kind: IconKind::HardDrive, size: 14, class: if is_indexing { "wm-spin" } else { "" } }
                        span {
                            if is_indexing {
                                "{lang.t(\"Indexing SQLite...\", \"در حال ایندکس SQLite...\")}"
                            } else {
                                "{lang.t(\"Build / Refresh Index\", \"ساخت / بروزرسانی ایندکس\")}"
                            }
                        }
                    }
                }

                div { class: "wm-row-sm",
                    for fmt in ["txt", "csv", "json"] {
                        {
                            let f_str = fmt.to_string();
                            let f_lbl = if fmt == "txt" {
                                lang.t("Tree TXT", "گزارش متنی")
                            } else if fmt == "csv" {
                                "CSV"
                            } else {
                                "JSON"
                            };
                            rsx! {
                                button {
                                    key: "{fmt}",
                                    class: "wm-btn wm-btn-xs",
                                    onclick: move |_| {
                                        let dr = ctx.active_drive.peek().clone();
                                        let cur = node.peek().as_ref().map(|n| n.current_path.clone());
                                        let f = f_str.clone();
                                        let cur_lang = *ctx.lang.peek();
                                        spawn(async move {
                                            match crate::v2_commands::export_explorer_view_cmd(dr, cur, f).await {
                                                Ok(path) => {
                                                    let msg = if cur_lang.is_fa() {
                                                        format!("خروجی ذخیره شد ← {path}")
                                                    } else {
                                                        format!("Exported -> {path}")
                                                    };
                                                    ctx.push_toast("success", msg);
                                                }
                                                Err(e) => ctx.push_toast("error", e),
                                            }
                                        });
                                    },
                                    Icon { kind: IconKind::Download, size: 12 }
                                    span { "{f_lbl}" }
                                }
                            }
                        }
                    }
                }
            }

            // Sub-tabs
            div { class: "wm-pill-tabs", role: "tablist",
                button {
                    class: if subtab() == "explorer" { "wm-pill-tab active" } else { "wm-pill-tab" },
                    role: "tab",
                    aria_selected: if subtab() == "explorer" { "true" } else { "false" },
                    onclick: move |_| subtab.set("explorer"),
                    Icon { kind: IconKind::HardDrive, size: 13 }
                    span { "{lang.t(\"Treemap & Folders\", \"نقشه درختی و پوشه‌ها\")}" }
                }
                button {
                    class: if subtab() == "else" { "wm-pill-tab active" } else { "wm-pill-tab" },
                    role: "tab",
                    aria_selected: if subtab() == "else" { "true" } else { "false" },
                    onclick: move |_| subtab.set("else"),
                    Icon { kind: IconKind::Layers, size: 13 }
                    span { "{lang.t(\"Everything Else Guide\", \"راهنمای سایر فضاها\")}" }
                }
                button {
                    class: if subtab() == "growth" { "wm-pill-tab active" } else { "wm-pill-tab" },
                    role: "tab",
                    aria_selected: if subtab() == "growth" { "true" } else { "false" },
                    onclick: move |_| subtab.set("growth"),
                    Icon { kind: IconKind::TrendingUp, size: 13 }
                    span { "{lang.t(\"What Grew\", \"ردیابی رشد پوشه‌ها\")}" }
                }
            }

            match subtab() {
                "explorer" => rsx! {
                    // Instant SQLite search bar (monotonic sequence prevents out-of-order races)
                    div { class: "wm-row-sm",
                        input {
                            class: "wm-input wm-grow",
                            placeholder: "{lang.t(\"Instant SQLite search across indexed folders & files...\", \"جست‌وجوی آنی در ایندکس SQLite درایو...\")}",
                            value: "{search_q()}",
                            onkeydown: move |e| {
                                if e.code() != Code::Escape {
                                    e.stop_propagation();
                                }
                            },
                            oninput: move |e| {
                                let q = e.value();
                                search_q.set(q.clone());
                                let seq = search_seq.peek().wrapping_add(1);
                                search_seq.set(seq);
                                let dr = ctx.active_drive.peek().clone();
                                if q.trim().len() >= 2 {
                                    spawn(async move {
                                        if let Ok(hits) = crate::v2_commands::search_disk_index_cmd(dr, q, Some(50)).await {
                                            if *search_seq.peek() == seq {
                                                search_hits.set(hits);
                                            }
                                        }
                                    });
                                } else {
                                    search_hits.set(Vec::new());
                                }
                            },
                        }
                        if !search_q().is_empty() {
                            button {
                                class: "wm-btn wm-btn-ghost wm-btn-xs",
                                onclick: move |_| {
                                    let seq = search_seq.peek().wrapping_add(1);
                                    search_seq.set(seq);
                                    search_q.set(String::new());
                                    search_hits.set(Vec::new());
                                },
                                "{lang.t(\"Clear\", \"پاک\")}"
                            }
                        }
                    }

                    if !search_hits().is_empty() {
                        div { class: "wm-card wm-list",
                            for hit in search_hits() {
                                {
                                    let p_open = hit.path.clone();
                                    let dr = current_drive.clone();
                                    let p_nav = hit.path.clone();
                                    let is_dir = hit.is_dir;
                                    rsx! {
                                        div { key: "{hit.path}", class: "wm-list-row",
                                            div {
                                                class: "wm-grow wm-stack-sm",
                                                style: if is_dir { "gap: 2px; cursor: pointer;" } else { "gap: 2px;" },
                                                onclick: move |_| {
                                                    if is_dir {
                                                        let seq = search_seq.peek().wrapping_add(1);
                                                        search_seq.set(seq);
                                                        search_q.set(String::new());
                                                        search_hits.set(Vec::new());
                                                        load_node(dr.clone(), Some(p_nav.clone()));
                                                    }
                                                },
                                                div { class: "wm-row-sm",
                                                    span { style: "font-weight: 600;", "{hit.name}" }
                                                    SafetyMark { verdict: hit.verdict.clone() }
                                                }
                                                div { class: "wm-xs wm-mono wm-truncate ltr-block", "{hit.path}" }
                                            }
                                            span { class: "wm-bytes-col", "{format_bytes(hit.size_bytes)}" }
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
                    } else if loading() && current_node.is_none() {
                        div { class: "wm-empty",
                            "{lang.t(\"Loading indexed folder map...\", \"در حال بارگذاری نقشه پوشه‌های ایندکس‌شده...\")}"
                        }
                    } else if let Some(n) = current_node {
                        // Breadcrumbs (LTR-isolated path bar, no awkward `C:\ /`)
                        div { class: "wm-between wm-wrap",
                            div { class: "wm-row-sm wm-wrap ltr-block",
                                for (idx, bc) in n.breadcrumbs.iter().enumerate() {
                                    {
                                        let bp = bc.path.clone();
                                        let dr = n.drive_root.clone();
                                        let clean_name = bc.name.trim_end_matches(['\\', '/']);
                                        let label = if clean_name.is_empty() { bc.name.as_str() } else { clean_name };
                                        rsx! {
                                            span { key: "{bc.path}", class: "wm-row-sm",
                                                if idx > 0 {
                                                    span { class: "wm-xs", "›" }
                                                }
                                                button {
                                                    class: "wm-btn wm-btn-ghost wm-btn-xs wm-mono",
                                                    onclick: move |_| load_node(dr.clone(), Some(bp.clone())),
                                                    "{label}"
                                                }
                                            }
                                        }
                                    }
                                }
                                if loading() {
                                    span { class: "wm-xs", "{lang.t(\"Loading...\", \"در حال بارگذاری...\")}" }
                                }
                            }
                            if let Some(ts) = n.indexed_at.as_deref() {
                                span { class: "wm-xs wm-tabular",
                                    "{lang.t(\"Indexed\", \"ایندکس\")}: {short_timestamp(ts)}"
                                }
                            }
                        }

                        if n.children.is_empty() {
                            if n.indexed_at.is_none() {
                                div { class: "wm-empty",
                                    "{lang.t(\"No SQLite index exists for this drive yet. Click 'Build / Refresh Index' to index it locally.\", \"هنوز ایندکس SQLite برای این درایو ساخته نشده است. روی «ساخت / بروزرسانی ایندکس» کلیک کنید.\")}"
                                }
                            } else {
                                div { class: "wm-empty",
                                    "{lang.t(\"This folder has no indexed child files or subfolders.\", \"این پوشه هیچ فایل یا زیرپوشه ایندکس‌شده‌ای ندارد.\")}"
                                }
                            }
                        } else {
                            {
                                let dr_tm = n.drive_root.clone();
                                rsx! {
                                    SquarifiedTreemap {
                                        entries: n.children.clone(),
                                        on_select: move |entry: IndexedEntry| {
                                            if entry.is_dir {
                                                load_node(dr_tm.clone(), Some(entry.path));
                                            } else {
                                                open_path_async(ctx, entry.path);
                                            }
                                        },
                                    }
                                }
                            }

                            div { class: "wm-card wm-list",
                                for entry in n.children.iter().take(120) {
                                    {
                                        let is_protected = matches!(entry.verdict, SafetyVerdict::Protected { .. });
                                        let queued = !is_protected && ctx.is_queued(&entry.path);
                                        let q_item = CleanupQueueItem {
                                            id: format!("exp_{}", entry.path),
                                            path: entry.path.clone(),
                                            label: entry.name.clone(),
                                            size_bytes: entry.size_bytes,
                                            category: "disk_explorer".to_string(),
                                            verdict: entry.verdict.clone(),
                                            knowledge_id: None,
                                            deletion_mode: DeletionMode::RecycleBin,
                                            native_command: None,
                                            is_dir: entry.is_dir,
                                            source_tab: "disk_explorer".to_string(),
                                            row_note_en: None,
                                            row_note_fa: None,
                                        };
                                        let p_nav = entry.path.clone();
                                        let p_copy = entry.path.clone();
                                        let p_open = entry.path.clone();
                                        let dr = n.drive_root.clone();
                                        let is_dir = entry.is_dir;
                                        let vdisk_badge = if !is_dir && (entry.name.to_lowercase().ends_with(".vhdx") || entry.name.to_lowercase().ends_with(".avhdx")) {
                                            crate::utils::disk_label::describe_virtual_disk(&entry.path)
                                        } else {
                                            None
                                        };
                                        rsx! {
                                            div { key: "{entry.path}", class: "wm-list-row",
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
                                                div {
                                                    class: "wm-grow wm-stack-sm",
                                                    style: if is_dir { "gap: 2px; cursor: pointer;" } else { "gap: 2px;" },
                                                    onclick: move |_| {
                                                        if is_dir {
                                                            load_node(dr.clone(), Some(p_nav.clone()));
                                                        }
                                                    },
                                                    div { class: "wm-row-sm wm-wrap",
                                                        Icon { kind: if is_dir { IconKind::FolderOpen } else { IconKind::FileBox }, size: 14 }
                                                        span { style: "font-weight: 600;", "{entry.name}" }
                                                        if let Some((ref en, ref fa)) = vdisk_badge {
                                                            span { class: "wm-badge wm-badge-net", "{lang.t(en, fa)}" }
                                                        }
                                                        SafetyMark { verdict: entry.verdict.clone() }
                                                    }
                                                    div { class: "wm-xs wm-mono wm-truncate ltr-block", "{entry.path}" }
                                                }
                                                span { class: "wm-bytes-col", "{format_bytes(entry.size_bytes)}" }
                                                div { class: "wm-row-sm",
                                                    button {
                                                        class: "wm-btn wm-btn-ghost wm-btn-xs",
                                                        title: "{lang.t(\"Copy full path\", \"کپی مسیر کامل\")}",
                                                        aria_label: "{lang.t(\"Copy path\", \"کپی مسیر\")}",
                                                        onclick: move |_| {
                                                            let txt = p_copy.clone();
                                                            let cur_lang = *ctx.lang.peek();
                                                            spawn(async move {
                                                                match crate::v2_commands::copy_text_to_clipboard_cmd(txt).await {
                                                                    Ok(()) => ctx.push_toast("success", cur_lang.t("Path copied to clipboard.", "مسیر در کلیپ‌بورد کپی شد.")),
                                                                    Err(e) => ctx.push_toast("error", e),
                                                                }
                                                            });
                                                        },
                                                        "{lang.t(\"Copy\", \"کپی\")}"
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
                },
                "else" => rsx! {
                    div { class: "wm-grid-2",
                        for b in buckets() {
                            {
                                let dot_cls = match b.key.as_str() {
                                    "managed_in_apps" => "wm-bucket-apps",
                                    "your_files" => "wm-bucket-user",
                                    "left_alone" => "wm-bucket-safe",
                                    _ => "wm-bucket-os",
                                };
                                rsx! {
                                    div { key: "{b.key}", class: "wm-card-pad wm-stack",
                                        div { class: "wm-between",
                                            div { class: "wm-row-sm",
                                                span { class: "wm-legend-dot {dot_cls}" }
                                                h2 { class: "wm-h2", "{lang.t(&b.title_en, &b.title_fa)}" }
                                            }
                                            span { class: "wm-stat-value ltr-block", "{format_bytes(b.total_bytes)}" }
                                        }
                                        div { class: "wm-xs", "{lang.t(&b.description_en, &b.description_fa)}" }
                                        div { class: "wm-list",
                                            for it in b.items.iter().take(8) {
                                                {
                                                    let p_open = it.path.clone();
                                                    rsx! {
                                                        div { key: "{it.path}", class: "wm-list-row", style: "padding-inline: 0;",
                                                            div { class: "wm-grow",
                                                                div { style: "font-weight: 600; font-size: 12.5px;", "{it.name}" }
                                                                div { class: "wm-xs", "{lang.t(&it.hint_en, &it.hint_fa)}" }
                                                            }
                                                            span { class: "wm-bytes-col", "{format_bytes(it.size_bytes)}" }
                                                            button {
                                                                class: "wm-btn wm-btn-ghost wm-btn-icon",
                                                                aria_label: "{lang.t(\"Open in Explorer\", \"نمایش در Explorer\")}",
                                                                onclick: move |_| open_path_async(ctx, p_open.clone()),
                                                                Icon { kind: IconKind::FolderOpen, size: 13 }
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
                },
                _ => rsx! {
                    div { class: "wm-stack",
                        // Time Machine Snapshot Controls
                        div { class: "wm-card-pad wm-stack",
                            div { class: "wm-between wm-wrap",
                                div {
                                    h2 { class: "wm-h2", {lang.t("Storage Time Machine & Diff", "ماشین زمان و مقایسه اسنپ‌شات دیسک")} }
                                    p { class: "wm-xs wm-text-secondary",
                                        {lang.t("Capture named disk snapshots from your SQLite index and compare any two states (+Grew / -Freed) without double counting.", "اسنپ‌شات‌های نام‌دار از ایندکس SQLite بگیرید و تغییرات بین دو زمان (+رشد / -آزادشده) را بدون شمارش مضاعف مقایسه کنید.")}
                                    }
                                }
                                div { class: "wm-row", style: "gap: 6px; flex-wrap: wrap;",
                                    input {
                                        class: "wm-input",
                                        style: "min-width: 170px;",
                                        r#type: "text",
                                        placeholder: lang.t("Optional label (e.g. Before update)", "برچسب دلخواه..."),
                                        value: "{snap_label()}",
                                        oninput: move |e| snap_label.set(e.value()),
                                    }
                                    button {
                                        class: "wm-btn wm-btn-primary wm-btn-sm",
                                        disabled: snap_busy(),
                                        onclick: move |_| {
                                            snap_busy.set(true);
                                            let dr = ctx.active_drive.peek().clone();
                                            let lbl = {
                                                let t = snap_label.peek().trim().to_string();
                                                if t.is_empty() { None } else { Some(t) }
                                            };
                                            let cur_lang = *ctx.lang.peek();
                                            spawn(async move {
                                                match crate::v2_commands::take_disk_snapshot_cmd(dr.clone(), lbl).await {
                                                    Ok(info) => {
                                                        snap_label.set(String::new());
                                                        let msg = if cur_lang.is_fa() {
                                                            format!("اسنپ‌شات «{}» ثبت شد ({} پوشه).", info.label, info.folder_count)
                                                        } else {
                                                            format!("Saved snapshot '{}' ({} folders).", info.label, info.folder_count)
                                                        };
                                                        ctx.push_toast("success", msg);
                                                        if let Ok(snaps) = crate::v2_commands::list_disk_snapshots_cmd(dr).await {
                                                            if snaps.len() >= 2 {
                                                                snap_after.set(snaps[0].snap_id.clone());
                                                                snap_before.set(snaps[1].snap_id.clone());
                                                            }
                                                            snapshots.set(snaps);
                                                        }
                                                    }
                                                    Err(e) => ctx.push_toast("error", e),
                                                }
                                                snap_busy.set(false);
                                            });
                                        },
                                        Icon { kind: IconKind::Calendar, size: 14 }
                                        span { {lang.t("Take Snapshot Now", "ثبت اسنپ‌شات الان")} }
                                    }
                                }
                            }

                            if snapshots.read().len() >= 2 {
                                div { class: "wm-row", style: "gap: 8px; flex-wrap: wrap; align-items: center;",
                                    span { class: "wm-xs wm-text-secondary", {lang.t("Before:", "قبل:")} }
                                    select {
                                        class: "wm-select wm-text-xs",
                                        value: "{snap_before()}",
                                        onchange: move |e| snap_before.set(e.value()),
                                        for s in snapshots.read().iter() {
                                            option { key: "b-{s.snap_id}", value: "{s.snap_id}", selected: snap_before() == s.snap_id, "{s.label} ({s.folder_count})" }
                                        }
                                    }
                                    span { class: "wm-xs wm-text-secondary", {lang.t("After:", "بعد:")} }
                                    select {
                                        class: "wm-select wm-text-xs",
                                        value: "{snap_after()}",
                                        onchange: move |e| snap_after.set(e.value()),
                                        for s in snapshots.read().iter() {
                                            option { key: "a-{s.snap_id}", value: "{s.snap_id}", selected: snap_after() == s.snap_id, "{s.label} ({s.folder_count})" }
                                        }
                                    }
                                    button {
                                        class: "wm-btn wm-btn-sm",
                                        disabled: snap_busy() || snap_before().is_empty() || snap_after().is_empty() || snap_before() == snap_after(),
                                        onclick: move |_| {
                                            let dr = ctx.active_drive.peek().clone();
                                            let b = snap_before.peek().clone();
                                            let a = snap_after.peek().clone();
                                            snap_busy.set(true);
                                            spawn(async move {
                                                match crate::v2_commands::compare_disk_snapshots_cmd(dr, b, a).await {
                                                    Ok(d) => snap_diff.set(Some(d)),
                                                    Err(e) => ctx.push_toast("error", e),
                                                }
                                                snap_busy.set(false);
                                            });
                                        },
                                        Icon { kind: IconKind::TrendingUp, size: 14 }
                                        span { {lang.t("Compare", "مقایسه")} }
                                    }
                                }
                            } else {
                                div { class: "wm-small wm-text-secondary",
                                    {lang.t("Take at least 2 snapshots (or index on 2 different days) to compare folder changes.", "حداقل ۲ اسنپ‌شات ثبت کنید تا تغییرات پوشه‌ها قابل مقایسه شود.")}
                                }
                            }

                            if !snapshots.read().is_empty() {
                                div { class: "wm-row", style: "gap: 6px; flex-wrap: wrap;",
                                    for s in snapshots.read().iter().take(6).cloned().collect::<Vec<_>>() {
                                        {
                                            let del_id = s.snap_id.clone();
                                            rsx! {
                                                span { key: "chip-{s.snap_id}", class: "wm-badge wm-badge-neutral", style: "gap: 4px;",
                                                    span { "{s.label}" }
                                                    button {
                                                        class: "wm-btn wm-btn-ghost wm-btn-icon",
                                                        style: "padding: 0; width: 14px; height: 14px;",
                                                        title: lang.t("Delete snapshot", "حذف اسنپ‌شات"),
                                                        onclick: move |_| {
                                                            let dr = ctx.active_drive.peek().clone();
                                                            let sid = del_id.clone();
                                                            spawn(async move {
                                                                let _ = crate::v2_commands::delete_disk_snapshot_cmd(dr.clone(), sid).await;
                                                                if let Ok(list) = crate::v2_commands::list_disk_snapshots_cmd(dr).await {
                                                                    snapshots.set(list);
                                                                }
                                                            });
                                                        },
                                                        Icon { kind: IconKind::X, size: 10 }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }

                            if let Some(df) = snap_diff.read().clone() {
                                div { class: "wm-stack-sm",
                                    div { class: "wm-grid-3",
                                        div { class: "wm-kpi-card",
                                            div { class: "wm-kpi-label", {lang.t("Total Grew", "رشد کل")} }
                                            div { class: "wm-kpi-value ltr-block", "+{format_bytes(df.total_grew_bytes)}" }
                                        }
                                        div { class: "wm-kpi-card",
                                            div { class: "wm-kpi-label", {lang.t("Total Freed", "آزادشده کل")} }
                                            div { class: "wm-kpi-value ltr-block", "-{format_bytes(df.total_shrank_bytes)}" }
                                        }
                                        div { class: "wm-kpi-card",
                                            div { class: "wm-kpi-label", {lang.t("Net Delta", "تغییر خالص")} }
                                            div { class: "wm-kpi-value ltr-block",
                                                {if df.net_delta_bytes >= 0 { format!("+{}", format_bytes(df.net_delta_bytes as u64)) } else { format!("-{}", format_bytes(df.net_delta_bytes.unsigned_abs())) }}
                                            }
                                        }
                                    }
                                    div { class: "wm-row", style: "gap: 6px;",
                                        button {
                                            class: if diff_tab() == "grew" { "wm-pill-tab active" } else { "wm-pill-tab" },
                                            onclick: move |_| diff_tab.set("grew"),
                                            {format!("{} ({})", lang.t("Grew (+Δ)", "افزایش (+Δ)"), df.grew_items.len())}
                                        }
                                        button {
                                            class: if diff_tab() == "shrank" { "wm-pill-tab active" } else { "wm-pill-tab" },
                                            onclick: move |_| diff_tab.set("shrank"),
                                            {format!("{} ({})", lang.t("Freed (-Δ)", "کاهش (-Δ)"), df.shrank_items.len())}
                                        }
                                    }
                                    div { class: "wm-list",
                                        for item in if diff_tab() == "grew" { df.grew_items.clone() } else { df.shrank_items.clone() } {
                                            {
                                                let p_open = item.path.clone();
                                                let q_path = item.path.clone();
                                                let q_name = item.name.clone();
                                                let q_sz = item.after_bytes;
                                                let is_pos = item.delta_bytes >= 0;
                                                rsx! {
                                                    div { key: "diff-{item.path}", class: "wm-list-row", style: "padding-inline: 0;",
                                                        div { class: "wm-grow",
                                                            div { style: "font-weight: 600;", "{item.name}" }
                                                            div { class: "wm-xs wm-mono wm-truncate ltr-block", "{item.path}" }
                                                        }
                                                        span { class: if is_pos { "wm-badge wm-badge-hazard wm-tabular ltr-block" } else { "wm-badge wm-badge-safe wm-tabular ltr-block" },
                                                            {if is_pos { format!("+{}", format_bytes(item.delta_bytes as u64)) } else { format!("-{}", format_bytes(item.delta_bytes.unsigned_abs())) }}
                                                        }
                                                        button {
                                                            class: "wm-btn wm-btn-ghost wm-btn-icon",
                                                            title: lang.t("Open in Explorer", "باز کردن در Explorer"),
                                                            onclick: move |_| open_path_async(ctx, p_open.clone()),
                                                            Icon { kind: IconKind::FolderOpen, size: 13 }
                                                        }
                                                        if is_pos {
                                                            button {
                                                                class: "wm-btn wm-btn-ghost wm-btn-icon",
                                                                title: lang.t("Add to Cleanup List", "افزودن به سبد پاک‌سازی"),
                                                                onclick: move |_| {
                                                                    ctx.toggle_queue_item(CleanupQueueItem {
                                                                        id: format!("tm_{q_path}"),
                                                                        path: q_path.clone(),
                                                                        label: q_name.clone(),
                                                                        size_bytes: q_sz,
                                                                        category: "disk_explorer".to_string(),
                                                                        verdict: SafetyVerdict::CheckFirst {
                                                                            reason_en: "Selected from Time Machine diff.".to_string(),
                                                                            reason_fa: "انتخاب‌شده از مقایسه ماشین زمان.".to_string(),
                                                                        },
                                                                        knowledge_id: None,
                                                                        deletion_mode: DeletionMode::RecycleBin,
                                                                        native_command: None,
                                                                        is_dir: true,
                                                                        source_tab: "disk_explorer".to_string(),
                                                                        row_note_en: None,
                                                                        row_note_fa: None,
                                                                    });
                                                                },
                                                                Icon { kind: IconKind::Plus, size: 13 }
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

                        // Legacy rolling 7/30-day automatic growth tracker
                        div { class: "wm-card-pad wm-stack",
                            div { class: "wm-between",
                                h2 { class: "wm-h2", "{lang.t(\"Rolling Growth Tracker\", \"ردیاب خودکار رشد\")}" }
                                div { class: "wm-row-sm",
                                    for d in [7u32, 30u32] {
                                        button {
                                            key: "{d}",
                                            class: if growth_days() == d { "wm-pill-tab active" } else { "wm-pill-tab" },
                                            style: "height: 27px; font-size: 11.5px;",
                                            onclick: move |_| {
                                                growth_days.set(d);
                                                let gseq = growth_seq.peek().wrapping_add(1);
                                                growth_seq.set(gseq);
                                                let dr = ctx.active_drive.peek().clone();
                                                spawn(async move {
                                                    if let Ok(g) = crate::v2_commands::get_growth_report(dr, d).await {
                                                        if *growth_seq.peek() == gseq {
                                                            growth.set(Some(g));
                                                        }
                                                    }
                                                });
                                            },
                                            "{d} {lang.t(\"days\", \"روز\")}"
                                        }
                                    }
                                }
                            }
                            if let Some(gr) = growth.read().clone() {
                                if gr.items.is_empty() {
                                    div { class: "wm-small",
                                        "{lang.t(\"No rolling growth deltas yet.\", \"هنوز داده مقایسه‌ای برای بازه انتخاب‌شده ثبت نشده است.\")}"
                                    }
                                } else {
                                    div { class: "wm-list",
                                        for item in gr.items {
                                            div { key: "{item.path}", class: "wm-list-row", style: "padding-inline: 0;",
                                                div { class: "wm-grow",
                                                    div { style: "font-weight: 600;", "{item.name}" }
                                                    div { class: "wm-xs wm-mono wm-truncate ltr-block", "{item.path}" }
                                                }
                                                span { class: "wm-badge wm-badge-hazard wm-tabular ltr-block", "+{format_bytes(item.delta_bytes)}" }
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
