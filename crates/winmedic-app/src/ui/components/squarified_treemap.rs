use crate::index::store::IndexedEntry;
use crate::safety::verdict::{CleanupQueueItem, DeletionMode, SafetyVerdict};
use crate::ui::format::format_bytes;
use crate::ui::icons::{Icon, IconKind};
use crate::ui::state::use_app_ctx;
use dioxus::prelude::*;

/// Approximate width:height aspect ratio of `.wm-treemap` (height: 300px, ~1020px wide)
/// so slice orientation stays genuinely squarified instead of producing thin vertical slivers.
const CONTAINER_ASPECT: f64 = 3.4;

#[derive(Clone, Debug, PartialEq)]
struct TileRect {
    entry: IndexedEntry,
    is_other: bool,
    other_count: usize,
    x: f64,
    y: f64,
    w: f64,
    h: f64,
    depth_band: usize,
}

/// Pure-Rust aspect-aware balanced row treemap layout (100% normalized percentages).
/// Aggregates items beyond the top 24 into a synthetic "Other" tile so 100% of folder bytes are represented.
fn compute_treemap_rects(entries: &[IndexedEntry]) -> Vec<TileRect> {
    let mut items: Vec<IndexedEntry> = entries
        .iter()
        .filter(|e| e.size_bytes > 0)
        .cloned()
        .collect();
    if items.is_empty() {
        return Vec::new();
    }
    items.sort_by_key(|a| std::cmp::Reverse(a.size_bytes));

    let mut other_count = 0usize;
    let mut other_bytes = 0u64;
    if items.len() > 24 {
        for extra in items.drain(24..) {
            other_count += 1;
            other_bytes = other_bytes.saturating_add(extra.size_bytes);
        }
    }

    let mut combined: Vec<(IndexedEntry, bool, usize)> = items
        .into_iter()
        .map(|e| (e, false, 0))
        .collect();
    if other_count > 0 && other_bytes > 0 {
        combined.push((
            IndexedEntry {
                path: "__wm_treemap_other__".to_string(),
                parent_path: String::new(),
                name: format!("Other ({other_count})"),
                size_bytes: other_bytes,
                is_dir: false,
                item_count: other_count as u64,
                modified_ts: 0,
                extension: String::new(),
                category_bucket: "other".to_string(),
                verdict: SafetyVerdict::Safe,
            },
            true,
            other_count,
        ));
    }

    let total: f64 = combined
        .iter()
        .map(|(i, _, _)| i.size_bytes as f64)
        .sum::<f64>()
        .max(1.0);
    let max_size = combined
        .iter()
        .filter(|(_, is_other, _)| !*is_other)
        .map(|(i, _, _)| i.size_bytes as f64)
        .fold(1.0_f64, f64::max);

    let mut rects = Vec::with_capacity(combined.len());
    let mut x = 0.0_f64;
    let mut y = 0.0_f64;
    let mut w = 100.0_f64;
    let mut h = 100.0_f64;
    let mut remaining = total;
    let mut idx = 0usize;

    while idx < combined.len() && w > 0.5 && h > 0.5 {
        let horizontal = (w * CONTAINER_ASPECT) >= h;
        let mut slice_end = idx + 1;
        let mut slice_sum = combined[idx].0.size_bytes as f64;
        while slice_end < combined.len()
            && (slice_end - idx) < 4
            && (slice_sum / remaining) < 0.36
        {
            slice_sum += combined[slice_end].0.size_bytes as f64;
            slice_end += 1;
        }
        let frac = (slice_sum / remaining).clamp(0.02, 1.0);

        if horizontal {
            let col_w = w * frac;
            let mut cy = y;
            for (item, is_other, oc) in &combined[idx..slice_end] {
                let item_h = h * (item.size_bytes as f64 / slice_sum.max(1.0));
                let ratio = (item.size_bytes as f64 / max_size.max(1.0)).clamp(0.0, 1.0);
                let band = if *is_other {
                    0
                } else if ratio > 0.65 {
                    4
                } else if ratio > 0.35 {
                    3
                } else if ratio > 0.16 {
                    2
                } else if ratio > 0.06 {
                    1
                } else {
                    0
                };
                rects.push(TileRect {
                    entry: item.clone(),
                    is_other: *is_other,
                    other_count: *oc,
                    x,
                    y: cy,
                    w: col_w,
                    h: item_h,
                    depth_band: band,
                });
                cy += item_h;
            }
            x += col_w;
            w -= col_w;
        } else {
            let row_h = h * frac;
            let mut cx = x;
            for (item, is_other, oc) in &combined[idx..slice_end] {
                let item_w = w * (item.size_bytes as f64 / slice_sum.max(1.0));
                let ratio = (item.size_bytes as f64 / max_size.max(1.0)).clamp(0.0, 1.0);
                let band = if *is_other {
                    0
                } else if ratio > 0.65 {
                    4
                } else if ratio > 0.35 {
                    3
                } else if ratio > 0.16 {
                    2
                } else if ratio > 0.06 {
                    1
                } else {
                    0
                };
                rects.push(TileRect {
                    entry: item.clone(),
                    is_other: *is_other,
                    other_count: *oc,
                    x: cx,
                    y,
                    w: item_w,
                    h: row_h,
                    depth_band: band,
                });
                cx += item_w;
            }
            y += row_h;
            h -= row_h;
        }

        remaining = (remaining - slice_sum).max(1.0);
        idx = slice_end;
    }

    rects
}

#[component]
pub fn SquarifiedTreemap(
    entries: Vec<IndexedEntry>,
    on_select: EventHandler<IndexedEntry>,
) -> Element {
    let mut ctx = use_app_ctx();
    let lang = (ctx.lang)();
    let tiles_memo = use_memo(use_reactive!(|(entries,)| compute_treemap_rects(&entries)));
    let tiles = tiles_memo();
    if tiles.is_empty() {
        return rsx! {};
    }

    rsx! {
        div { class: "wm-treemap",
            for tile in tiles {
                {
                    let depth_cls = match tile.depth_band {
                        4 => "wm-depth-4",
                        3 => "wm-depth-3",
                        2 => "wm-depth-2",
                        1 => "wm-depth-1",
                        _ => "wm-depth-0",
                    };
                    let show_label = tile.w >= 9.0 && tile.h >= 12.0;
                    let show_size = tile.w >= 11.0 && tile.h >= 18.0;

                    if tile.is_other {
                        let other_lbl = if lang.is_fa() {
                            format!("سایر ({} مورد)", tile.other_count)
                        } else {
                            format!("Other ({} items)", tile.other_count)
                        };
                        let tip = format!("{other_lbl} — {}", format_bytes(tile.entry.size_bytes));
                        let other_key = format!("__wm_treemap_other_{}", tile.other_count);
                        rsx! {
                            div {
                                key: "{other_key}",
                                class: "wm-treemap-tile is-other",
                                style: "inset-inline-start: {tile.x:.2}%; top: {tile.y:.2}%; width: {tile.w:.2}%; height: {tile.h:.2}%;",
                                title: "{tip}",
                                if show_label {
                                    div {
                                        class: "wm-truncate",
                                        style: "font-size: 11.5px; font-weight: 600; width: 100%;",
                                        "{other_lbl}"
                                    }
                                }
                                if show_size {
                                    div {
                                        class: "wm-tabular ltr-block",
                                        style: "font-size: 11px; opacity: 0.85;",
                                        "{format_bytes(tile.entry.size_bytes)}"
                                    }
                                }
                            }
                        }
                    } else {
                        let is_dir = tile.entry.is_dir;
                        let kind_cls = if is_dir { "" } else { "is-file" };
                        let tip = if is_dir {
                            format!("{} — {}", tile.entry.name, format_bytes(tile.entry.size_bytes))
                        } else {
                            format!(
                                "{} — {} ({})",
                                tile.entry.name,
                                format_bytes(tile.entry.size_bytes),
                                lang.t("Click to inspect in Cleanup List", "برای بررسی در سبد پاک‌سازی کلیک کنید")
                            )
                        };
                        let entry_for_click = tile.entry.clone();
                        rsx! {
                            button {
                                key: "{tile.entry.path.to_lowercase()}",
                                class: "wm-treemap-tile {depth_cls} {kind_cls}",
                                style: "inset-inline-start: {tile.x:.2}%; top: {tile.y:.2}%; width: {tile.w:.2}%; height: {tile.h:.2}%;",
                                title: "{tip}",
                                aria_label: "{tip}",
                                onclick: move |_| {
                                    let entry = entry_for_click.clone();
                                    if entry.is_dir {
                                        on_select.call(entry);
                                    } else if matches!(entry.verdict, SafetyVerdict::Protected { .. }) {
                                        ctx.push_toast(
                                            "info",
                                            lang.t(
                                                "Protected system file cannot be added to Cleanup List.",
                                                "فایل محافظت‌شده سیستمی قابل افزودن به سبد پاک‌سازی نیست.",
                                            ),
                                        );
                                    } else {
                                        ctx.add_queue_items(vec![CleanupQueueItem {
                                            id: format!("tm_{}", entry.path),
                                            path: entry.path.clone(),
                                            label: entry.name.clone(),
                                            size_bytes: entry.size_bytes,
                                            category: "disk_explorer".to_string(),
                                            verdict: entry.verdict.clone(),
                                            knowledge_id: None,
                                            deletion_mode: DeletionMode::RecycleBin,
                                            native_command: None,
                                            is_dir: false,
                                            source_tab: "disk_explorer".to_string(),
                                            row_note_en: Some("Selected from Disk Explorer treemap.".to_string()),
                                            row_note_fa: Some("انتخاب‌شده از نقشه درختی اکسپلورر دیسک.".to_string()),
                                        }]);
                                        ctx.inspector_open.set(true);
                                    }
                                },
                                if show_label {
                                    div { class: "wm-treemap-head",
                                        Icon {
                                            kind: if is_dir { IconKind::FolderOpen } else { IconKind::FileBox },
                                            size: 11,
                                        }
                                        div {
                                            class: "wm-truncate",
                                            dir: "auto",
                                            style: "font-size: 11.5px; font-weight: 600; width: 100%;",
                                            "{tile.entry.name}"
                                        }
                                    }
                                }
                                if show_size {
                                    div {
                                        class: "wm-tabular ltr-block",
                                        style: "font-size: 11px; opacity: 0.85;",
                                        "{format_bytes(tile.entry.size_bytes)}"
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
