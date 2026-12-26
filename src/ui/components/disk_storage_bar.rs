use crate::index::DiskOverviewBreakdown;
use crate::ui::format::{format_bytes, pct_clamped};
use crate::ui::state::{use_app_ctx, HealthSubTab, NavTab};
use dioxus::prelude::*;

#[component]
pub fn DiskStorageBar(breakdown: DiskOverviewBreakdown) -> Element {
    let mut ctx = use_app_ctx();
    let lang = (ctx.lang)();
    let total = breakdown.total_bytes.max(1);

    let seg_class = |key: &str| -> &'static str {
        match key {
            "caches" | "app_caches" => "wm-seg-caches",
            "dev" | "dev_ai" => "wm-seg-dev",
            "large" | "large_files" => "wm-seg-large",
            "apps" => "wm-seg-apps",
            "leftovers" => "wm-seg-leftovers",
            "trash" | "recycle_bin" => "wm-trash-hatch",
            "system" | "system_data" => "wm-seg-system",
            "other" => "wm-seg-other",
            _ => "wm-seg-free",
        }
    };

    let target_for_key = |key: &str| -> Option<(NavTab, Option<HealthSubTab>)> {
        match key {
            "caches" | "app_caches" => Some((NavTab::AppCaches, None)),
            "dev" | "dev_ai" => Some((NavTab::DevAi, None)),
            "large" | "large_files" => Some((NavTab::LargeFiles, None)),
            "apps" => Some((NavTab::AppsCli, None)),
            "other" | "system" | "system_data" => Some((NavTab::DiskExplorer, None)),
            "leftovers" => Some((NavTab::WindowsHealth, Some(HealthSubTab::Hub))),
            _ => None,
        }
    };

    let bar_segments: Vec<_> = breakdown
        .segments
        .iter()
        .filter(|s| s.bytes > 0)
        .cloned()
        .collect();
    // Normalize floored percentages so total width NEVER exceeds 100.0%
    let raw_floored: Vec<f64> = bar_segments
        .iter()
        .map(|s| pct_clamped(s.bytes, total).max(0.4))
        .collect();
    let floored_sum: f64 = raw_floored.iter().sum::<f64>().max(1.0);
    let normalized_bar: Vec<_> = bar_segments
        .into_iter()
        .zip(raw_floored)
        .map(|(seg, w)| (seg, (w / floored_sum) * 100.0))
        .collect();

    let legend_segments: Vec<_> = breakdown
        .segments
        .iter()
        .filter(|s| s.bytes > 0 || s.key == "free")
        .cloned()
        .collect();

    rsx! {
        div { class: "wm-stack",
            div { class: "wm-storage-bar",
                for (seg, pct) in normalized_bar {
                    {
                        let cls = seg_class(&seg.key);
                        let tip = format!("{}: {}", lang.t(&seg.label_en, &seg.label_fa), format_bytes(seg.bytes));
                        let nav_dest = target_for_key(&seg.key);
                        if let Some((tab, sub)) = nav_dest {
                            rsx! {
                                div {
                                    key: "{seg.key}",
                                    class: "wm-storage-seg {cls}",
                                    style: "width: {pct:.3}%;",
                                    title: "{tip}",
                                    role: "button",
                                    tabindex: "0",
                                    aria_label: "{tip}",
                                    onclick: move |_| {
                                        if let Some(hsub) = sub {
                                            ctx.health_subtab.set(hsub);
                                        }
                                        ctx.active_tab.set(tab);
                                    },
                                }
                            }
                        } else {
                            rsx! {
                                div {
                                    key: "{seg.key}",
                                    class: "wm-storage-seg static {cls}",
                                    style: "width: {pct:.3}%;",
                                    title: "{tip}",
                                }
                            }
                        }
                    }
                }
            }
            div { class: "wm-row wm-wrap", style: "gap: 10px 16px;",
                for seg in legend_segments {
                    {
                        let cls = seg_class(&seg.key);
                        let label = lang.t(&seg.label_en, &seg.label_fa);
                        let size = format_bytes(seg.bytes);
                        let nav_dest = target_for_key(&seg.key);
                        if let Some((tab, sub)) = nav_dest {
                            rsx! {
                                button {
                                    key: "leg-{seg.key}",
                                    class: "wm-btn wm-btn-ghost wm-btn-xs",
                                    style: "padding: 2px 6px; height: auto;",
                                    onclick: move |_| {
                                        if let Some(hsub) = sub {
                                            ctx.health_subtab.set(hsub);
                                        }
                                        ctx.active_tab.set(tab);
                                    },
                                    span { class: "wm-legend-dot {cls}" }
                                    span { class: "wm-small", "{label}" }
                                    span { class: "wm-xs wm-tabular ltr-block", style: "font-weight: 600; color: var(--wm-text-primary);", "{size}" }
                                }
                            }
                        } else {
                            rsx! {
                                div {
                                    key: "leg-{seg.key}",
                                    class: "wm-legend-static",
                                    span { class: "wm-legend-dot {cls}" }
                                    span { class: "wm-small", "{label}" }
                                    span { class: "wm-xs wm-tabular ltr-block", style: "font-weight: 600; color: var(--wm-text-primary);", "{size}" }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}
