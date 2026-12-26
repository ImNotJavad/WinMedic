use crate::ui::components::safety_mark::{SafetyMark, WhatIsThisButton};
use crate::ui::format::format_bytes;
use crate::ui::icons::{Icon, IconKind};
use crate::ui::state::use_app_ctx;
use dioxus::prelude::*;

#[component]
pub fn CleanupInspector() -> Element {
    let mut ctx = use_app_ctx();
    if !(ctx.inspector_open)() {
        return rsx! {};
    }
    let lang = (ctx.lang)();
    let items = ctx.queue.read().clone();
    let total = ctx.queue_total_bytes();

    rsx! {
        div {
            class: "wm-drawer-overlay",
            onclick: move |_| ctx.inspector_open.set(false),
            div {
                class: "wm-drawer-panel",
                onclick: move |e| e.stop_propagation(),

                div { class: "wm-modal-header",
                    div {
                        h2 { class: "wm-h2", "{lang.t(\"Cleanup List\", \"سبد پاک‌سازی\")}" }
                        div { class: "wm-xs wm-tabular",
                            "{items.len()} {lang.t(\"items\", \"مورد\")} • {format_bytes(total)}"
                        }
                    }
                    button {
                        class: "wm-btn wm-btn-ghost wm-btn-icon",
                        onclick: move |_| ctx.inspector_open.set(false),
                        Icon { kind: IconKind::X, size: 15 }
                    }
                }

                div { class: "wm-modal-body",
                    if items.is_empty() {
                        div { class: "wm-empty",
                            p { "{lang.t(\"Your cleanup queue is empty. Add items from any tab or drag & drop files onto WinMedic.\", \"سبد پاک‌سازی خالی است. می‌توانید از هر بخش موارد را اضافه کنید یا فایل‌ها را روی پنجره WinMedic بکشید.\")}" }
                        }
                    } else {
                        div { class: "wm-card wm-list",
                            for item in items.iter() {
                                {
                                    let p_open = item.path.clone();
                                    let p_rem = item.path.clone();
                                    let note = match lang {
                                        crate::ui::state::Lang::Fa => item.row_note_fa.clone(),
                                        crate::ui::state::Lang::En => item.row_note_en.clone(),
                                    };
                                    rsx! {
                                        div { key: "{item.path.to_lowercase()}", class: "wm-list-row",
                                            div { class: "wm-grow wm-stack-sm", style: "gap: 3px;",
                                                div { class: "wm-row-sm wm-wrap",
                                                    span { style: "font-weight: 600; font-size: 13px;", "{item.label}" }
                                                    SafetyMark { verdict: item.verdict.clone() }
                                                    if let Some(kid) = item.knowledge_id.clone() {
                                                        WhatIsThisButton { knowledge_id: kid }
                                                    }
                                                }
                                                div { class: "wm-xs wm-mono wm-truncate ltr-block", title: "{item.path}", "{item.path}" }
                                                if let Some(n) = note {
                                                    div { class: "wm-xs", "{n}" }
                                                }
                                            }
                                            span { class: "wm-bytes-col", "{format_bytes(item.size_bytes)}" }
                                            div { class: "wm-row-sm",
                                                button {
                                                    class: "wm-btn wm-btn-ghost wm-btn-icon",
                                                    title: "{lang.t(\"Open in Explorer\", \"نمایش در Explorer\")}",
                                                    onclick: move |_| { let _ = crate::open_in_explorer(p_open.clone()); },
                                                    Icon { kind: IconKind::FolderOpen, size: 14 }
                                                }
                                                button {
                                                    class: "wm-btn wm-btn-ghost wm-btn-icon",
                                                    title: "{lang.t(\"Remove from list\", \"حذف از سبد\")}",
                                                    onclick: move |_| ctx.remove_queue_path(&p_rem),
                                                    Icon { kind: IconKind::X, size: 14 }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }

                div { class: "wm-modal-footer",
                    if !items.is_empty() {
                        button {
                            class: "wm-btn wm-btn-ghost wm-btn-sm",
                            onclick: move |_| ctx.queue.write().clear(),
                            "{lang.t(\"Clear All\", \"خالی کردن\")}"
                        }
                        button {
                            class: "wm-btn wm-btn-primary wm-btn-sm",
                            onclick: move |_| {
                                ctx.inspector_open.set(false);
                                ctx.removal_sheet_open.set(true);
                            },
                            Icon { kind: IconKind::Sparkles, size: 13 }
                            span { "{lang.t(\"Review & Clean\", \"بررسی و پاک‌سازی\")}" }
                        }
                    } else {
                        button {
                            class: "wm-btn wm-btn-sm",
                            onclick: move |_| ctx.inspector_open.set(false),
                            "{lang.t(\"Close\", \"بستن\")}"
                        }
                    }
                }
            }
        }
    }
}
