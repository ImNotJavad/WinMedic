use crate::ui::format::format_bytes;
use crate::ui::icons::{Icon, IconKind};
use crate::ui::state::use_app_ctx;
use dioxus::prelude::*;

#[component]
pub fn FloatingCleanupDock() -> Element {
    let mut ctx = use_app_ctx();
    let lang = (ctx.lang)();
    let count = ctx.queue.read().len();
    if count == 0 {
        return rsx! {};
    }
    let total = ctx.queue_total_bytes();

    rsx! {
        div { class: "wm-dock-wrap",
            div { class: "wm-glass-dock",
                div { class: "wm-row-sm",
                    Icon { kind: IconKind::Trash, size: 15 }
                    span { class: "wm-tabular", style: "font-weight: 600; font-size: 13px;",
                        "{count} {lang.t(\"selected\", \"مورد انتخاب‌شده\")}"
                    }
                    span { class: "wm-xs", "•" }
                    span { class: "wm-tabular", style: "font-weight: 700; font-size: 13px;",
                        "{format_bytes(total)}"
                    }
                }
                button {
                    class: "wm-btn wm-btn-ghost wm-btn-sm",
                    onclick: move |_| ctx.inspector_open.set(true),
                    "{lang.t(\"Inspect\", \"بررسی\")}"
                }
                button {
                    class: "wm-btn wm-btn-ghost wm-btn-sm",
                    onclick: move |_| ctx.queue.write().clear(),
                    "{lang.t(\"Clear\", \"پاک کردن\")}"
                }
                button {
                    class: "wm-btn wm-btn-primary wm-btn-sm",
                    onclick: move |_| ctx.removal_sheet_open.set(true),
                    Icon { kind: IconKind::Sparkles, size: 13 }
                    span { "{lang.t(\"Clean Now\", \"پاک‌سازی اکنون\")}" }
                }
            }
        }
    }
}
