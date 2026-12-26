use crate::safety::knowledge;
use crate::safety::verdict::SafetyVerdict;
use crate::ui::icons::{Icon, IconKind};
use crate::ui::state::use_app_ctx;
use dioxus::prelude::*;

#[component]
pub fn SafetyMark(verdict: SafetyVerdict) -> Element {
    let ctx = use_app_ctx();
    let lang = (ctx.lang)();

    match verdict {
        SafetyVerdict::Safe => rsx! {
            span { class: "wm-badge wm-badge-safe",
                Icon { kind: IconKind::CheckCircle, size: 12 }
                span { "{lang.t(\"Safe\", \"ایمن\")}" }
            }
        },
        SafetyVerdict::QuitFirst { app_name, .. } => rsx! {
            span {
                class: "wm-badge wm-badge-quit",
                title: "{app_name}",
                Icon { kind: IconKind::PauseSquare, size: 12 }
                span { "{lang.t(\"Quit\", \"بستن\")} {app_name}" }
            }
        },
        SafetyVerdict::CheckFirst { reason_en, reason_fa } => rsx! {
            span {
                class: "wm-badge wm-badge-check",
                title: "{lang.t(&reason_en, &reason_fa)}",
                Icon { kind: IconKind::AlertTriangle, size: 12 }
                span { "{lang.t(\"Check\", \"بررسی\")}" }
            }
        },
        SafetyVerdict::Protected { reason_en, reason_fa } => rsx! {
            span {
                class: "wm-badge wm-badge-protected",
                title: "{lang.t(&reason_en, &reason_fa)}",
                Icon { kind: IconKind::Lock, size: 12 }
                span { "{lang.t(\"Protected\", \"محافظت‌شده\")}" }
            }
        },
    }
}

#[component]
pub fn WhatIsThisButton(knowledge_id: String) -> Element {
    let ctx = use_app_ctx();
    let lang = (ctx.lang)();
    let mut open = use_signal(|| false);

    let Some(entry) = knowledge::lookup(&knowledge_id) else {
        return rsx! {};
    };

    let title = lang.t(&entry.name_en, &entry.name_fa);
    let what = lang.t(&entry.what_is_it_en, &entry.what_is_it_fa);
    let happens = lang.t(&entry.if_deleted_en, &entry.if_deleted_fa);
    let rebuild = lang.t(&entry.how_rebuilt_en, &entry.how_rebuilt_fa);
    let hint = match lang {
        crate::ui::state::Lang::Fa => entry.native_cleanup_hint_fa.as_deref().unwrap_or(""),
        crate::ui::state::Lang::En => entry.native_cleanup_hint_en.as_deref().unwrap_or(""),
    };

    rsx! {
        span { style: "position: relative; display: inline-flex;",
            button {
                class: "wm-btn wm-btn-ghost wm-btn-xs",
                title: "{lang.t(\"What is this?\", \"این چیست؟\")}",
                aria_label: "{lang.t(\"What is this?\", \"این چیست؟\")}: {title}",
                aria_expanded: if open() { "true" } else { "false" },
                onclick: move |e| {
                    e.stop_propagation();
                    open.set(!open());
                },
                Icon { kind: IconKind::HelpCircle, size: 13 }
            }
            if open() {
                div {
                    class: "wm-overlay wm-overlay-info",
                    role: "dialog",
                    aria_modal: "true",
                    aria_label: "{title}",
                    tabindex: "-1",
                    onmounted: move |e| {
                        spawn(async move {
                            let _ = e.set_focus(true).await;
                        });
                    },
                    onkeydown: move |e| {
                        if e.code() == Code::Escape {
                            e.stop_propagation();
                            open.set(false);
                        }
                    },
                    onclick: move |e| {
                        e.stop_propagation();
                        open.set(false);
                    },
                    div {
                        class: "wm-modal",
                        onclick: move |e| e.stop_propagation(),
                        div { class: "wm-modal-header",
                            div { class: "wm-row-sm",
                                Icon { kind: IconKind::HelpCircle, size: 16 }
                                h3 { class: "wm-h2", "{title}" }
                            }
                            button {
                                class: "wm-btn wm-btn-ghost wm-btn-icon",
                                aria_label: "{lang.t(\"Close\", \"بستن\")}",
                                onclick: move |_| open.set(false),
                                Icon { kind: IconKind::X, size: 15 }
                            }
                        }
                        div { class: "wm-modal-body wm-stack",
                            div { class: "wm-subcard wm-stack-sm",
                                div { class: "wm-label", "{lang.t(\"What is it?\", \"این مورد چیست؟\")}" }
                                div { class: "wm-small", style: "color: var(--wm-text-primary);", "{what}" }
                            }
                            div { class: "wm-subcard wm-stack-sm",
                                div { class: "wm-label", "{lang.t(\"What happens if you remove it?\", \"اگر حذف شود چه اتفاقی می‌افتد؟\")}" }
                                div { class: "wm-small", style: "color: var(--wm-text-primary);", "{happens}" }
                            }
                            div { class: "wm-subcard wm-stack-sm",
                                div { class: "wm-label", "{lang.t(\"How it is rebuilt\", \"نحوه بازسازی\")}" }
                                div { class: "wm-small", style: "color: var(--wm-text-primary);", "{rebuild}" }
                            }
                            if !hint.is_empty() {
                                div { class: "wm-stack-sm",
                                    div { class: "wm-label", "{lang.t(\"Native cleanup hint\", \"توصیه پاک‌سازی\")}" }
                                    pre {
                                        class: if lang.is_fa() { "wm-code-block" } else { "wm-code-block ltr-block" },
                                        dir: "{lang.dir()}",
                                        "{hint}"
                                    }
                                }
                            }
                        }
                        div { class: "wm-modal-footer",
                            button {
                                class: "wm-btn wm-btn-primary wm-btn-sm",
                                onclick: move |_| open.set(false),
                                "{lang.t(\"Got it\", \"متوجه شدم\")}"
                            }
                        }
                    }
                }
            }
        }
    }
}
