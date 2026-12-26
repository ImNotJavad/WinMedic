use crate::safety::verdict::{DeletionMode, SafetyVerdict};
use crate::ui::components::safety_mark::SafetyMark;
use crate::ui::format::format_bytes;
use crate::ui::icons::{Icon, IconKind};
use crate::ui::state::{use_app_ctx, CelebrationState};
use dioxus::prelude::*;

#[component]
pub fn RemovalSheet(on_completed: EventHandler<()>) -> Element {
    let mut ctx = use_app_ctx();
    // Rules of Hooks: all hooks MUST be registered unconditionally BEFORE any early return!
    let mut running = use_signal(|| false);
    let mut quitting_app = use_signal(|| Option::<String>::None);

    if !(ctx.removal_sheet_open)() {
        return rsx! {};
    }
    let lang = (ctx.lang)();
    let items = ctx.queue.read().clone();

    let protected_count = items
        .iter()
        .filter(|i| matches!(i.verdict, SafetyVerdict::Protected { .. }))
        .count();
    let quit_first_count = items
        .iter()
        .filter(|i| matches!(i.verdict, SafetyVerdict::QuitFirst { .. }))
        .count();
    let executable_items: Vec<_> = items
        .iter()
        .filter(|i| {
            !matches!(
                i.verdict,
                SafetyVerdict::Protected { .. } | SafetyVerdict::QuitFirst { .. }
            )
        })
        .cloned()
        .collect();
    let total_exec: u64 = executable_items.iter().map(|i| i.size_bytes).sum();
    let recycle_count = executable_items
        .iter()
        .filter(|i| i.deletion_mode == DeletionMode::RecycleBin)
        .count();
    let permanent_count = executable_items
        .iter()
        .filter(|i| i.deletion_mode == DeletionMode::Permanent)
        .count();
    let native_count = executable_items
        .iter()
        .filter(|i| i.deletion_mode == DeletionMode::NativeCommand)
        .count();

    rsx! {
        div {
            class: "wm-overlay",
            onclick: move |_| {
                if !running() {
                    ctx.removal_sheet_open.set(false);
                }
            },
            div {
                class: "wm-modal wm-modal-lg",
                onclick: move |e| e.stop_propagation(),

                div { class: "wm-modal-header",
                    div {
                        h2 { class: "wm-h2", "{lang.t(\"Confirm Safe Cleanup\", \"تأیید نهایی پاک‌سازی ایمن\")}" }
                        div { class: "wm-xs",
                            "{lang.t(\"Every path passes WinMedic's delete-time TOCTOU, symlink, Restart Manager & Git safety gates.\", \"هر مسیر در لحظه حذف از فیلترهای ایمنی TOCTOU، Symlink، قفل فایل و وضعیت Git عبور می‌کند.\")}"
                        }
                    }
                    button {
                        class: "wm-btn wm-btn-ghost wm-btn-icon",
                        disabled: running(),
                        onclick: move |_| ctx.removal_sheet_open.set(false),
                        Icon { kind: IconKind::X, size: 15 }
                    }
                }

                div { class: "wm-modal-body wm-stack",
                    div { class: "wm-banner wm-banner-safe",
                        Icon { kind: IconKind::ShieldCheck, size: 16 }
                        div { class: "wm-stack-sm", style: "gap: 2px;",
                            div { style: "font-weight: 600;",
                                "{executable_items.len()} {lang.t(\"item(s) queued\", \"مورد آماده پاک‌سازی\")} — {format_bytes(total_exec)}"
                            }
                            div { class: "wm-xs", style: "color: inherit; opacity: 0.9;",
                                {lang.t("Recycle Bin (reversible via Put Back):", "سطل بازیافت (قابل بازگردانی با Put Back):")}
                                " {recycle_count}  •  "
                                {lang.t("Native tool commands:", "دستورات بومی:")}
                                " {native_count}  •  "
                                {lang.t("Permanent:", "حذف دائمی:")}
                                " {permanent_count}"
                            }
                        }
                    }

                    if protected_count > 0 {
                        div { class: "wm-banner wm-banner-warn wm-between wm-wrap",
                            div { class: "wm-row-sm wm-grow",
                                Icon { kind: IconKind::Lock, size: 15 }
                                span {
                                    "{protected_count} {lang.t(\"protected item(s) are blocked by WinMedic safety guards and will NOT be cleaned.\", \"مورد محافظت‌شده توسط سپر ایمنی مسدود شده‌اند و پاک‌سازی نخواهند شد.\")}"
                                }
                            }
                            button {
                                class: "wm-btn wm-btn-xs",
                                disabled: running(),
                                onclick: move |_| {
                                    ctx.queue.write().retain(|q| !matches!(q.verdict, SafetyVerdict::Protected { .. }));
                                },
                                Icon { kind: IconKind::X, size: 12 }
                                span { "{lang.t(\"Remove Protected\", \"حذف موارد محافظت‌شده\")}" }
                            }
                        }
                    }

                    if quit_first_count > 0 {
                        div { class: "wm-banner wm-banner-quit",
                            Icon { kind: IconKind::PauseSquare, size: 15 }
                            span {
                                {lang.t("Quit running apps first:", "ابتدا برنامه‌های در حال اجرا را ببندید:")}
                                " {quit_first_count} "
                                {lang.t(
                                    "item(s) are paused until their owning app is closed using the Quit button below.",
                                    "مورد تا زمان بسته شدن برنامه مالک با دکمه «بستن» در زیر متوقف هستند.",
                                )}
                            }
                        }
                    }

                    if permanent_count > 0 {
                        div { class: "wm-banner wm-banner-hazard",
                            Icon { kind: IconKind::AlertTriangle, size: 16 }
                            span {
                                "{lang.t(\"Some items are marked for permanent removal and cannot be restored from Recycle Bin.\", \"برخی موارد برای حذف دائمی علامت‌گذاری شده‌اند و از سطل بازیافت قابل بازیابی نیستند.\")}"
                            }
                        }
                    }

                    div { class: "wm-card wm-list", style: "max-height: 310px; overflow-y: auto;",
                        for item in items.iter() {
                            {
                                let is_protected = matches!(item.verdict, SafetyVerdict::Protected { .. });
                                let p_rem_protected = item.path.clone();
                                let quit_info = match &item.verdict {
                                    SafetyVerdict::QuitFirst { app_name, pids, process_names } => {
                                        Some((app_name.clone(), process_names.clone(), pids.clone()))
                                    }
                                    _ => None,
                                };
                                let mode_lbl = match item.deletion_mode {
                                    DeletionMode::RecycleBin => lang.t("Recycle Bin", "سطل بازیافت"),
                                    DeletionMode::NativeCommand => lang.t("Native Command", "دستور بومی"),
                                    DeletionMode::Permanent => lang.t("Permanent", "حذف دائمی"),
                                };
                                rsx! {
                                    div { key: "{item.path.to_lowercase()}", class: "wm-list-row",
                                        div { class: "wm-grow wm-stack-sm", style: "gap: 2px;",
                                            div { class: "wm-row-sm wm-wrap",
                                                span { style: "font-weight: 600; font-size: 13px;", "{item.label}" }
                                                SafetyMark { verdict: item.verdict.clone() }
                                                if is_protected {
                                                    span { class: "wm-badge wm-badge-protected",
                                                        "{lang.t(\"Blocked\", \"مسدود\")}"
                                                    }
                                                } else if quit_info.is_some() {
                                                    span { class: "wm-badge wm-badge-quit",
                                                        "{lang.t(\"Quit app first\", \"ابتدا برنامه را ببندید\")}"
                                                    }
                                                } else {
                                                    span { class: "wm-badge wm-badge-neutral", "{mode_lbl}" }
                                                }
                                            }
                                            div { class: "wm-xs wm-mono wm-truncate ltr-block", "{item.path}" }
                                        }
                                        if is_protected {
                                            button {
                                                class: "wm-btn wm-btn-ghost wm-btn-icon",
                                                disabled: running(),
                                                title: "{lang.t(\"Remove blocked item from list\", \"حذف مورد مسدود از سبد\")}",
                                                onclick: move |_| ctx.remove_queue_path(&p_rem_protected),
                                                Icon { kind: IconKind::X, size: 13 }
                                            }
                                        }
                                        if let Some((app_name, proc_names, pids)) = quit_info {
                                            {
                                                let app_for_btn = app_name.clone();
                                                let is_q = quitting_app().as_deref() == Some(app_name.as_str());
                                                rsx! {
                                                    button {
                                                        class: "wm-btn wm-btn-xs",
                                                        disabled: is_q || running(),
                                                        onclick: move |_| {
                                                            let an = app_for_btn.clone();
                                                            let pn = proc_names.clone();
                                                            let pd = pids.clone();
                                                            quitting_app.set(Some(an.clone()));
                                                            spawn(async move {
                                                                match crate::v2_commands::graceful_quit_app(an.clone(), pn, pd).await {
                                                                    Ok(res) => {
                                                                        if res.closed {
                                                                            // Immediately refresh matching QuitFirst queue verdicts to Safe!
                                                                            let mut q = ctx.queue.write();
                                                                            for qi in q.iter_mut() {
                                                                                if let SafetyVerdict::QuitFirst { app_name: q_app, .. } = &qi.verdict {
                                                                                    if q_app.eq_ignore_ascii_case(&an) {
                                                                                        qi.verdict = SafetyVerdict::Safe;
                                                                                    }
                                                                                }
                                                                            }
                                                                        }
                                                                        let msg = if lang.is_fa() { res.message_fa } else { res.message_en };
                                                                        ctx.push_toast(if res.closed { "success" } else { "info" }, msg);
                                                                    }
                                                                    Err(e) => ctx.push_toast("error", e),
                                                                }
                                                                quitting_app.set(None);
                                                            });
                                                        },
                                                        Icon { kind: IconKind::Power, size: 12 }
                                                        span { "{lang.t(\"Quit\", \"بستن\")} {app_name}" }
                                                    }
                                                }
                                            }
                                        }
                                        span { class: "wm-bytes-col", "{format_bytes(item.size_bytes)}" }
                                    }
                                }
                            }
                        }
                    }
                }

                div { class: "wm-modal-footer",
                    button {
                        class: "wm-btn wm-btn-sm",
                        disabled: running(),
                        onclick: move |_| ctx.removal_sheet_open.set(false),
                        "{lang.t(\"Cancel\", \"انصراف\")}"
                    }
                    button {
                        class: if permanent_count > 0 { "wm-btn wm-btn-danger wm-btn-sm" } else { "wm-btn wm-btn-primary wm-btn-sm" },
                        disabled: running() || executable_items.is_empty(),
                        onclick: move |_| {
                            let to_run = executable_items.clone();
                            running.set(true);
                            spawn(async move {
                                match crate::v2_commands::execute_cleanup_queue_cmd(to_run).await {
                                    Ok(res) => {
                                        let succeeded_paths: std::collections::HashSet<String> = res
                                            .messages
                                            .iter()
                                            .filter(|m| m.ok)
                                            .map(|m| m.path.to_lowercase())
                                            .collect();
                                        ctx.queue.write().retain(|q| {
                                            !succeeded_paths.contains(&q.path.to_lowercase())
                                                && !matches!(q.verdict, SafetyVerdict::Protected { .. })
                                        });
                                        ctx.last_cleanup_result.set(Some(res.clone()));
                                        ctx.removal_sheet_open.set(false);
                                        let next_clean = ctx.cleanup_revision.peek().wrapping_add(1);
                                        ctx.cleanup_revision.set(next_clean);
                                        if res.trashed_count > 0 {
                                            let next_led = ctx.ledger_revision.peek().wrapping_add(1);
                                            ctx.ledger_revision.set(next_led);
                                        }
                                        if res.freed_bytes > 0 || res.succeeded_count > 0 {
                                            ctx.celebration.set(Some(CelebrationState {
                                                freed_bytes: res.freed_bytes,
                                                cleaned_count: res.succeeded_count,
                                                skipped_count: res.skipped_count,
                                                batch_id: (res.trashed_count > 0).then(|| res.batch_id.clone()),
                                            }));
                                        } else {
                                            let first_reason = res.messages.first().map(|m| {
                                                if lang.is_fa() { m.reason_fa.clone() } else { m.reason_en.clone() }
                                            });
                                            ctx.push_toast(
                                                "info",
                                                first_reason.unwrap_or_else(|| lang.t(
                                                    "Some items were blocked by safety guards (locked or protected).",
                                                    "برخی موارد به دلیل قفل بودن یا محافظت ایمنی رد شدند.",
                                                ).to_string()),
                                            );
                                        }
                                        on_completed.call(());
                                    }
                                    Err(e) => ctx.push_toast("error", e),
                                }
                                running.set(false);
                            });
                        },
                        Icon { kind: if running() { IconKind::Refresh } else { IconKind::Sparkles }, size: 14, class: if running() { "wm-spin" } else { "" } }
                        span {
                            if running() {
                                "{lang.t(\"Cleaning Safely...\", \"در حال پاک‌سازی ایمن...\")}"
                            } else {
                                "{lang.t(\"Confirm & Clean\", \"تأیید و پاک‌سازی\")}"
                            }
                        }
                    }
                }
            }
        }
    }
}
