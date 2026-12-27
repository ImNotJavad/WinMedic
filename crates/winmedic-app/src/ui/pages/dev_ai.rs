use crate::models::{DiagnosticIssue, RiskLevel};
use crate::safety::verdict::{CleanupQueueItem, DeletionMode, SafetyVerdict};
use crate::ui::components::safety_mark::{SafetyMark, WhatIsThisButton};
use crate::ui::format::format_bytes;
use crate::ui::icons::{Icon, IconKind};
use crate::ui::open_path_async;
use crate::ui::state::use_app_ctx;
use dioxus::prelude::*;

/// Derives an accurate `SafetyVerdict` for developer toolchain cache issues instead of hardcoding `Safe`:
/// - Running IDE processes (`locking_processes`) -> `QuitFirst` with parsed process names & PIDs.
/// - Non-`Safe` risk levels (e.g., `dev_pnpm_store`, `dev_nuget_global_packages`) -> `CheckFirst`.
/// - Otherwise -> `Safe`.
fn toolchain_verdict(iss: &DiagnosticIssue) -> SafetyVerdict {
    let mut process_names = Vec::new();
    let mut pids = Vec::new();
    for item in &iss.affected_items {
        for raw in &item.locking_processes {
            let trimmed = raw.trim();
            if let Some((exe_part, rest)) = trimmed.split_once(" (PID ") {
                let exe = exe_part.trim();
                if !exe.is_empty()
                    && !process_names
                        .iter()
                        .any(|e: &String| e.eq_ignore_ascii_case(exe))
                {
                    process_names.push(exe.to_string());
                }
                if let Some(pid_str) = rest.strip_suffix(')') {
                    if let Ok(pid) = pid_str.trim().parse::<u32>() {
                        if !pids.contains(&pid) {
                            pids.push(pid);
                        }
                    }
                }
            } else if !trimmed.is_empty()
                && !process_names
                    .iter()
                    .any(|e: &String| e.eq_ignore_ascii_case(trimmed))
            {
                process_names.push(trimmed.to_string());
            }
        }
    }

    if !process_names.is_empty() || !pids.is_empty() {
        let app_name = if iss.id.contains("vscode") {
            "VS Code".to_string()
        } else if iss.id.contains("jetbrains") {
            "JetBrains IDE".to_string()
        } else {
            process_names
                .first()
                .map(|s| {
                    s.strip_suffix(".exe")
                        .or_else(|| s.strip_suffix(".EXE"))
                        .unwrap_or(s)
                        .to_string()
                })
                .unwrap_or_else(|| iss.title_en.clone())
        };
        return SafetyVerdict::QuitFirst {
            app_name,
            process_names,
            pids,
        };
    }

    if iss.risk_level != RiskLevel::Safe {
        return SafetyVerdict::CheckFirst {
            reason_en: iss.explanation_en.clone(),
            reason_fa: iss.explanation_fa.clone(),
        };
    }

    SafetyVerdict::Safe
}

#[component]
pub fn DevAiPage() -> Element {
    let mut ctx = use_app_ctx();
    let lang = (ctx.lang)();
    let mut subtab = use_signal(|| "artifacts");
    let mut loading = use_signal(|| false);
    let mut compacting_vhdx = use_signal(|| Option::<String>::None);

    let mut run_scan = move || {
        if *loading.peek() {
            return;
        }
        let rev = *ctx.cleanup_revision.peek();
        loading.set(true);
        spawn(async move {
            match crate::v2_commands::scan_dev_ai_suite(None).await {
                Ok(r) => ctx.cached_dev_ai.set(Some((rev, r))),
                Err(e) => ctx.push_toast("error", e),
            }
            loading.set(false);
        });
    };

    // Reuse cached Dev & AI scan across tab switches; rescan only on first load or cleanup_revision bump
    use_effect(move || {
        let rev = (ctx.cleanup_revision)();
        let is_fresh = ctx
            .cached_dev_ai
            .peek()
            .as_ref()
            .map(|(cached_rev, _)| *cached_rev == rev)
            .unwrap_or(false);
        if !is_fresh {
            run_scan();
        }
    });

    let current = ctx.cached_dev_ai.read().as_ref().map(|(_, r)| r.clone());
    let artifacts_bytes: u64 = current
        .as_ref()
        .map(|r| r.project_artifacts.iter().map(|a| a.size_bytes).sum())
        .unwrap_or(0);
    let toolchains_bytes: u64 = current
        .as_ref()
        .map(|r| r.dev_caches.iter().map(|d| d.reclaimable_bytes).sum())
        .unwrap_or(0);
    let ai_bytes: u64 = current
        .as_ref()
        .map(|r| {
            r.ai_agents.iter().map(|a| a.size_bytes).sum::<u64>()
                + r.local_ai_models.iter().map(|m| m.unique_reclaimable_bytes).sum::<u64>()
        })
        .unwrap_or(0);
    let wsl_bytes: u64 = current
        .as_ref()
        .map(|r| r.wsl_disks.iter().map(|w| w.size_bytes).sum())
        .unwrap_or(0);
    let docker_bytes: u64 = current
        .as_ref()
        .map(|r| r.docker.total_reclaimable_bytes)
        .unwrap_or(0);
    let total_dev_bytes = artifacts_bytes + toolchains_bytes + ai_bytes + docker_bytes;

    let art_count = current.as_ref().map(|r| r.project_artifacts.len()).unwrap_or(0);
    let tc_count = current.as_ref().map(|r| r.dev_caches.len()).unwrap_or(0);
    let ai_count = current
        .as_ref()
        .map(|r| r.ai_agents.len() + r.local_ai_models.len())
        .unwrap_or(0);
    let wt_count = current.as_ref().map(|r| r.git_worktrees.len()).unwrap_or(0);

    rsx! {
        div { class: "wm-container",
            div { class: "wm-card-pad wm-between wm-wrap",
                div { class: "wm-stack-sm", style: "gap: 4px;",
                    div { class: "wm-label", "{lang.t(\"Developer Build Artifacts, Toolchains & AI Storage\", \"آرتیفکت‌های پروژه، ابزارهای توسعه و ذخیره‌سازی AI\")}" }
                    div { class: "wm-hero-metric", "{format_bytes(total_dev_bytes)}" }
                }
                div { class: "wm-row-sm",
                    button {
                        class: "wm-btn wm-btn-sm",
                        onclick: move |_| {
                            spawn(async move {
                                if let Some(folder) = rfd::AsyncFileDialog::new().pick_folder().await {
                                    let p = folder.path().to_string_lossy().to_string();
                                    let mut s = ctx.settings.peek().clone();
                                    if !s.project_roots.contains(&p) {
                                        s.project_roots.push(p);
                                        if let Ok(saved) = crate::v2_commands::save_v2_settings(s).await {
                                            ctx.settings.set(saved);
                                            run_scan();
                                        }
                                    }
                                }
                            });
                        },
                        Icon { kind: IconKind::Plus, size: 14 }
                        span { "{lang.t(\"Add Code Root\", \"افزودن پوشه کد\")}" }
                    }
                    button {
                        class: "wm-btn wm-btn-primary wm-btn-sm",
                        disabled: loading(),
                        onclick: move |_| run_scan(),
                        Icon { kind: IconKind::Refresh, size: 14, class: if loading() { "wm-spin" } else { "" } }
                        span { "{lang.t(\"Rescan All\", \"اسکن مجدد\")}" }
                    }
                }
            }

            div { class: "wm-pill-tabs",
                button {
                    class: if subtab() == "artifacts" { "wm-pill-tab active" } else { "wm-pill-tab" },
                    onclick: move |_| subtab.set("artifacts"),
                    Icon { kind: IconKind::Code, size: 13 }
                    span { "{lang.t(\"Project Artifacts\", \"آرتیفکت‌های پروژه\")} ({art_count})" }
                }
                button {
                    class: if subtab() == "toolchains" { "wm-pill-tab active" } else { "wm-pill-tab" },
                    onclick: move |_| subtab.set("toolchains"),
                    Icon { kind: IconKind::Package, size: 13 }
                    span { "{lang.t(\"Toolchains (18+)\", \"کش ابزارهای توسعه\")} ({tc_count})" }
                }
                button {
                    class: if subtab() == "ai" { "wm-pill-tab active" } else { "wm-pill-tab" },
                    onclick: move |_| subtab.set("ai"),
                    Icon { kind: IconKind::Sparkles, size: 13 }
                    span { "{lang.t(\"AI Agents & Models\", \"ابزارها و مدل‌های AI\")} ({ai_count})" }
                }
                button {
                    class: if subtab() == "worktrees" { "wm-pill-tab active" } else { "wm-pill-tab" },
                    onclick: move |_| subtab.set("worktrees"),
                    Icon { kind: IconKind::GitBranch, size: 13 }
                    span { "{lang.t(\"Git Worktrees\", \"Git Worktrees\")} ({wt_count})" }
                }
                button {
                    class: if subtab() == "containers" { "wm-pill-tab active" } else { "wm-pill-tab" },
                    onclick: move |_| subtab.set("containers"),
                    Icon { kind: IconKind::Box, size: 13 }
                    span { "{lang.t(\"Docker & WSL2\", \"Docker و WSL2\")}" }
                }
            }

            if loading() && current.is_none() {
                div { class: "wm-empty", "{lang.t(\"Scanning code folders, 18+ toolchains, AI storage, Git worktrees, Docker & WSL2...\", \"در حال اسکن پوشه‌های کد، ۱۸+ ابزار توسعه، ابزارهای AI، گیت، Docker و WSL2...\")}" }
            } else if let Some(rep) = current {
                match subtab() {
                    "artifacts" => rsx! {
                        if rep.project_artifacts.is_empty() {
                            div { class: "wm-empty",
                                "{lang.t(\"No marker-verified build artifacts found in your code folders. Add custom project roots above.\", \"آرتیفکت بیلد تأییدشده‌ای یافت نشد. می‌توانید مسیر پوشه‌های پروژه خود را اضافه کنید.\")}"
                            }
                        } else {
                            div { class: "wm-card wm-list",
                                for art in rep.project_artifacts.iter() {
                                    {
                                        let is_protected = matches!(art.verdict, SafetyVerdict::Protected { .. });
                                        let queued = !is_protected && ctx.is_queued(&art.artifact_path);
                                        let q_item = CleanupQueueItem {
                                            id: art.id.clone(),
                                            path: art.artifact_path.clone(),
                                            label: format!("{} ({})", art.project_name, art.kind_label),
                                            size_bytes: art.size_bytes,
                                            category: "project_artifacts".to_string(),
                                            verdict: art.verdict.clone(),
                                            knowledge_id: art.knowledge_id.clone(),
                                            deletion_mode: DeletionMode::RecycleBin,
                                            native_command: None,
                                            is_dir: true,
                                            source_tab: "dev_ai".to_string(),
                                            row_note_en: Some(format!("Verified by {}", art.marker_file)),
                                            row_note_fa: Some(format!("تأییدشده با {}", art.marker_file)),
                                        };
                                        let p_open = art.artifact_path.clone();
                                        rsx! {
                                            div { key: "{art.artifact_path.to_lowercase()}", class: "wm-list-row",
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
                                                        span { style: "font-weight: 600;", "{art.project_name}" }
                                                        span { class: "wm-badge wm-badge-neutral", "{art.kind_label}" }
                                                        span { class: "wm-badge wm-badge-neutral wm-mono", "{art.marker_file}" }
                                                        SafetyMark { verdict: art.verdict.clone() }
                                                        if let Some(kid) = art.knowledge_id.clone() {
                                                            WhatIsThisButton { knowledge_id: kid }
                                                        }
                                                    }
                                                    div { class: "wm-xs wm-mono wm-truncate ltr-block", "{art.artifact_path}" }
                                                    div { class: "wm-xs",
                                                        "{lang.t(\"Project age\", \"سن پروژه\")}: {art.project_age_days} {lang.t(\"days\", \"روز\")}"
                                                        if art.is_gitignored { "  •  .gitignore ✓" }
                                                    }
                                                }
                                                span { class: "wm-bytes-col", "{format_bytes(art.size_bytes)}" }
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
                    },
                    "toolchains" => rsx! {
                        if rep.dev_caches.is_empty() {
                            div { class: "wm-empty",
                                "{lang.t(\"No large regenerable developer toolchain caches (npm, pnpm, Cargo, NuGet, Gradle, pip, uv, Go, Maven, VS Code, JetBrains) found.\", \"کش پرحجمی از ابزارهای توسعه (npm، Cargo، NuGet، Gradle، pip، uv، Go، VS Code و ...) یافت نشد.\")}"
                            }
                        } else {
                            div { class: "wm-card wm-list",
                                for iss in rep.dev_caches.iter() {
                                    {
                                        let paths: Vec<(String, u64)> = iss
                                            .affected_items
                                            .iter()
                                            .filter(|a| !a.path_or_key.is_empty())
                                            .map(|a| (a.path_or_key.clone(), a.size_bytes.unwrap_or(0)))
                                            .collect();
                                        let verdict = toolchain_verdict(iss);
                                        let is_protected = matches!(verdict, SafetyVerdict::Protected { .. });
                                        let all_queued = !is_protected && !paths.is_empty() && paths.iter().all(|(p, _)| ctx.is_queued(p));
                                        let kb_id = if iss.id.contains("npm") || iss.id.contains("pnpm") || iss.id.contains("yarn") || iss.id.contains("bun") {
                                            "dev_pkg_js"
                                        } else if iss.id.contains("cargo") || iss.id.contains("rust") {
                                            "dev_pkg_rust"
                                        } else if iss.id.contains("pip") || iss.id.contains("uv") || iss.id.contains("conda") {
                                            "dev_pkg_python"
                                        } else if iss.id.contains("nuget") || iss.id.contains("dotnet") {
                                            "dev_pkg_dotnet"
                                        } else if iss.id.contains("vscode") {
                                            "dev_vscode"
                                        } else if iss.id.contains("jetbrains") {
                                            "dev_jetbrains"
                                        } else {
                                            "dev_pkg_jvm_go"
                                        };
                                        let first_p = paths.first().map(|(p, _)| p.clone()).unwrap_or_default();
                                        let title_for_q = lang.t(&iss.title_en, &iss.title_fa).to_string();
                                        let paths_for_q = paths.clone();
                                        let iss_id = iss.id.clone();
                                        let verdict_for_q = verdict.clone();
                                        rsx! {
                                            div { key: "{iss.id}", class: "wm-list-row",
                                                input {
                                                    r#type: "checkbox",
                                                    class: "wm-checkbox",
                                                    checked: all_queued,
                                                    disabled: paths.is_empty() || is_protected,
                                                    onchange: move |_| {
                                                        if is_protected {
                                                            return;
                                                        }
                                                        if all_queued {
                                                            for (p, _) in &paths_for_q {
                                                                ctx.remove_queue_path(p);
                                                            }
                                                        } else {
                                                            let q_items: Vec<CleanupQueueItem> = paths_for_q
                                                                .iter()
                                                                .enumerate()
                                                                .map(|(i, (p, sz))| CleanupQueueItem {
                                                                    id: format!("{iss_id}_{i}"),
                                                                    path: p.clone(),
                                                                    label: title_for_q.clone(),
                                                                    size_bytes: *sz,
                                                                    category: "dev_caches".to_string(),
                                                                    verdict: verdict_for_q.clone(),
                                                                    knowledge_id: Some(kb_id.to_string()),
                                                                    deletion_mode: DeletionMode::RecycleBin,
                                                                    native_command: None,
                                                                    is_dir: true,
                                                                    source_tab: "dev_ai".to_string(),
                                                                    row_note_en: Some("Regenerable package manager cache — source code untouched.".to_string()),
                                                                    row_note_fa: Some("کش قابل بازسازی ابزار توسعه — کد منبع دست‌نخورده می‌ماند.".to_string()),
                                                                })
                                                                .collect();
                                                            ctx.add_queue_items(q_items);
                                                        }
                                                    },
                                                }
                                                div { class: "wm-grow wm-stack-sm", style: "gap: 2px;",
                                                    div { class: "wm-row-sm wm-wrap",
                                                        span { style: "font-weight: 600;", "{lang.t(&iss.title_en, &iss.title_fa)}" }
                                                        SafetyMark { verdict: verdict.clone() }
                                                        WhatIsThisButton { knowledge_id: kb_id.to_string() }
                                                    }
                                                    div { class: "wm-xs", "{lang.t(&iss.summary_en, &iss.summary_fa)}" }
                                                }
                                                span { class: "wm-bytes-col", "{format_bytes(iss.reclaimable_bytes)}" }
                                                if !first_p.is_empty() {
                                                    button {
                                                        class: "wm-btn wm-btn-ghost wm-btn-icon",
                                                        aria_label: "{lang.t(\"Open in Explorer\", \"نمایش در Explorer\")}",
                                                        onclick: move |_| open_path_async(ctx, first_p.clone()),
                                                        Icon { kind: IconKind::FolderOpen, size: 14 }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    },
                    "ai" => rsx! {
                        div { class: "wm-stack",
                            if !rep.ai_agents.is_empty() {
                                div { class: "wm-card-pad wm-stack",
                                    h2 { class: "wm-h2", "{lang.t(\"AI Coding Agents & IDE Caches\", \"کش ابزارهای کدنویسی هوش مصنوعی\")}" }
                                    div { class: "wm-list",
                                        for ag in rep.ai_agents.iter() {
                                            {
                                                let is_protected = matches!(ag.verdict, SafetyVerdict::Protected { .. });
                                                let queued = !is_protected && ctx.is_queued(&ag.path);
                                                let q_item = CleanupQueueItem {
                                                    id: ag.id.clone(),
                                                    path: ag.path.clone(),
                                                    label: format!("{} — {}", ag.agent_name, lang.t(&ag.label_en, &ag.label_fa)),
                                                    size_bytes: ag.size_bytes,
                                                    category: "ai_agents".to_string(),
                                                    verdict: ag.verdict.clone(),
                                                    knowledge_id: ag.knowledge_id.clone(),
                                                    deletion_mode: DeletionMode::RecycleBin,
                                                    native_command: None,
                                                    is_dir: true,
                                                    source_tab: "dev_ai".to_string(),
                                                    row_note_en: Some("Settings, API keys & skills remain untouched.".to_string()),
                                                    row_note_fa: Some("تنظیمات، کلیدهای API و مهارت‌ها دست‌نخورده می‌مانند.".to_string()),
                                                };
                                                rsx! {
                                                    div { key: "{ag.path.to_lowercase()}", class: "wm-list-row", style: "padding-inline: 0;",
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
                                                                span { style: "font-weight: 600;", "{ag.agent_name} — {lang.t(&ag.label_en, &ag.label_fa)}" }
                                                                SafetyMark { verdict: ag.verdict.clone() }
                                                                if let Some(kid) = ag.knowledge_id.clone() {
                                                                    WhatIsThisButton { knowledge_id: kid }
                                                                }
                                                            }
                                                            div { class: "wm-xs wm-mono wm-truncate ltr-block", "{ag.path}" }
                                                        }
                                                        span { class: "wm-bytes-col", "{format_bytes(ag.size_bytes)}" }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }

                            if !rep.local_ai_models.is_empty() {
                                div { class: "wm-card-pad wm-stack",
                                    div {
                                        div { class: "wm-row-sm",
                                            h2 { class: "wm-h2", "{lang.t(\"Local AI Models (Ollama / LM Studio / Hugging Face)\", \"مدل‌های محلی هوش مصنوعی (Ollama / LM Studio / Hugging Face)\")}" }
                                            WhatIsThisButton { knowledge_id: "ai_local_models".to_string() }
                                        }
                                        div { class: "wm-xs",
                                            "{lang.t(\"Ollama shared SHA-256 blobs are reference-counted so reclaimable size is never overstated.\", \"بلاب‌های اشتراکی SHA-256 در Ollama شمارش مرجع می‌شوند تا فضای قابل آزادسازی هرگز بیش‌برآورد نشود.\")}"
                                        }
                                    }
                                    div { class: "wm-list",
                                        for m in rep.local_ai_models.iter() {
                                            {
                                                let is_protected = matches!(m.verdict, SafetyVerdict::Protected { .. });
                                                let queued = !is_protected && ctx.is_queued(&m.path);
                                                let is_ollama = m.runtime == "ollama";
                                                let q_item = CleanupQueueItem {
                                                    id: m.id.clone(),
                                                    path: m.path.clone(),
                                                    label: format!("{} — {}", m.runtime, m.name),
                                                    size_bytes: m.unique_reclaimable_bytes,
                                                    category: "ai_models".to_string(),
                                                    verdict: m.verdict.clone(),
                                                    knowledge_id: Some("ai_local_models".to_string()),
                                                    deletion_mode: if is_ollama {
                                                        DeletionMode::NativeCommand
                                                    } else {
                                                        DeletionMode::RecycleBin
                                                    },
                                                    native_command: if is_ollama {
                                                        Some(format!("ollama_rm:{}", m.name))
                                                    } else {
                                                        None
                                                    },
                                                    is_dir: !m.path.ends_with(".gguf")
                                                        && !m.path.ends_with(".safetensors")
                                                        && !m.path.ends_with(".bin"),
                                                    source_tab: "dev_ai".to_string(),
                                                    row_note_en: Some(format!("Shared blobs: {}", m.shared_blob_count)),
                                                    row_note_fa: Some(format!("بلاب‌های اشتراکی: {}", m.shared_blob_count)),
                                                };
                                                rsx! {
                                                    div { key: "{m.path.to_lowercase()}", class: "wm-list-row", style: "padding-inline: 0;",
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
                                                                span { class: "wm-badge wm-badge-neutral", "{m.runtime}" }
                                                                span { style: "font-weight: 600;", "{m.name}" }
                                                                SafetyMark { verdict: m.verdict.clone() }
                                                                WhatIsThisButton { knowledge_id: "ai_local_models".to_string() }
                                                            }
                                                            div { class: "wm-xs",
                                                                "{lang.t(\"Unique reclaimable\", \"قابل آزادسازی واقعی\")}: {format_bytes(m.unique_reclaimable_bytes)}  •  {lang.t(\"Shared blobs\", \"بلاب‌های اشتراکی\")}: {m.shared_blob_count}"
                                                            }
                                                        }
                                                        span { class: "wm-bytes-col", "{format_bytes(m.total_bytes)}" }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }

                            if rep.ai_agents.is_empty() && rep.local_ai_models.is_empty() {
                                div { class: "wm-empty", "{lang.t(\"No local AI agent caches or model weights detected.\", \"کش ابزار کدنویسی هوش مصنوعی یا مدل محلی یافت نشد.\")}" }
                            }
                        }
                    },
                    "worktrees" => rsx! {
                        if rep.git_worktrees.is_empty() {
                            div { class: "wm-empty", "{lang.t(\"No secondary Git worktrees found in scanned project roots.\", \"هیچ Git worktree ثانویه‌ای در پوشه‌های پروژه یافت نشد.\")}" }
                        } else {
                            div { class: "wm-card wm-list",
                                for wt in rep.git_worktrees.iter() {
                                    {
                                        let pr_cls = match wt.pr_state.as_str() {
                                            "open" => "wm-pr-open",
                                            "merged" => "wm-pr-merged",
                                            "closed" => "wm-pr-closed",
                                            _ => "",
                                        };
                                        let is_protected = matches!(wt.verdict, SafetyVerdict::Protected { .. });
                                        let queued = ctx.is_queued(&wt.worktree_path);
                                        let q_item = CleanupQueueItem {
                                            id: wt.id.clone(),
                                            path: wt.worktree_path.clone(),
                                            label: format!("Git Worktree: {} / {}", wt.repo_name, wt.branch),
                                            size_bytes: wt.size_bytes,
                                            category: "git_worktrees".to_string(),
                                            verdict: wt.verdict.clone(),
                                            knowledge_id: Some("git_worktree".to_string()),
                                            deletion_mode: DeletionMode::NativeCommand,
                                            native_command: Some("git_worktree_remove".to_string()),
                                            is_dir: true,
                                            source_tab: "dev_ai".to_string(),
                                            row_note_en: Some("Runs `git worktree remove` (branch & commits preserved).".to_string()),
                                            row_note_fa: Some("اجرای `git worktree remove` (شاخه و کامیت‌ها محفوظ می‌مانند).".to_string()),
                                        };
                                        let p_open = wt.worktree_path.clone();
                                        rsx! {
                                            div { key: "{wt.worktree_path.to_lowercase()}", class: "wm-list-row",
                                                input {
                                                    r#type: "checkbox",
                                                    class: "wm-checkbox",
                                                    checked: !is_protected && queued,
                                                    disabled: is_protected,
                                                    onchange: move |_| {
                                                        if !is_protected {
                                                            ctx.toggle_queue_item(q_item.clone());
                                                        }
                                                    },
                                                }
                                                div { class: "wm-grow wm-stack-sm", style: "gap: 2px;",
                                                    div { class: "wm-row-sm wm-wrap",
                                                        Icon { kind: IconKind::GitBranch, size: 14, class: "{pr_cls}" }
                                                        span { style: "font-weight: 600;", "{wt.repo_name} / {wt.branch}" }
                                                        SafetyMark { verdict: wt.verdict.clone() }
                                                        WhatIsThisButton { knowledge_id: "git_worktree".to_string() }
                                                        if wt.is_merged {
                                                            span { class: "wm-badge wm-badge-safe", "{lang.t(\"Merged\", \"ادغام‌شده\")}" }
                                                        }
                                                        if !wt.is_clean {
                                                            span { class: "wm-badge wm-badge-hazard", "{lang.t(\"Dirty\", \"تغییرات ذخیره‌نشده\")}" }
                                                        }
                                                        if wt.pr_state != "none" {
                                                            span { class: "wm-badge wm-badge-neutral {pr_cls}", "PR: {wt.pr_state}" }
                                                        }
                                                    }
                                                    div { class: "wm-xs wm-mono wm-truncate ltr-block", "{wt.worktree_path}" }
                                                }
                                                span { class: "wm-bytes-col", "{format_bytes(wt.size_bytes)}" }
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
                    },
                    _ => rsx! {
                        div { class: "wm-stack",
                            div { class: "wm-card-pad wm-stack",
                                div { class: "wm-between wm-wrap",
                                    div {
                                        div { class: "wm-row-sm",
                                            h2 { class: "wm-h2", "Docker ({format_bytes(rep.docker.total_reclaimable_bytes)})" }
                                            WhatIsThisButton { knowledge_id: "docker_build_cache".to_string() }
                                        }
                                        div { class: "wm-xs",
                                            "{lang.t(\"Volumes are NEVER touched automatically to protect databases.\", \"Volumeهای Docker برای محافظت از دیتابیس‌ها هرگز خودکار حذف نمی‌شوند.\")}"
                                        }
                                    }
                                    if rep.docker.available {
                                        div { class: "wm-row-sm wm-wrap",
                                            if rep.docker.build_cache_reclaimable_bytes > 0 {
                                                {
                                                    let bq = ctx.is_queued("docker://builder-cache");
                                                    let b_sz = rep.docker.build_cache_reclaimable_bytes;
                                                    rsx! {
                                                        button {
                                                            class: if bq { "wm-btn wm-btn-primary wm-btn-sm" } else { "wm-btn wm-btn-sm" },
                                                            onclick: move |_| {
                                                                ctx.toggle_queue_item(CleanupQueueItem {
                                                                    id: "docker_builder_prune".to_string(),
                                                                    path: "docker://builder-cache".to_string(),
                                                                    label: "Docker Build Cache".to_string(),
                                                                    size_bytes: b_sz,
                                                                    category: "docker".to_string(),
                                                                    verdict: SafetyVerdict::Safe,
                                                                    knowledge_id: Some("docker_build_cache".to_string()),
                                                                    deletion_mode: DeletionMode::NativeCommand,
                                                                    native_command: Some("docker_builder_prune".to_string()),
                                                                    is_dir: false,
                                                                    source_tab: "dev_ai".to_string(),
                                                                    row_note_en: Some("Runs docker builder prune -f".to_string()),
                                                                    row_note_fa: Some("اجرای docker builder prune -f".to_string()),
                                                                });
                                                            },
                                                            if bq {
                                                                {lang.t("Queued Build Cache ✓", "در سبد: کش بیلد ✓")}
                                                            } else {
                                                                {format!("{} ({})", lang.t("Queue Build Cache", "پاک‌سازی کش بیلد"), format_bytes(b_sz))}
                                                            }
                                                        }
                                                    }
                                                }
                                            }
                                            if rep.docker.images_reclaimable_bytes > 0 {
                                                {
                                                    let iq = ctx.is_queued("docker://dangling-images");
                                                    let i_sz = rep.docker.images_reclaimable_bytes;
                                                    rsx! {
                                                        button {
                                                            class: if iq { "wm-btn wm-btn-primary wm-btn-sm" } else { "wm-btn wm-btn-sm" },
                                                            onclick: move |_| {
                                                                ctx.toggle_queue_item(CleanupQueueItem {
                                                                    id: "docker_image_prune".to_string(),
                                                                    path: "docker://dangling-images".to_string(),
                                                                    label: "Docker Dangling Images".to_string(),
                                                                    size_bytes: i_sz,
                                                                    category: "docker".to_string(),
                                                                    verdict: SafetyVerdict::Safe,
                                                                    knowledge_id: Some("docker_build_cache".to_string()),
                                                                    deletion_mode: DeletionMode::NativeCommand,
                                                                    native_command: Some("docker_image_prune".to_string()),
                                                                    is_dir: false,
                                                                    source_tab: "dev_ai".to_string(),
                                                                    row_note_en: Some("Runs docker image prune -f".to_string()),
                                                                    row_note_fa: Some("اجرای docker image prune -f".to_string()),
                                                                });
                                                            },
                                                            if iq {
                                                                {lang.t("Queued Images ✓", "در سبد: ایمیج‌ها ✓")}
                                                            } else {
                                                                {format!("{} ({})", lang.t("Queue Dangling Images", "پاک‌سازی ایمیج‌ها"), format_bytes(i_sz))}
                                                            }
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                                div { class: "wm-small", "{lang.t(&rep.docker.note_en, &rep.docker.note_fa)}" }
                            }

                            div { class: "wm-card-pad wm-stack",
                                div { class: "wm-between",
                                    div {
                                        h2 { class: "wm-h2", "{lang.t(\"WSL2 & Docker Virtual Disks (ext4.vhdx / docker_data.vhdx)\", \"دیسک‌های مجازی WSL2 و Docker (ext4.vhdx / docker_data.vhdx)\")}" }
                                        div { class: "wm-xs",
                                            "{lang.t(\"Compacted natively via Win32 VirtDisk API with On-Demand UAC — zero PowerShell, works on Windows Home & Pro!\", \"فشرده‌سازی کاملاً بومی با Win32 VirtDisk API و تایید UAC لحظه‌ای — بدون PowerShell و سازگار با ویندوز Home و Pro!\")}"
                                        }
                                    }
                                    span { class: "wm-stat-value", "{format_bytes(wsl_bytes)}" }
                                }

                                if rep.wsl_disks.is_empty() {
                                    div { class: "wm-small", "{lang.t(\"No WSL2 ext4.vhdx disks found.\", \"دیسک WSL2 یافت نشد.\")}" }
                                } else {
                                    div { class: "wm-list",
                                        for w in rep.wsl_disks.iter() {
                                            {
                                                let vp = w.vhdx_path.clone();
                                                let is_c = compacting_vhdx().as_deref() == Some(vp.as_str());
                                                rsx! {
                                                    div { key: "{w.vhdx_path.to_lowercase()}", class: "wm-list-row", style: "padding-inline: 0;",
                                                        div { class: "wm-grow wm-stack-sm", style: "gap: 2px;",
                                                            div { class: "wm-row-sm",
                                                                span { style: "font-weight: 600;", "{w.name}" }
                                                                if w.is_running {
                                                                    span { class: "wm-badge wm-badge-quit", "{lang.t(\"Running\", \"در حال اجرا\")}" }
                                                                }
                                                            }
                                                            div { class: "wm-xs wm-mono wm-truncate ltr-block", "{w.vhdx_path}" }
                                                        }
                                                        span { class: "wm-bytes-col", "{format_bytes(w.size_bytes)}" }
                                                        button {
                                                            class: "wm-btn wm-btn-xs",
                                                            disabled: is_c,
                                                            onclick: move |_| {
                                                                let target = vp.clone();
                                                                compacting_vhdx.set(Some(target.clone()));
                                                                spawn(async move {
                                                                    match crate::v2_commands::compact_wsl_vhdx_cmd(target).await {
                                                                        Ok((_, saved, _)) => {
                                                                            ctx.push_toast("success", format!("{} {}", lang.t("WSL2 VHDX compacted — reclaimed", "دیسک WSL2 فشرده شد — آزادسازی"), format_bytes(saved)));
                                                                            run_scan();
                                                                        }
                                                                        Err(e) => ctx.push_toast("error", e),
                                                                    }
                                                                    compacting_vhdx.set(None);
                                                                });
                                                            },
                                                            "{lang.t(\"Compact VHDX\", \"فشرده‌سازی VHDX\")}"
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
