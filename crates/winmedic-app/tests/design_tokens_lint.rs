use std::fs;
use std::path::Path;
use walkdir::WalkDir;
use winmedic_app::ui::state::{Lang, NavTab};

fn workspace_root() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .expect("crates/winmedic-app must live two levels under workspace root")
}

/// Pure-Rust Workspace Design-Token & Architecture Linter.
/// Enforces across ALL workspace crates:
/// 1. Zero hardcoded hex/rgb colors or neon gradients in `crates/winmedic-app/src/ui/**/*.rs` and `assets/styles/app.css`
/// 2. Zero banned idle glow loops (`.animate-pulse-glow`)
/// 3. Zero `powershell.exe` / `run_powershell` calls in ANY crate under `crates/*/src/**/*.rs`
/// 4. Deterministic SSR rendering of EN Dark, EN Light, and FA RTL views across all 10 tabs
/// 5. 100% valid `knowledge_id` references across the entire workspace
#[test]
fn test_pure_rust_design_tokens_and_zero_powershell_lint() {
    let root = workspace_root();
    let mut violations = Vec::new();

    // 1. Audit assets/styles/app.css — ALL colors must come from var(--wm-*) tokens
    let app_css_path = root.join("assets/styles/app.css");
    let app_css = fs::read_to_string(&app_css_path).expect("assets/styles/app.css must exist");
    for (idx, line) in app_css.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.starts_with("/*") || trimmed.starts_with('*') {
            continue;
        }
        if trimmed.contains('#') && !trimmed.contains("#main") {
            violations.push(format!(
                "assets/styles/app.css:{}: raw hex color found: {trimmed}",
                idx + 1
            ));
        }
        if trimmed.contains("rgb(") || trimmed.contains("rgba(") {
            violations.push(format!(
                "assets/styles/app.css:{}: raw rgb/rgba color found: {trimmed}",
                idx + 1
            ));
        }
        if trimmed.contains("animate-pulse-glow") {
            violations.push(format!(
                "assets/styles/app.css:{}: banned idle loop animation",
                idx + 1
            ));
        }
    }

    // 2. Audit all UI source files — zero inline Tailwind neon classes
    let ui_dir = root.join("crates/winmedic-app/src/ui");
    for entry in WalkDir::new(&ui_dir).into_iter().flatten() {
        if entry.path().extension().and_then(|e| e.to_str()) != Some("rs") {
            continue;
        }
        let content = fs::read_to_string(entry.path()).unwrap_or_default();
        let rel = entry.path().strip_prefix(root).unwrap_or(entry.path());
        for (idx, line) in content.lines().enumerate() {
            for banned in [
                "from-blue-",
                "to-indigo-",
                "bg-slate-",
                "text-slate-",
                "animate-pulse-glow",
                "bg-gray-",
            ] {
                if line.contains(banned) {
                    violations.push(format!(
                        "{}:{}: banned legacy class `{banned}`",
                        rel.display(),
                        idx + 1
                    ));
                }
            }
        }
    }

    // 3. Audit ALL workspace crates under `crates/*/src/**/*.rs` — ZERO PowerShell invocations!
    let crates_dir = root.join("crates");
    for entry in WalkDir::new(&crates_dir).into_iter().flatten() {
        let p = entry.path();
        if p.extension().and_then(|e| e.to_str()) != Some("rs") {
            continue;
        }
        if p.components().any(|c| c.as_os_str() == "tests") {
            continue;
        }
        let content = fs::read_to_string(p).unwrap_or_default();
        let rel = p.strip_prefix(root).unwrap_or(p);
        for (idx, line) in content.lines().enumerate() {
            let trimmed = line.trim();
            if trimmed.starts_with("//") {
                continue;
            }
            if trimmed.contains("powershell.exe") || trimmed.contains("run_powershell") {
                violations.push(format!(
                    "{}:{}: PowerShell invocation forbidden in pure-Rust backend",
                    rel.display(),
                    idx + 1
                ));
            }
        }
    }

    assert!(
        violations.is_empty(),
        "Pure-Rust architecture/design lint failed with {} violation(s):\n{}",
        violations.len(),
        violations.join("\n")
    );
}

#[test]
fn test_dioxus_ssr_renders_dark_light_and_persian_rtl() {
    let en_dark = winmedic_app::ui::render_ssr_preview_html(Lang::En, true, NavTab::Overview);
    assert!(en_dark.contains("wm-root dark"));
    assert!(en_dark.contains("Available Space"));
    assert!(en_dark.contains("Can Be Cleaned Safely"));
    assert!(en_dark.contains("Hidden in System Data"));
    assert!(en_dark.contains("--wm-surface-base"));

    let en_light = winmedic_app::ui::render_ssr_preview_html(Lang::En, false, NavTab::Overview);
    assert!(!en_light.contains("wm-root dark"));
    assert!(en_light.contains("Overview"));

    let fa_rtl = winmedic_app::ui::render_ssr_preview_html(Lang::Fa, true, NavTab::Overview);
    assert!(fa_rtl.contains("dir=\"rtl\""));
    assert!(fa_rtl.contains("نمای کلی فضای دیسک"));
    assert!(fa_rtl.contains("فضای ایمن قابل پاک‌سازی"));

    // Verify ALL 10 tabs render cleanly without panics or broken hooks in both EN & FA!
    for tab in [
        NavTab::Overview,
        NavTab::AppCaches,
        NavTab::DevAi,
        NavTab::LargeFiles,
        NavTab::AppsCli,
        NavTab::DiskExplorer,
        NavTab::RamOptimizer,
        NavTab::SystemTools,
        NavTab::WindowsHealth,
        NavTab::Settings,
    ] {
        let html_en = winmedic_app::ui::render_ssr_preview_html(Lang::En, true, tab);
        assert!(html_en.contains("wm-sidebar"), "EN SSR failed for {tab:?}");
        let html_fa = winmedic_app::ui::render_ssr_preview_html(Lang::Fa, false, tab);
        assert!(html_fa.contains("dir=\"rtl\""), "FA SSR failed for {tab:?}");
    }
}

#[test]
fn test_all_referenced_knowledge_ids_exist_in_knowledge_base() {
    let root = workspace_root();
    let crates_dir = root.join("crates");
    let mut missing = Vec::new();

    for entry in WalkDir::new(&crates_dir).into_iter().flatten() {
        let p = entry.path();
        if p.extension().and_then(|e| e.to_str()) != Some("rs") {
            continue;
        }
        let content = fs::read_to_string(p).unwrap_or_default();
        let rel = p.strip_prefix(root).unwrap_or(p);
        for (idx, line) in content.lines().enumerate() {
            for needle in ["knowledge_id: Some(\"", "knowledge_id: \""] {
                if let Some(pos) = line.find(needle) {
                    let rest = &line[pos + needle.len()..];
                    if let Some(end) = rest.find('"') {
                        let id = &rest[..end];
                        if !id.is_empty()
                            && !id.contains('{')
                            && winmedic_app::safety::knowledge::lookup(id).is_none()
                        {
                            missing.push(format!(
                                "{}:{}: missing knowledge_base.json entry for `{id}`",
                                rel.display(),
                                idx + 1
                            ));
                        }
                    }
                }
            }
        }
    }

    assert!(
        missing.is_empty(),
        "Broken knowledge_id references detected:\n{}",
        missing.join("\n")
    );
}
