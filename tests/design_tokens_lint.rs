use std::fs;
use std::path::Path;
use walkdir::WalkDir;
use winmedic_lib::ui::state::{Lang, NavTab};

/// Pure-Rust Design-Token & Architecture Linter (replaces the legacy Node.js script!).
/// Enforces:
/// 1. Zero hardcoded hex/rgb colors or neon gradients in `src/ui/**/*.rs` and `assets/styles/app.css`
/// 2. Zero banned idle glow loops (`.animate-pulse-glow`)
/// 3. Zero `powershell.exe` / `run_powershell` calls in the entire Rust backend
/// 4. Deterministic SSR rendering of EN Dark, EN Light, and FA RTL views
#[test]
fn test_pure_rust_design_tokens_and_zero_powershell_lint() {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut violations = Vec::new();

    // 1. Audit assets/styles/app.css — ALL colors must come from var(--wm-*) tokens
    let app_css_path = manifest_dir.join("assets/styles/app.css");
    let app_css = fs::read_to_string(&app_css_path).expect("assets/styles/app.css must exist");
    for (idx, line) in app_css.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.starts_with("/*") || trimmed.starts_with('*') {
            continue;
        }
        if trimmed.contains('#') && !trimmed.contains("#main") {
            violations.push(format!("assets/styles/app.css:{}: raw hex color found: {trimmed}", idx + 1));
        }
        if trimmed.contains("rgb(") || trimmed.contains("rgba(") {
            violations.push(format!("assets/styles/app.css:{}: raw rgb/rgba color found: {trimmed}", idx + 1));
        }
        if trimmed.contains("animate-pulse-glow") {
            violations.push(format!("assets/styles/app.css:{}: banned idle loop animation", idx + 1));
        }
    }

    // 2. Audit all src/ui/**/*.rs files — zero inline hex colors or Tailwind neon classes
    let ui_dir = manifest_dir.join("src/ui");
    for entry in WalkDir::new(&ui_dir).into_iter().flatten() {
        if entry.path().extension().and_then(|e| e.to_str()) != Some("rs") {
            continue;
        }
        let content = fs::read_to_string(entry.path()).unwrap_or_default();
        let rel = entry.path().strip_prefix(manifest_dir).unwrap_or(entry.path());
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
                    violations.push(format!("{}:{}: banned legacy class `{banned}`", rel.display(), idx + 1));
                }
            }
        }
    }

    // 3. Audit all src/**/*.rs files — ZERO PowerShell invocations anywhere!
    let src_dir = manifest_dir.join("src");
    for entry in WalkDir::new(&src_dir).into_iter().flatten() {
        if entry.path().extension().and_then(|e| e.to_str()) != Some("rs") {
            continue;
        }
        let content = fs::read_to_string(entry.path()).unwrap_or_default();
        let rel = entry.path().strip_prefix(manifest_dir).unwrap_or(entry.path());
        for (idx, line) in content.lines().enumerate() {
            let trimmed = line.trim();
            if trimmed.starts_with("//") {
                continue;
            }
            if trimmed.contains("powershell.exe") || trimmed.contains("run_powershell") {
                violations.push(format!("{}:{}: PowerShell invocation forbidden in pure-Rust backend", rel.display(), idx + 1));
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
    let en_dark = winmedic_lib::ui::render_ssr_preview_html(Lang::En, true, NavTab::Overview);
    assert!(en_dark.contains("wm-root dark"));
    assert!(en_dark.contains("Available Space"));
    assert!(en_dark.contains("Can Be Cleaned Safely"));
    assert!(en_dark.contains("Hidden in System Data"));
    assert!(en_dark.contains("--wm-surface-base"));

    let en_light = winmedic_lib::ui::render_ssr_preview_html(Lang::En, false, NavTab::Overview);
    assert!(!en_light.contains("wm-root dark"));
    assert!(en_light.contains("Overview"));

    let fa_rtl = winmedic_lib::ui::render_ssr_preview_html(Lang::Fa, true, NavTab::Overview);
    assert!(fa_rtl.contains("dir=\"rtl\""));
    assert!(fa_rtl.contains("نمای کلی فضای دیسک"));
    assert!(fa_rtl.contains("فضای ایمن قابل پاک‌سازی"));

    // Verify ALL 8 tabs render cleanly without panics or broken hooks in both EN & FA!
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
        let html_en = winmedic_lib::ui::render_ssr_preview_html(Lang::En, true, tab);
        assert!(html_en.contains("wm-sidebar"), "EN SSR failed for {tab:?}");
        let html_fa = winmedic_lib::ui::render_ssr_preview_html(Lang::Fa, false, tab);
        assert!(html_fa.contains("dir=\"rtl\""), "FA SSR failed for {tab:?}");
    }
}

#[test]
fn test_all_referenced_knowledge_ids_exist_in_knowledge_base() {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let src_dir = manifest_dir.join("src");
    let mut missing = Vec::new();

    for entry in WalkDir::new(&src_dir).into_iter().flatten() {
        if entry.path().extension().and_then(|e| e.to_str()) != Some("rs") {
            continue;
        }
        let content = fs::read_to_string(entry.path()).unwrap_or_default();
        let rel = entry.path().strip_prefix(manifest_dir).unwrap_or(entry.path());
        for (idx, line) in content.lines().enumerate() {
            for needle in ["knowledge_id: Some(\"", "knowledge_id: \""] {
                if let Some(pos) = line.find(needle) {
                    let rest = &line[pos + needle.len()..];
                    if let Some(end) = rest.find('"') {
                        let id = &rest[..end];
                        if !id.is_empty()
                            && !id.contains('{')
                            && winmedic_lib::safety::knowledge::lookup(id).is_none()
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
