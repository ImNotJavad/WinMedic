use crate::models::{
    AffectedItem, DiagnosticIssue, FixActionKind, IssueCategory, RiskLevel, ScanProfileEntry,
    Severity,
};
use crate::utils::debug_log::DebugHub;
use crate::utils::fs_utils::{is_reparse_point, scan_directory_safe};
use chrono::Utc;
use rayon::prelude::*;
use std::path::{Path, PathBuf};
use std::time::Instant;

struct DevCacheSpec {
    id: &'static str,
    title_en: &'static str,
    title_fa: &'static str,
    summary_en: &'static str,
    summary_fa: &'static str,
    explanation_en: &'static str,
    explanation_fa: &'static str,
    risk_level: RiskLevel,
    paths: Vec<PathBuf>,
}

fn build_dev_cache_issue(spec: DevCacheSpec) -> Option<DiagnosticIssue> {
    let t = Instant::now();
    let mut total_bytes = 0u64;
    let mut total_files = 0usize;
    let mut valid_paths: Vec<String> = Vec::new();
    let mut affected: Vec<AffectedItem> = Vec::new();

    for (idx, p) in spec.paths.into_iter().enumerate() {
        if !p.exists() || !p.is_dir() || is_reparse_point(&p) {
            continue;
        }
        let st = scan_directory_safe(&p, None, 3);
        if st.file_count == 0 && st.total_bytes == 0 {
            continue;
        }
        let p_str = p.to_string_lossy().to_string();
        total_bytes = total_bytes.saturating_add(st.total_bytes);
        total_files += st.file_count;
        valid_paths.push(p_str.clone());

        let label = p
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| p_str.clone());

        affected.push(AffectedItem {
            id: format!("{}_{idx}", spec.id),
            label,
            path_or_key: p_str,
            detail: format!("{} cached file(s)", st.file_count),
            size_bytes: Some(st.total_bytes),
            selectable: false,
            registry_target: None,
            confidence: None,
            last_modified: None,
            can_open_explorer: true,
            locking_processes: vec![],
            scheduled_reboot: false,
        });
    }

    DebugHub::global().record_profile(ScanProfileEntry {
        scanner: "dev_caches".to_string(),
        step: spec.id.to_string(),
        duration_ms: t.elapsed().as_millis() as u64,
        items_found: total_files,
        thread_name: std::thread::current()
            .name()
            .unwrap_or("dev_caches")
            .to_string(),
        timestamp: Utc::now().to_rfc3339(),
    });

    if valid_paths.is_empty() || total_files == 0 {
        return None;
    }

    let sev = if total_bytes >= 500 * 1024 * 1024 {
        Severity::Warning
    } else {
        Severity::Info
    };

    Some(DiagnosticIssue {
        id: spec.id.to_string(),
        category: IssueCategory::DevCaches,
        severity: sev,
        risk_level: spec.risk_level,
        requires_admin: false,
        auto_fixable: true,
        title_en: spec.title_en.to_string(),
        title_fa: spec.title_fa.to_string(),
        summary_en: spec.summary_en.to_string(),
        summary_fa: spec.summary_fa.to_string(),
        explanation_en: spec.explanation_en.to_string(),
        explanation_fa: spec.explanation_fa.to_string(),
        fix_preview_en: format!(
            "Safely clear cache contents inside {} developer cache directory(ies). Config files, installed binaries, and source code are untouched.",
            valid_paths.len()
        ),
        fix_preview_fa: format!(
            "پاکسازی ایمن محتویات کش در {} مسیر توسعه. فایل‌های تنظیمات، ابزارهای نصب‌شده و سورس‌کدها دست‌نخورده باقی می‌مانند.",
            valid_paths.len()
        ),
        command_preview: Some(valid_paths.join(" ; ")),
        reclaimable_bytes: total_bytes,
        item_count: total_files,
        affected_items: affected,
        fix_action: FixActionKind::CleanPaths {
            target_id: spec.id.to_string(),
            paths: valid_paths,
            clean_contents_only: true,
        },
        status: "detected".to_string(),
        ignore_signature: None,
    })
}

pub fn scan_dev_caches() -> Vec<DiagnosticIssue> {
    let home = std::env::var("USERPROFILE").map(PathBuf::from).unwrap_or_default();
    let local = std::env::var("LOCALAPPDATA").map(PathBuf::from).unwrap_or_default();
    let appdata = std::env::var("APPDATA").map(PathBuf::from).unwrap_or_default();
    scan_dev_caches_with_roots(&home, &local, &appdata)
}

pub fn scan_dev_caches_with_roots(
    home: &Path,
    local_appdata: &Path,
    appdata: &Path,
) -> Vec<DiagnosticIssue> {
    let mut specs: Vec<DevCacheSpec> = Vec::new();

    // 1. npm cache
    let mut npm_paths = Vec::new();
    if !local_appdata.as_os_str().is_empty() {
        npm_paths.push(local_appdata.join("npm-cache"));
    }
    if !appdata.as_os_str().is_empty() {
        npm_paths.push(appdata.join("npm-cache"));
    }
    specs.push(DevCacheSpec {
        id: "dev_npm_cache",
        title_en: "npm Package Download Cache",
        title_fa: "کش دانلود بسته‌های npm",
        summary_en: "Cached tarballs and metadata stored by Node.js npm CLI.",
        summary_fa: "فایل‌های کش‌شده و متادیتای دانلود بسته‌های Node.js توسط npm.",
        explanation_en: "Cleaning npm-cache only removes cached package archives; your project node_modules and .npmrc configuration are never touched.",
        explanation_fa: "پاکسازی npm-cache فقط فایل‌های آرشیو کش‌شده را حذف می‌کند و به پروژه‌ها، node_modules یا فایل .npmrc آسیبی نمی‌زند.",
        risk_level: RiskLevel::Safe,
        paths: npm_paths,
    });

    // 2. Cargo caches (NEVER .cargo/bin or .cargo/config.toml)
    if !home.as_os_str().is_empty() {
        specs.push(DevCacheSpec {
            id: "dev_cargo_cache",
            title_en: "Rust Cargo Registry & Git Cache",
            title_fa: "کش مخزن و گیت Cargo (زبان Rust)",
            summary_en: "Downloaded crate archives (.crate), unpacked source cache, and git db mirrors in .cargo.",
            summary_fa: "فایل‌های فشرده .crate و سورس‌های کش‌شده در پوشه .cargo (بدون تغییر در ابزارهای .cargo\\bin).",
            explanation_en: "Only .cargo\\registry\\cache, .cargo\\registry\\src, and .cargo\\git\\db are cleaned. Installed binaries in .cargo\\bin and config.toml are strictly preserved.",
            explanation_fa: "فقط مسیرهای کش رجیستری و گیت پاکسازی می‌شوند و ابزارهای نصب‌شده در .cargo\\bin و تنظیمات config.toml کاملاً محفوظ می‌مانند.",
            risk_level: RiskLevel::Safe,
            paths: vec![
                home.join(r".cargo\registry\cache"),
                home.join(r".cargo\registry\src"),
                home.join(r".cargo\git\db"),
            ],
        });
    }

    // 3a. NuGet HTTP & Plugins cache (Safe)
    if !local_appdata.as_os_str().is_empty() {
        specs.push(DevCacheSpec {
            id: "dev_nuget_http_cache",
            title_en: "NuGet HTTP & Plugins Cache",
            title_fa: "کش HTTP و پلاگین‌های NuGet",
            summary_en: "Temporary NuGet v3 HTTP responses and plugin caches in AppData\\Local\\NuGet.",
            summary_fa: "کش موقت درخواست‌های HTTP و پلاگین‌های NuGet در AppData\\Local\\NuGet.",
            explanation_en: "Clearing v3-cache and plugins-cache is completely safe; NuGet refreshes package feeds automatically on next restore.",
            explanation_fa: "پاکسازی v3-cache و plugins-cache کاملاً ایمن است و در اولین restore بعدی به‌طور خودکار بازسازی می‌شود.",
            risk_level: RiskLevel::Safe,
            paths: vec![
                local_appdata.join(r"NuGet\v3-cache"),
                local_appdata.join(r"NuGet\plugins-cache"),
            ],
        });
    }

    // 3b. NuGet Global Packages (Moderate — needed for offline restore)
    if !home.as_os_str().is_empty() {
        specs.push(DevCacheSpec {
            id: "dev_nuget_global_packages",
            title_en: "NuGet Global Packages Store (.nuget\\packages)",
            title_fa: "مخزن سراسری بسته‌های NuGet (.nuget\\packages)",
            summary_en: "Extracted .NET NuGet package store used by Visual Studio & dotnet builds.",
            summary_fa: "بسته‌های دانلود و استخراج‌شده NuGet که پروژه‌های .NET از آن استفاده می‌کنند.",
            explanation_en: "Marked Moderate risk because clearing global packages requires an internet connection for `dotnet restore` to re-download packages on next build.",
            explanation_fa: "با ریسک متوسط علامت‌گذاری شده زیرا پس از پاکسازی، پروژه‌های .NET برای بیلد بعدی نیاز به دانلود مجدد بسته‌ها دارند.",
            risk_level: RiskLevel::Moderate,
            paths: vec![home.join(r".nuget\packages")],
        });
    }

    // 4. Gradle caches
    if !home.as_os_str().is_empty() {
        specs.push(DevCacheSpec {
            id: "dev_gradle_cache",
            title_en: "Gradle Build & Daemon Cache",
            title_fa: "کش بیلد و Daemon ابزار Gradle",
            summary_en: "Downloaded JAR/AAR dependencies and daemon logs under .gradle\\caches and .gradle\\daemon.",
            summary_fa: "وابستگی‌های دانلودشده و لاگ‌های پس‌زمینه Gradle در مسیر .gradle\\caches و daemon.",
            explanation_en: "Gradle re-downloads dependencies on demand. Your gradle.properties and source projects are never touched.",
            explanation_fa: "ابزار Gradle در صورت نیاز وابستگی‌ها را دوباره دانلود می‌کند و فایل‌های پروژه و تنظیمات شما دست‌نخورده می‌مانند.",
            risk_level: RiskLevel::Safe,
            paths: vec![home.join(r".gradle\caches"), home.join(r".gradle\daemon")],
        });
    }

    // 5. pip cache
    if !local_appdata.as_os_str().is_empty() {
        specs.push(DevCacheSpec {
            id: "dev_pip_cache",
            title_en: "Python pip Wheel & HTTP Cache",
            title_fa: "کش دانلود بسته‌های Python (pip)",
            summary_en: "Cached Python wheels (.whl) and HTTP index metadata in AppData\\Local\\pip\\Cache.",
            summary_fa: "فایل‌های کش‌شده wheel و متادیتای pip در مسیر AppData\\Local\\pip\\Cache.",
            explanation_en: "Clearing pip's download cache does not affect any installed Python packages or virtual environments.",
            explanation_fa: "پاکسازی کش pip هیچ تغییری در پکیج‌های نصب‌شده یا محیط‌های مجازی (venv) ایجاد نمی‌کند.",
            risk_level: RiskLevel::Safe,
            paths: vec![local_appdata.join(r"pip\Cache")],
        });
    }

    // 6. VS Code caches (NEVER User/settings.json or extensions/)
    if !appdata.as_os_str().is_empty() {
        specs.push(DevCacheSpec {
            id: "dev_vscode_cache",
            title_en: "VS Code Cache, GPUCache & Logs",
            title_fa: "کش، GPUCache و لاگ‌های VS Code",
            summary_en: "Electron cache, VSIX download cache, Crashpad dumps, and old logs in AppData\\Roaming\\Code.",
            summary_fa: "کش رابط کاربری، کش افزونه‌های دانلودشده، دامپ‌های Crashpad و لاگ‌های قدیمی VS Code.",
            explanation_en: "Strictly excludes User\\settings.json, keybindings, snippets, and installed extensions. Only transient cache and log folders are cleaned.",
            explanation_fa: "تنظیمات کاربری (User\\settings.json) و افزونه‌های نصب‌شده به‌هیچ‌وجه لمس نمی‌شوند و فقط پوشه‌های کش و لاگ پاکسازی می‌شوند.",
            risk_level: RiskLevel::Safe,
            paths: vec![
                appdata.join(r"Code\Cache"),
                appdata.join(r"Code\CachedData"),
                appdata.join(r"Code\CachedExtensionVSIXs"),
                appdata.join(r"Code\GPUCache"),
                appdata.join(r"Code\Crashpad"),
                appdata.join(r"Code\logs"),
            ],
        });
    }

    specs
        .into_par_iter()
        .filter_map(build_dev_cache_issue)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use uuid::Uuid;

    struct TestTempDir(PathBuf);
    impl TestTempDir {
        fn new(prefix: &str) -> Self {
            let dir = std::env::temp_dir().join(format!("{prefix}_{}", Uuid::new_v4()));
            fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }
    }
    impl Drop for TestTempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn test_dev_cache_discovery_and_strict_exclusions() {
        let tmp = TestTempDir::new("winmedic_devcache");
        let home = tmp.0.join("home");
        let local = tmp.0.join("local");
        let roaming = tmp.0.join("roaming");

        // Create cache fixtures
        fs::create_dir_all(home.join(r".cargo\registry\cache")).unwrap();
        fs::write(home.join(r".cargo\registry\cache\serde.crate"), vec![1u8; 500]).unwrap();
        fs::create_dir_all(home.join(r".cargo\bin")).unwrap();
        fs::write(home.join(r".cargo\bin\cargo.exe"), vec![2u8; 500]).unwrap();

        fs::create_dir_all(local.join(r"pip\Cache")).unwrap();
        fs::write(local.join(r"pip\Cache\wheel.whl"), vec![3u8; 400]).unwrap();

        fs::create_dir_all(roaming.join(r"Code\Cache")).unwrap();
        fs::write(roaming.join(r"Code\Cache\index"), vec![4u8; 300]).unwrap();
        fs::create_dir_all(roaming.join(r"Code\User")).unwrap();
        fs::write(roaming.join(r"Code\User\settings.json"), b"{}").unwrap();

        fs::create_dir_all(home.join(r".nuget\packages")).unwrap();
        fs::write(home.join(r".nuget\packages\pkg.nupkg"), vec![5u8; 600]).unwrap();

        let issues = scan_dev_caches_with_roots(&home, &local, &roaming);
        assert!(issues.iter().all(|i| i.category == IssueCategory::DevCaches));
        assert!(issues.iter().any(|i| i.id == "dev_cargo_cache" && i.risk_level == RiskLevel::Safe));
        assert!(issues.iter().any(|i| i.id == "dev_pip_cache"));
        assert!(issues.iter().any(|i| i.id == "dev_vscode_cache"));
        assert!(issues.iter().any(|i| i.id == "dev_nuget_global_packages" && i.risk_level == RiskLevel::Moderate));

        // Ensure .cargo/bin and Code/User/settings.json are NEVER included in any FixAction paths
        for iss in &issues {
            if let FixActionKind::CleanPaths { paths, .. } = &iss.fix_action {
                for p in paths {
                    let low = p.to_lowercase();
                    assert!(!low.ends_with(r"\.cargo\bin"));
                    assert!(!low.contains(r"\code\user"));
                }
            }
        }
    }
}
