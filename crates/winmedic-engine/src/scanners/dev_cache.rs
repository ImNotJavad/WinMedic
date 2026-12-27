use crate::models::{
    AffectedItem, DiagnosticIssue, FixActionKind, IssueCategory, RiskLevel, ScanProfileEntry,
    Severity,
};
use crate::safety::process_control::{snapshot_process_tree, ProcNode};
use crate::utils::debug_log::DebugHub;
use crate::utils::fs_utils::{is_reparse_point, scan_directory_safe};
use chrono::Utc;
use rayon::prelude::*;
use std::collections::HashMap;
use std::fs;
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
    owning_procs: &'static [&'static str],
    paths: Vec<PathBuf>,
}

/// Collects ONLY rebuildable IDE cache/index/log subdirectories under `%LOCALAPPDATA%\JetBrains\<Product>`,
/// strictly excluding `Toolbox` (where JetBrains Toolbox installs IDE binaries and `.settings.json`!).
fn collect_jetbrains_cache_dirs(local_appdata: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let jb_root = local_appdata.join("JetBrains");
    if !jb_root.exists() || !jb_root.is_dir() || is_reparse_point(&jb_root) {
        return out;
    }
    let Ok(rd) = fs::read_dir(&jb_root) else {
        return out;
    };
    for ent in rd.flatten() {
        let p = ent.path();
        if !p.is_dir() || is_reparse_point(&p) {
            continue;
        }
        let name_low = ent.file_name().to_string_lossy().to_lowercase();
        // NEVER touch JetBrains Toolbox (installed IDEs, runtimes, settings) or consent/privacy state
        if name_low == "toolbox"
            || name_low.starts_with("toolbox")
            || name_low == "consentoptions"
            || name_low == "privacypolicy"
            || name_low == "bl"
        {
            continue;
        }
        for sub in ["caches", "index", "log"] {
            let cand = p.join(sub);
            if cand.exists() && cand.is_dir() && !is_reparse_point(&cand) {
                out.push(cand);
            }
        }
    }
    out
}

fn find_running_labels(
    owning_procs: &[&str],
    proc_tree: &HashMap<u32, ProcNode>,
) -> Vec<String> {
    if owning_procs.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::new();
    for node in proc_tree.values() {
        let exe_low = node.exe_name.to_lowercase();
        if owning_procs
            .iter()
            .any(|target| exe_low == target.to_lowercase())
        {
            let lbl = format!("{} (PID {})", node.exe_name, node.pid);
            if !out.contains(&lbl) {
                out.push(lbl);
            }
            if out.len() >= 8 {
                break;
            }
        }
    }
    out
}

fn build_dev_cache_issue(
    spec: DevCacheSpec,
    proc_tree: &HashMap<u32, ProcNode>,
) -> Option<DiagnosticIssue> {
    let t = Instant::now();
    let mut total_bytes = 0u64;
    let mut total_files = 0usize;
    let mut valid_paths: Vec<String> = Vec::new();
    let mut affected: Vec<AffectedItem> = Vec::new();

    let running_locks = find_running_labels(spec.owning_procs, proc_tree);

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
            selectable: running_locks.is_empty(),
            registry_target: None,
            confidence: None,
            last_modified: None,
            can_open_explorer: true,
            locking_processes: running_locks.clone(),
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

    // If the owning IDE/app is currently running, downgrade from Safe to Moderate so
    // 1-Click Safe Clean NEVER silently deletes locked caches underneath an open IDE!
    let effective_risk = if !running_locks.is_empty() && spec.risk_level == RiskLevel::Safe {
        RiskLevel::Moderate
    } else {
        spec.risk_level
    };
    let (summary_en, summary_fa, fix_preview_en, fix_preview_fa) = if !running_locks.is_empty() {
        (
            format!("{} (Currently running — quit the app before cleaning.)", spec.summary_en),
            format!("{} (برنامه هم‌اکنون باز است — پیش از پاکسازی آن را ببندید.)", spec.summary_fa),
            format!(
                "Close running process(es) ({}) first, then clear cache contents inside {} directory(ies).",
                running_locks.join(", "),
                valid_paths.len()
            ),
            format!(
                "ابتدا برنامه در حال اجرا ({}) را ببندید و سپس محتویات کش در {} مسیر را پاکسازی کنید.",
                running_locks.join("، "),
                valid_paths.len()
            ),
        )
    } else {
        (
            spec.summary_en.to_string(),
            spec.summary_fa.to_string(),
            format!(
                "Safely clear cache contents inside {} developer cache directory(ies). Config files, installed binaries, and source code are untouched.",
                valid_paths.len()
            ),
            format!(
                "پاکسازی ایمن محتویات کش در {} مسیر توسعه. فایل‌های تنظیمات، ابزارهای نصب‌شده و سورس‌کدها دست‌نخورده باقی می‌مانند.",
                valid_paths.len()
            ),
        )
    };

    Some(DiagnosticIssue {
        id: spec.id.to_string(),
        category: IssueCategory::DevCaches,
        severity: sev,
        risk_level: effective_risk,
        requires_admin: false,
        auto_fixable: true,
        title_en: spec.title_en.to_string(),
        title_fa: spec.title_fa.to_string(),
        summary_en,
        summary_fa,
        explanation_en: spec.explanation_en.to_string(),
        explanation_fa: spec.explanation_fa.to_string(),
        fix_preview_en,
        fix_preview_fa,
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
        owning_procs: &[],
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
            owning_procs: &[],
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
            owning_procs: &[],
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
            owning_procs: &[],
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
            owning_procs: &[],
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
            owning_procs: &[],
            paths: vec![local_appdata.join(r"pip\Cache")],
        });
    }

    // 6. VS Code caches (NEVER User/settings.json or extensions/; detects running code.exe)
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
            owning_procs: &["code.exe", "code - insiders.exe"],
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

    // 7a. pnpm metadata cache (Safe)
    if !local_appdata.as_os_str().is_empty() {
        specs.push(DevCacheSpec {
            id: "dev_pnpm_cache",
            title_en: "pnpm Metadata Cache",
            title_fa: "کش متادیتای pnpm",
            summary_en: "Cached package metadata in AppData\\Local\\pnpm-cache.",
            summary_fa: "متادیتای کش‌شده pnpm در AppData\\Local\\pnpm-cache.",
            explanation_en: "Safe to clean; pnpm refreshes metadata automatically on next install.",
            explanation_fa: "پاکسازی کاملاً ایمن است و در نصب بعدی به‌طور خودکار بازسازی می‌شود.",
            risk_level: RiskLevel::Safe,
            owning_procs: &[],
            paths: vec![local_appdata.join("pnpm-cache")],
        });

        // 7b. pnpm content-addressable hardlink store (Moderate — NEVER auto-wiped by 1-Click Safe Clean!)
        specs.push(DevCacheSpec {
            id: "dev_pnpm_store",
            title_en: "pnpm Global Hardlink Store (pnpm\\store)",
            title_fa: "مخزن اشتراکی Hardlink ابزار pnpm (pnpm\\store)",
            summary_en: "Content-addressable package store hardlinked across pnpm projects (prefer `pnpm store prune`).",
            summary_fa: "مخزن سراسری بسته‌های pnpm؛ برای حذف تنها بسته‌های بلااستفاده اجرای `pnpm store prune` توصیه می‌شود.",
            explanation_en: "Marked Moderate because clearing the entire store forces re-downloads and breaks cross-project hardlink deduplication. Use `pnpm store prune` to remove only unreferenced packages.",
            explanation_fa: "با ریسک متوسط علامت‌گذاری شده زیرا پاکسازی کامل آن نیازمند دانلود مجدد بسته‌ها است؛ دستور `pnpm store prune` تنها بسته‌های بدون استفاده را حذف می‌کند.",
            risk_level: RiskLevel::Moderate,
            owning_procs: &[],
            paths: vec![local_appdata.join(r"pnpm\store")],
        });
    }

    // 8. Yarn cache
    if !local_appdata.as_os_str().is_empty() {
        specs.push(DevCacheSpec {
            id: "dev_yarn_cache",
            title_en: "Yarn Package Cache",
            title_fa: "کش بسته‌های Yarn",
            summary_en: "Cached Yarn archives under AppData\\Local\\Yarn\\Cache.",
            summary_fa: "آرشیوهای کش‌شده Yarn در AppData\\Local\\Yarn\\Cache.",
            explanation_en: "Does not touch project files or .yarnrc configuration.",
            explanation_fa: "به فایل‌های پروژه و تنظیمات .yarnrc آسیبی نمی‌زند.",
            risk_level: RiskLevel::Safe,
            owning_procs: &[],
            paths: vec![local_appdata.join(r"Yarn\Cache")],
        });
    }

    // 9. Bun cache
    if !home.as_os_str().is_empty() {
        specs.push(DevCacheSpec {
            id: "dev_bun_cache",
            title_en: "Bun Package Install Cache",
            title_fa: "کش دانلود بسته‌های Bun",
            summary_en: "Cached npm packages stored in .bun\\install\\cache.",
            summary_fa: "بسته‌های کش‌شده در مسیر .bun\\install\\cache.",
            explanation_en: "Bun runtime binary in .bun\\bin is never touched.",
            explanation_fa: "باینری اجرایی Bun در .bun\\bin کاملاً محفوظ است.",
            risk_level: RiskLevel::Safe,
            owning_procs: &[],
            paths: vec![home.join(r".bun\install\cache")],
        });
    }

    // 10. Python uv & Poetry caches
    if !local_appdata.as_os_str().is_empty() {
        specs.push(DevCacheSpec {
            id: "dev_uv_poetry_cache",
            title_en: "Python uv & Poetry Cache",
            title_fa: "کش ابزارهای uv و Poetry (پایتون)",
            summary_en: "Cached wheels and build artifacts from uv and Poetry.",
            summary_fa: "فایل‌های کش‌شده wheel و بیلدهای موقت uv و Poetry.",
            explanation_en: "Virtual environments and installed CLI tools stay untouched.",
            explanation_fa: "محیط‌های مجازی و ابزارهای نصب‌شده دست‌نخورده می‌مانند.",
            risk_level: RiskLevel::Safe,
            owning_procs: &[],
            paths: vec![
                local_appdata.join(r"uv\cache"),
                local_appdata.join(r"pypoetry\Cache"),
            ],
        });
    }

    // 11. Go build & module cache
    if !local_appdata.as_os_str().is_empty() || !home.as_os_str().is_empty() {
        let mut go_paths = Vec::new();
        if !local_appdata.as_os_str().is_empty() {
            go_paths.push(local_appdata.join("go-build"));
        }
        if !home.as_os_str().is_empty() {
            go_paths.push(home.join(r"go\pkg\mod\cache"));
        }
        specs.push(DevCacheSpec {
            id: "dev_go_cache",
            title_en: "Go Build & Module Cache",
            title_fa: "کش بیلد و ماژول‌های Go",
            summary_en: "Compiled Go build cache and downloaded module zip archives.",
            summary_fa: "کش کامپایل Go و آرشیو ماژول‌های دانلودشده (بدون لمس go\\bin).",
            explanation_en: "Installed binaries in go\\bin are strictly protected.",
            explanation_fa: "فایل‌های اجرایی نصب‌شده در go\\bin کاملاً محافظت می‌شوند.",
            risk_level: RiskLevel::Safe,
            owning_procs: &[],
            paths: go_paths,
        });
    }

    // 12. Maven local repository
    if !home.as_os_str().is_empty() {
        specs.push(DevCacheSpec {
            id: "dev_maven_cache",
            title_en: "Apache Maven Repository Cache (.m2)",
            title_fa: "کش مخزن Apache Maven (.m2)",
            summary_en: "Downloaded JAR/POM dependencies in .m2\\repository.",
            summary_fa: "وابستگی‌های دانلودشده در .m2\\repository (تنظیمات settings.xml محفوظ است).",
            explanation_en: "Maven settings.xml is never touched; dependencies re-download on next build.",
            explanation_fa: "فایل settings.xml دست‌نخورده می‌ماند و وابستگی‌ها در بیلد بعدی مجدداً دانلود می‌شوند.",
            risk_level: RiskLevel::Moderate,
            owning_procs: &[],
            paths: vec![home.join(r".m2\repository")],
        });
    }

    // 13. PHP Composer cache
    if !local_appdata.as_os_str().is_empty() {
        specs.push(DevCacheSpec {
            id: "dev_composer_cache",
            title_en: "PHP Composer Download Cache",
            title_fa: "کش دانلود PHP Composer",
            summary_en: "Cached package archives in AppData\\Local\\Composer.",
            summary_fa: "آرشیوهای کش‌شده بسته‌های PHP در AppData\\Local\\Composer.",
            explanation_en: "Safe to clear without affecting vendor/ or composer.json.",
            explanation_fa: "پاکسازی کاملاً ایمن بدون تاثیر روی پروژه‌ها.",
            risk_level: RiskLevel::Safe,
            owning_procs: &[],
            paths: vec![local_appdata.join("Composer")],
        });
    }

    // 14. Flutter / Dart Pub cache
    if !local_appdata.as_os_str().is_empty() {
        specs.push(DevCacheSpec {
            id: "dev_pub_cache",
            title_en: "Flutter & Dart Pub Cache",
            title_fa: "کش بسته‌های Flutter و Dart (Pub)",
            summary_en: "Downloaded Dart packages in AppData\\Local\\Pub\\Cache.",
            summary_fa: "پکیج‌های دانلودشده در AppData\\Local\\Pub\\Cache.",
            explanation_en: "Restored automatically via `flutter pub get`.",
            explanation_fa: "با اجرای `flutter pub get` به‌طور خودکار بازیابی می‌شود.",
            risk_level: RiskLevel::Moderate,
            owning_procs: &[],
            paths: vec![local_appdata.join(r"Pub\Cache")],
        });
    }

    // 15. Playwright & Puppeteer test browser downloads
    if !local_appdata.as_os_str().is_empty() || !home.as_os_str().is_empty() {
        let mut pw_paths = Vec::new();
        if !local_appdata.as_os_str().is_empty() {
            pw_paths.push(local_appdata.join("ms-playwright"));
        }
        if !home.as_os_str().is_empty() {
            pw_paths.push(home.join(r".cache\puppeteer"));
        }
        specs.push(DevCacheSpec {
            id: "dev_playwright_browsers",
            title_en: "Playwright & Puppeteer Test Browsers",
            title_fa: "مرورگرهای تست Playwright و Puppeteer",
            summary_en: "Multi-gigabyte headless Chromium/Firefox/WebKit test binaries.",
            summary_fa: "باینری‌های چندگیگابایتی مرورگرهای تست خودکار.",
            explanation_en: "Re-installed anytime with `npx playwright install`.",
            explanation_fa: "هر زمان با `npx playwright install` مجدداً نصب می‌شود.",
            risk_level: RiskLevel::Moderate,
            owning_procs: &[],
            paths: pw_paths,
        });
    }

    // 16. JetBrains IDE caches (ONLY <Product>\caches, index, log — strictly EXCLUDES JetBrains Toolbox!)
    if !local_appdata.as_os_str().is_empty() {
        let jb_caches = collect_jetbrains_cache_dirs(local_appdata);
        if !jb_caches.is_empty() {
            specs.push(DevCacheSpec {
                id: "dev_jetbrains_cache",
                title_en: "JetBrains IDE Indexes & Caches",
                title_fa: "کش و ایندکس‌های IDEهای JetBrains",
                summary_en: "Rebuildable symbol indexes, caches, and logs under AppData\\Local\\JetBrains\\<Product>.",
                summary_fa: "ایندکس‌ها، کش‌ها و لاگ‌های قابل بازسازی در AppData\\Local\\JetBrains\\<Product> (Toolbox محافظت می‌شود).",
                explanation_en: "Strictly excludes JetBrains Toolbox installed IDEs, SDKs, and AppData\\Roaming\\JetBrains settings/plugins. Only product caches/, index/, and log/ folders are cleaned.",
                explanation_fa: "پوشه JetBrains Toolbox (برنامه‌های نصب‌شده) و تنظیمات AppData\\Roaming\\JetBrains کاملاً محافظت می‌شوند و تنها پوشه‌های caches/، index/ و log/ پاکسازی می‌شوند.",
                risk_level: RiskLevel::Safe,
                owning_procs: &[
                    "idea64.exe",
                    "pycharm64.exe",
                    "webstorm64.exe",
                    "rider64.exe",
                    "rustrover64.exe",
                    "clion64.exe",
                    "goland64.exe",
                    "phpstorm64.exe",
                    "datagrip64.exe",
                ],
                paths: jb_caches,
            });
        }
    }

    // 17. Package Manager Download Caches (Winget / Scoop / Chocolatey)
    if !local_appdata.as_os_str().is_empty() || !home.as_os_str().is_empty() {
        let mut pm_paths = Vec::new();
        if !home.as_os_str().is_empty() {
            pm_paths.push(home.join(r"scoop\cache"));
        }
        if !local_appdata.as_os_str().is_empty() {
            pm_paths.push(local_appdata.join(r"Packages\Microsoft.DesktopAppInstaller_8wekyb3d8bbwe\LocalCache"));
        }
        specs.push(DevCacheSpec {
            id: "dev_win_pkg_caches",
            title_en: "Scoop & Winget Installer Caches",
            title_fa: "کش دانلود نصاب‌های Scoop و Winget",
            summary_en: "Cached installer archives left behind after installing CLI tools.",
            summary_fa: "فایل‌های نصاب کش‌شده پس از نصب ابزارها با Scoop و Winget.",
            explanation_en: "Does not uninstall any tool; only removes downloaded setup caches.",
            explanation_fa: "هیچ برنامه‌ای را حذف نمی‌کند و فقط فایل‌های دانلودی موقت را پاک می‌کند.",
            risk_level: RiskLevel::Safe,
            owning_procs: &[],
            paths: pm_paths,
        });
    }

    // 18. Android SDK / AVD Cache
    if !home.as_os_str().is_empty() {
        specs.push(DevCacheSpec {
            id: "dev_android_cache",
            title_en: "Android Build & Emulator Cache",
            title_fa: "کش بیلد و شبیه‌ساز Android",
            summary_en: "Temporary Android build caches in .android\\build-cache and .android\\cache.",
            summary_fa: "کش‌های موقت بیلد اندروید در .android\\build-cache و cache (بدون لمس AVDها و keystore).",
            explanation_en: "Strictly preserves debug.keystore and your virtual device images (.avd).",
            explanation_fa: "فایل کلید امضا (debug.keystore) و شبیه‌سازهای شما کاملاً محفوظ می‌مانند.",
            risk_level: RiskLevel::Safe,
            owning_procs: &[],
            paths: vec![
                home.join(r".android\build-cache"),
                home.join(r".android\cache"),
            ],
        });
    }

    let proc_tree = snapshot_process_tree();
    specs
        .into_par_iter()
        .filter_map(|spec| build_dev_cache_issue(spec, &proc_tree))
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

    #[test]
    fn test_jetbrains_toolbox_excluded_and_pnpm_store_is_moderate() {
        let tmp = TestTempDir::new("winmedic_jb_pnpm");
        let home = tmp.0.join("home");
        let local = tmp.0.join("local");
        let roaming = tmp.0.join("roaming");

        // JetBrains Toolbox installed IDE + settings (MUST NEVER BE TOUCHED!)
        fs::create_dir_all(local.join(r"JetBrains\Toolbox\apps\RustRover\bin")).unwrap();
        fs::write(
            local.join(r"JetBrains\Toolbox\apps\RustRover\bin\rustrover64.exe"),
            vec![1u8; 4096],
        )
        .unwrap();
        fs::write(local.join(r"JetBrains\Toolbox\.settings.json"), b"{}").unwrap();

        // JetBrains product rebuildable cache (MUST BE INCLUDED!)
        fs::create_dir_all(local.join(r"JetBrains\RustRover2025.1\caches")).unwrap();
        fs::write(
            local.join(r"JetBrains\RustRover2025.1\caches\symbols.dat"),
            vec![2u8; 2048],
        )
        .unwrap();

        // pnpm hardlink store (MUST BE RiskLevel::Moderate, NEVER Safe!)
        fs::create_dir_all(local.join(r"pnpm\store\v3")).unwrap();
        fs::write(local.join(r"pnpm\store\v3\pkg.bin"), vec![3u8; 1024]).unwrap();

        let issues = scan_dev_caches_with_roots(&home, &local, &roaming);

        let jb = issues
            .iter()
            .find(|i| i.id == "dev_jetbrains_cache")
            .expect("JetBrains product caches should be found");
        if let FixActionKind::CleanPaths { paths, .. } = &jb.fix_action {
            assert_eq!(paths.len(), 1);
            assert!(paths[0].to_lowercase().ends_with(r"\rustrover2025.1\caches"));
            for p in paths {
                assert!(!p.to_lowercase().contains("toolbox"), "Toolbox must NEVER be in paths: {p}");
                assert!(!p.to_lowercase().ends_with(r"\jetbrains"), "Wholesale JetBrains root must NEVER be targeted");
            }
        } else {
            panic!("expected CleanPaths");
        }

        let pnpm_store = issues
            .iter()
            .find(|i| i.id == "dev_pnpm_store")
            .expect("pnpm store should be found");
        assert_eq!(pnpm_store.risk_level, RiskLevel::Moderate);
    }
}
