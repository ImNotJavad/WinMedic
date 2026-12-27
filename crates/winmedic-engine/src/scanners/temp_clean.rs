use crate::models::{
    AffectedItem, DiagnosticIssue, FixActionKind, FixItemResult, IssueCategory, RiskLevel,
    ScanProfileEntry, Severity,
};
use crate::utils::debug_log::DebugHub;
use crate::utils::fs_utils::{clean_path_safe, deep_clean_temp_path, scan_directory_safe};
use chrono::Utc;
use std::path::{Path, PathBuf};
use std::time::Instant;

fn system_drive_prefix() -> String {
    std::env::var("SystemDrive")
        .ok()
        .map(|s| s.trim().trim_end_matches('\\').to_string())
        .filter(|s| s.len() == 2 && s.ends_with(':'))
        .unwrap_or_else(|| "C:".to_string())
}

fn system_root_dir() -> PathBuf {
    std::env::var("SystemRoot")
        .or_else(|_| std::env::var("WINDIR"))
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(format!("{}\\Windows", system_drive_prefix())))
}

fn program_data_dir() -> PathBuf {
    std::env::var("ProgramData")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(format!("{}\\ProgramData", system_drive_prefix())))
}

fn wer_paths_require_admin(valid_paths: &[String], program_data_root: &Path) -> bool {
    let pd_prefix = program_data_root
        .to_string_lossy()
        .replace('/', "\\")
        .trim_end_matches('\\')
        .to_lowercase();
    if pd_prefix.is_empty() {
        return false;
    }
    let pd_slash = format!("{pd_prefix}\\");
    valid_paths.iter().any(|p| {
        let low = p.replace('/', "\\").trim_end_matches('\\').to_lowercase();
        low == pd_prefix || low.starts_with(&pd_slash)
    })
}

#[allow(clippy::too_many_arguments)]
fn make_temp_issue_with_action(
    id: &str,
    title_en: &str,
    title_fa: &str,
    summary_en: String,
    summary_fa: String,
    explanation_en: String,
    explanation_fa: String,
    paths: Vec<PathBuf>,
    risk_level: RiskLevel,
    requires_admin: bool,
    clean_contents_only: bool,
    use_deep_clean: bool,
) -> Option<DiagnosticIssue> {
    let mut total_bytes = 0u64;
    let mut total_files = 0usize;
    let mut samples: Vec<(String, u64)> = Vec::new();
    let mut valid_paths: Vec<String> = Vec::new();

    for p in paths {
        if !p.exists() {
            continue;
        }
        let st = scan_directory_safe(&p, None, 15);
        if st.file_count > 0 {
            total_bytes = total_bytes.saturating_add(st.total_bytes);
            total_files += st.file_count;
            samples.extend(st.sample_files);
            valid_paths.push(p.to_string_lossy().to_string());
        }
    }

    if total_files == 0 || valid_paths.is_empty() {
        return None;
    }

    samples.sort_by_key(|a| std::cmp::Reverse(a.1));
    samples.truncate(20);

    let sev = if total_bytes >= 500 * 1024 * 1024 {
        Severity::Warning
    } else {
        Severity::Info
    };

    let affected_items = samples
        .into_iter()
        .enumerate()
        .map(|(i, (path_str, sz))| AffectedItem {
            id: format!("{id}_f_{i}"),
            label: Path::new(&path_str)
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_else(|| path_str.clone()),
            path_or_key: path_str,
            detail: "Temporary / cache file".to_string(),
            size_bytes: Some(sz),
            selectable: false,
            registry_target: None,
            confidence: None,
            last_modified: None,
            can_open_explorer: false,
            locking_processes: vec![],
            scheduled_reboot: false,
        })
        .collect();

    Some(DiagnosticIssue {
        id: id.to_string(),
        category: IssueCategory::TempFiles,
        severity: sev,
        risk_level,
        requires_admin,
        auto_fixable: true,
        title_en: title_en.to_string(),
        title_fa: title_fa.to_string(),
        summary_en,
        summary_fa,
        explanation_en,
        explanation_fa,
        fix_preview_en: if use_deep_clean {
            format!(
                "Deep clean Temp across {} location(s): clear Read-Only attributes, remove unlocked files, sweep empty subfolders bottom-up, and safely skip locked files with locking-process diagnostics.",
                valid_paths.len()
            )
        } else {
            format!(
                "Safely remove unlocked temporary files across {} location(s). Files currently in use are automatically skipped.",
                valid_paths.len()
            )
        },
        fix_preview_fa: if use_deep_clean {
            format!(
                "پاکسازی عمیق Temp در {} مسیر: حذف ویژگی Read-Only، پاکسازی فایل‌های آزاد، حذف پوشه‌های خالی از پایین به بالا و رد کردن ایمن فایل‌های قفل‌شده همراه با شناسایی پردازه قفل‌کننده.",
                valid_paths.len()
            )
        } else {
            format!(
                "پاکسازی ایمن فایل‌های موقت در {} مسیر. فایل‌هایی که هم‌اکنون در حال استفاده هستند به‌طور خودکار رد می‌شوند.",
                valid_paths.len()
            )
        },
        command_preview: Some(valid_paths.join(" ; ")),
        reclaimable_bytes: total_bytes,
        item_count: total_files,
        affected_items,
        fix_action: if use_deep_clean {
            FixActionKind::DeepCleanTemp {
                paths: valid_paths,
                schedule_reboot_if_locked: false,
            }
        } else {
            FixActionKind::CleanPaths {
                target_id: id.to_string(),
                paths: valid_paths,
                clean_contents_only,
            }
        },
        status: "detected".to_string(),
        ignore_signature: None,
    })
}

#[allow(clippy::too_many_arguments)]
fn make_temp_issue(
    id: &str,
    title_en: &str,
    title_fa: &str,
    summary_en: String,
    summary_fa: String,
    explanation_en: String,
    explanation_fa: String,
    paths: Vec<PathBuf>,
    risk_level: RiskLevel,
    requires_admin: bool,
    clean_contents_only: bool,
) -> Option<DiagnosticIssue> {
    make_temp_issue_with_action(
        id,
        title_en,
        title_fa,
        summary_en,
        summary_fa,
        explanation_en,
        explanation_fa,
        paths,
        risk_level,
        requires_admin,
        clean_contents_only,
        false,
    )
}

fn collect_browser_cache_paths() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    let local = std::env::var("LOCALAPPDATA").unwrap_or_default();
    if local.is_empty() {
        return dirs;
    }
    let local_p = PathBuf::from(&local);

    // Chromium-based browsers: ONLY cache folders — NEVER touch cookies, logins, bookmarks, history!
    let chromium_roots = [
        local_p.join(r"Google\Chrome\User Data"),
        local_p.join(r"Microsoft\Edge\User Data"),
        local_p.join(r"BraveSoftware\Brave-Browser\User Data"),
        local_p.join(r"Vivaldi\User Data"),
    ];

    for root in chromium_roots {
        if !root.exists() {
            continue;
        }
        if let Ok(entries) = std::fs::read_dir(&root) {
            for ent in entries.flatten() {
                let name = ent.file_name().to_string_lossy().to_string();
                if name == "Default" || name.starts_with("Profile ") {
                    let prof = ent.path();
                    for sub in [
                        r"Cache\Cache_Data",
                        "Cache",
                        r"Code Cache\js",
                        r"Code Cache\wasm",
                        "GPUCache",
                    ] {
                        let candidate = prof.join(sub);
                        if candidate.exists() && candidate.is_dir() {
                            // Avoid double counting Cache and Cache\Cache_Data
                            if sub == "Cache" && prof.join(r"Cache\Cache_Data").exists() {
                                continue;
                            }
                            dirs.push(candidate);
                        }
                    }
                }
            }
        }
    }

    // Firefox cache2\entries ONLY
    let ff_root = local_p.join(r"Mozilla\Firefox\Profiles");
    if ff_root.exists() {
        if let Ok(entries) = std::fs::read_dir(&ff_root) {
            for ent in entries.flatten() {
                let c = ent.path().join(r"cache2\entries");
                if c.exists() && c.is_dir() {
                    dirs.push(c);
                }
            }
        }
    }

    dirs
}

fn record_temp_profile(step: &str, start: Instant, items_found: usize) {
    let thread_name = std::thread::current()
        .name()
        .unwrap_or("temp_files")
        .to_string();
    DebugHub::global().record_profile(ScanProfileEntry {
        scanner: "temp_files".to_string(),
        step: step.to_string(),
        duration_ms: start.elapsed().as_millis() as u64,
        items_found,
        thread_name,
        timestamp: Utc::now().to_rfc3339(),
    });
}

pub fn scan_temp_files() -> Vec<DiagnosticIssue> {
    let local = std::env::var("LOCALAPPDATA").unwrap_or_default();
    let temp_env = std::env::var("TEMP").unwrap_or_else(|_| format!("{local}\\Temp"));
    let sys_root = system_root_dir();
    let prog_data = program_data_dir();

    let (
        iss_user,
        iss_win,
        iss_wer,
        iss_browser,
        iss_shader,
        iss_do,
        iss_prefetch,
        iss_old_logs,
    ) = std::thread::scope(|s| {
        let h1 = std::thread::Builder::new()
            .name("tmp-user".to_string())
            .spawn_scoped(s, || {
                let t = Instant::now();
                let res = make_temp_issue_with_action(
                    "temp_user",
                    "User Temporary Files (%TEMP%)",
                    "فایل‌های موقت کاربر (%TEMP%)",
                    "Temporary installer packages, extracted archives, and app scratch files in your user Temp folder.".to_string(),
                    "فایل‌های موقت نصاب‌ها، آرشیوهای استخراج‌شده و فایل‌های کش موقت در پوشه Temp کاربر.".to_string(),
                    "Applications frequently leave behind gigabytes of temporary setup and scratch files in %TEMP%. Deep Temp clean removes Read-Only flags, sweeps empty subfolders, and detects locking processes safely.".to_string(),
                    "برنامه‌ها و نصاب‌ها اغلب گیگابایت‌ها فایل موقت در پوشه %TEMP% جا می‌گذارند. پاکسازی عمیق Temp ویژگی Read-Only را پاک کرده، پوشه‌های خالی را حذف می‌کند و فایل‌های در حال استفاده را با مشخص کردن پردازه قفل‌کننده رد می‌کند.".to_string(),
                    vec![PathBuf::from(&temp_env)],
                    RiskLevel::Safe,
                    false,
                    true,
                    true,
                );
                record_temp_profile("temp_user", t, res.as_ref().map(|i| i.item_count).unwrap_or(0));
                res
            })
            .ok();

        let h2 = std::thread::Builder::new()
            .name("tmp-windows".to_string())
            .spawn_scoped(s, || {
                let t = Instant::now();
                let win_temp = sys_root.join("Temp");
                let win_temp_str = win_temp.to_string_lossy().to_string();
                let res = make_temp_issue_with_action(
                    "temp_windows",
                    &format!("Windows System Temporary Files ({win_temp_str})"),
                    "فایل‌های موقت سیستمی ویندوز (Windows\\Temp)",
                    "System-wide temporary files generated by Windows services and installers.".to_string(),
                    "فایل‌های موقت سیستمی ساخته‌شده توسط سرویس‌ها و نصاب‌های ویندوز.".to_string(),
                    format!(
                        "Windows services and elevated installers store temporary extraction files in {win_temp_str}. Deep Temp clean clears Read-Only attributes, sweeps empty subfolders, and safely skips in-use locked files."
                    ),
                    "سرویس‌های ویندوز و نصاب‌های سیستمی فایل‌های موقت خود را در پوشه Windows\\Temp ذخیره می‌کنند. پاکسازی عمیق، پوشه‌های خالی را پاک کرده و فایل‌های قفل‌شده را به‌طور ایمن رد می‌کند.".to_string(),
                    vec![win_temp],
                    RiskLevel::Safe,
                    true,
                    true,
                    true,
                );
                record_temp_profile("temp_windows", t, res.as_ref().map(|i| i.item_count).unwrap_or(0));
                res
            })
            .ok();

        let h3 = std::thread::Builder::new()
            .name("tmp-wer".to_string())
            .spawn_scoped(s, || {
                let t = Instant::now();
                let mut wer_paths = vec![
                    prog_data.join(r"Microsoft\Windows\WER\ReportArchive"),
                    prog_data.join(r"Microsoft\Windows\WER\ReportQueue"),
                    prog_data.join(r"Microsoft\Windows\WER\Temp"),
                ];
                if !local.is_empty() {
                    wer_paths.push(PathBuf::from(&local).join("CrashDumps"));
                    wer_paths.push(PathBuf::from(&local).join(r"Microsoft\Windows\WER\ReportArchive"));
                    wer_paths.push(PathBuf::from(&local).join(r"Microsoft\Windows\WER\ReportQueue"));
                }
                let mut res = make_temp_issue(
                    "temp_wer_dumps",
                    "Windows Error Reports & App Crash Dumps",
                    "گزارش‌های خطای ویندوز (WER) و فایل‌های کرش برنامه‌ها",
                    "Diagnostic crash dumps and error reports archived after app crashes.".to_string(),
                    "فایل‌های گزارش خطا و دامپ‌های کرش ذخیره‌شده پس از بسته شدن ناگهانی برنامه‌ها.".to_string(),
                    "Windows saves crash dump snapshots in CrashDumps and WER folders. These files can grow to hundreds of megabytes and are safe to clear once no longer needed for debugging.".to_string(),
                    "ویندوز هنگام کرش برنامه‌ها، فایل‌های CrashDump و WER ذخیره می‌کند که حجم زیادی می‌گیرند و پاکسازی آن‌ها کاملاً ایمن است.".to_string(),
                    wer_paths,
                    RiskLevel::Safe,
                    false,
                    true,
                );
                if let Some(ref mut iss) = res {
                    if let FixActionKind::CleanPaths { ref paths, .. } = iss.fix_action {
                        iss.requires_admin = wer_paths_require_admin(paths, &prog_data);
                    }
                }
                record_temp_profile("wer_dumps", t, res.as_ref().map(|i| i.item_count).unwrap_or(0));
                res
            })
            .ok();

        let h4 = std::thread::Builder::new()
            .name("tmp-browser".to_string())
            .spawn_scoped(s, || {
                let t = Instant::now();
                let browser_dirs = collect_browser_cache_paths();
                let res = make_temp_issue(
                    "temp_browser_cache",
                    "Web Browser Temporary Caches (Edge / Chrome / Brave / Firefox)",
                    "کش موقت مرورگرها (Edge / Chrome / Brave / Firefox)",
                    "Cached web images, scripts, and GPU shader files from installed browsers. Passwords, cookies, and history are NEVER touched.".to_string(),
                    "فایل‌های کش موقت صفحات وب و تصاویر مرورگرها. پسوردها، کوکی‌ها، بوکمارک‌ها و تاریخچه به هیچ وجه پاک نمی‌شوند.".to_string(),
                    "Browsers accumulate hundreds of megabytes of web cache files. Clearing only the Cache/Code Cache/GPUCache directories frees disk space safely without logging you out of websites.".to_string(),
                    "مرورگرها صدها مگابایت فایل کش موقت ذخیره می‌کنند. پاکسازی صرفاً پوشه‌های Cache باعث آزاد شدن فضا بدون خروج از حساب‌های کاربری (لاگین‌ها) می‌شود.".to_string(),
                    browser_dirs,
                    RiskLevel::Safe,
                    false,
                    true,
                );
                record_temp_profile("browser_cache", t, res.as_ref().map(|i| i.item_count).unwrap_or(0));
                res
            })
            .ok();

        let h5 = std::thread::Builder::new()
            .name("tmp-shader".to_string())
            .spawn_scoped(s, || {
                let t = Instant::now();
                let res = if !local.is_empty() {
                    let lp = PathBuf::from(&local);
                    let shader_paths = vec![
                        lp.join("D3DSCache"),
                        lp.join(r"Microsoft\DirectX Shader Cache"),
                        lp.join(r"NVIDIA\DXCache"),
                        lp.join(r"NVIDIA\GLCache"),
                        lp.join(r"AMD\DxCache"),
                    ];
                    make_temp_issue(
                        "temp_shader_cache",
                        "DirectX & GPU Shader Cache",
                        "کش شیدرهای DirectX و کارت گرافیک",
                        "Compiled graphics shader caches that can grow large or become stale after GPU driver updates.".to_string(),
                        "کش‌های شیدر گرافیکی که پس از آپدیت درایور کارت گرافیک حجیم یا قدیمی می‌شوند.".to_string(),
                        "Windows and GPU drivers rebuild shader caches automatically as needed. Clearing stale shaders frees space and can fix stuttering after driver updates.".to_string(),
                        "ویندوز و درایور گرافیک این کش‌ها را در صورت نیاز مجدداً می‌سازند. پاکسازی کش‌های قدیمی فضا را آزاد کرده و گاهی افت فریم پس از آپدیت درایور را برطرف می‌کند.".to_string(),
                        shader_paths,
                        RiskLevel::Safe,
                        false,
                        true,
                    )
                } else {
                    None
                };
                record_temp_profile("shader_cache", t, res.as_ref().map(|i| i.item_count).unwrap_or(0));
                res
            })
            .ok();

        let h6 = std::thread::Builder::new()
            .name("tmp-delivopt".to_string())
            .spawn_scoped(s, || {
                let t = Instant::now();
                let do_cache = sys_root.join(
                    r"ServiceProfiles\NetworkService\AppData\Local\Microsoft\Windows\DeliveryOptimization\Cache",
                );
                let res = make_temp_issue(
                    "temp_delivery_opt",
                    "Windows Delivery Optimization Cache",
                    "کش بهینه‌سازی تحویل آپدیت (Delivery Optimization)",
                    "Peer-to-peer cached Windows Update and Microsoft Store download chunks.".to_string(),
                    "فایل‌های کش‌شده آپدیت‌های ویندوز و مایکروسافت استور برای اشتراک‌گذاری.".to_string(),
                    "Windows caches downloaded Store apps and updates in Delivery Optimization. Clearing old cache files safely reclaims disk space.".to_string(),
                    "ویندوز بخشی از فایل‌های دانلودی استور و آپدیت را در این پوشه نگه می‌دارد که پاکسازی آن کاملاً بی‌خطر است.".to_string(),
                    vec![do_cache],
                    RiskLevel::Safe,
                    true,
                    true,
                );
                record_temp_profile("delivery_opt", t, res.as_ref().map(|i| i.item_count).unwrap_or(0));
                res
            })
            .ok();

        let h7 = std::thread::Builder::new()
            .name("tmp-prefetch".to_string())
            .spawn_scoped(s, || {
                let t = Instant::now();
                let prefetch_dir = sys_root.join("Prefetch");
                let prefetch_str = prefetch_dir.to_string_lossy().to_string();
                let res = make_temp_issue(
                    "temp_prefetch",
                    "Windows Prefetch Cache (Optional)",
                    "فایل‌های کش Prefetch ویندوز (اختیاری)",
                    format!("Application launch layout cache files in {prefetch_str}."),
                    format!("فایل‌های کش تسریع اجرای برنامه‌ها در پوشه {prefetch_str}."),
                    "Prefetch helps apps launch faster, so clearing it is optional. Only clean it if it contains hundreds of obsolete entries from uninstalled apps; Windows rebuilds active entries automatically.".to_string(),
                    "پوشه Prefetch به اجرای سریع‌تر برنامه‌ها کمک می‌کند؛ بنابراین پاک کردن آن اختیاری است و فقط در صورت انباشت فایل‌های برنامه‌های قدیمی توصیه می‌شود (ویندوز موارد فعال را خودکار بازسازی می‌کند).".to_string(),
                    vec![prefetch_dir],
                    RiskLevel::Moderate,
                    true,
                    true,
                );
                record_temp_profile("prefetch", t, res.as_ref().map(|i| i.item_count).unwrap_or(0));
                res
            })
            .ok();

        let h8 = std::thread::Builder::new()
            .name("tmp-oldlogs".to_string())
            .spawn_scoped(s, || {
                let t = Instant::now();
                let mut old_logs: Vec<(String, u64)> = Vec::new();
                let log_dirs = [
                    sys_root.join(r"Logs\CBS"),
                    sys_root.join(r"Logs\DISM"),
                    sys_root.join("Panther"),
                ];
                for dir in &log_dirs {
                    let is_panther = dir
                        .file_name()
                        .map(|n| n.eq_ignore_ascii_case("Panther"))
                        .unwrap_or(false);
                    if let Ok(rd) = std::fs::read_dir(dir) {
                        for ent in rd.flatten() {
                            let p = ent.path();
                            if !p.is_file() {
                                continue;
                            }
                            let name = ent.file_name().to_string_lossy().to_lowercase();
                            let is_rotated = name.starts_with("cbspersist_")
                                || name.ends_with(".cab")
                                || name.ends_with(".bak")
                                || (is_panther && name.ends_with(".log"));
                            if is_rotated {
                                if let Ok(meta) = ent.metadata() {
                                    old_logs.push((p.to_string_lossy().to_string(), meta.len()));
                                }
                            }
                        }
                    }
                }
                let res = if !old_logs.is_empty() {
                    old_logs.sort_by_key(|a| std::cmp::Reverse(a.1));
                    let total_sz: u64 = old_logs.iter().map(|(_, s)| *s).sum();
                    let paths: Vec<String> = old_logs.iter().map(|(p, _)| p.clone()).collect();
                    let affected = old_logs
                        .iter()
                        .take(20)
                        .enumerate()
                        .map(|(i, (p, sz))| AffectedItem {
                            id: format!("oldlog_{i}"),
                            label: Path::new(p)
                                .file_name()
                                .map(|n| n.to_string_lossy().to_string())
                                .unwrap_or_else(|| p.clone()),
                            path_or_key: p.clone(),
                            detail: "Archived Windows setup/CBS log".to_string(),
                            size_bytes: Some(*sz),
                            selectable: false,
                            registry_target: None,
                            confidence: None,
                            last_modified: None,
                            can_open_explorer: false,
                            locking_processes: vec![],
                            scheduled_reboot: false,
                        })
                        .collect();

                    Some(DiagnosticIssue {
                        id: "temp_old_windows_logs".to_string(),
                        category: IssueCategory::TempFiles,
                        severity: Severity::Info,
                        risk_level: RiskLevel::Safe,
                        requires_admin: true,
                        auto_fixable: true,
                        title_en: format!("Archived Windows System Logs ({} files)", paths.len()),
                        title_fa: format!("فایل‌های لاگ قدیمی و آرشیوشده ویندوز ({} فایل)", paths.len()),
                        summary_en: "Old rotated CBS persist archives and Panther setup logs taking up space.".to_string(),
                        summary_fa: "آرشیوهای قدیمی لاگ CBS و فایل‌های لاگ نصب ویندوز که دیگر نیازی به آن‌ها نیست.".to_string(),
                        explanation_en: "Only rotated archives (CbsPersist_*.cab/.log and old setup logs) are included; the active CBS.log is preserved.".to_string(),
                        explanation_fa: "فقط لاگ‌های آرشیوشده و قدیمی انتخاب شده‌اند و فایل فعال CBS.log دست‌نخورده باقی می‌ماند.".to_string(),
                        fix_preview_en: "Remove archived rotated Windows log files.".to_string(),
                        fix_preview_fa: "حذف فایل‌های لاگ آرشیوشده قدیمی ویندوز.".to_string(),
                        command_preview: Some(r"Remove archived CbsPersist & Panther *.log files".to_string()),
                        reclaimable_bytes: total_sz,
                        item_count: paths.len(),
                        affected_items: affected,
                        fix_action: FixActionKind::CleanOldLogs { paths },
                        status: "detected".to_string(),
                        ignore_signature: None,
                    })
                } else {
                    None
                };
                record_temp_profile("old_windows_logs", t, res.as_ref().map(|i| i.item_count).unwrap_or(0));
                res
            })
            .ok();

        (
            h1.and_then(|h| h.join().ok()).flatten(),
            h2.and_then(|h| h.join().ok()).flatten(),
            h3.and_then(|h| h.join().ok()).flatten(),
            h4.and_then(|h| h.join().ok()).flatten(),
            h5.and_then(|h| h.join().ok()).flatten(),
            h6.and_then(|h| h.join().ok()).flatten(),
            h7.and_then(|h| h.join().ok()).flatten(),
            h8.and_then(|h| h.join().ok()).flatten(),
        )
    });

    [
        iss_user,
        iss_win,
        iss_wer,
        iss_browser,
        iss_shader,
        iss_do,
        iss_prefetch,
        iss_old_logs,
    ]
    .into_iter()
    .flatten()
    .collect()
}

pub fn fix_clean_paths(
    issue: &DiagnosticIssue,
    paths: &[String],
    clean_contents_only: bool,
) -> FixItemResult {
    let mut freed = 0u64;
    let mut removed = 0usize;
    let mut skipped = 0usize;
    let mut errs = Vec::new();

    for p in paths {
        let res = clean_path_safe(Path::new(p), clean_contents_only);
        freed = freed.saturating_add(res.freed_bytes);
        removed += res.removed_count;
        skipped += res.skipped_count;
        errs.extend(res.errors);
    }

    let ok = errs.is_empty() && (removed > 0 || skipped == 0);
    let partial = removed > 0 && skipped > 0;

    FixItemResult {
        issue_id: issue.id.clone(),
        title_en: issue.title_en.clone(),
        title_fa: issue.title_fa.clone(),
        success: ok || partial,
        partial,
        message_en: if errs.is_empty() {
            format!("Cleaned {removed} file(s), skipped {skipped} locked/in-use item(s).")
        } else {
            format!("Cleaned {removed} file(s) with warnings: {}", errs.join("; "))
        },
        message_fa: if errs.is_empty() {
            format!("تعداد {removed} فایل پاکسازی شد ({skipped} فایل در حال استفاده به‌طور ایمن رد شد).")
        } else {
            format!("تعداد {removed} فایل پاک شد، هشدار: {}", errs.join("؛ "))
        },
        freed_bytes: freed,
        items_fixed: removed,
        items_skipped: skipped,
        backup_ids: vec![],
        raw_output: if errs.is_empty() {
            None
        } else {
            Some(errs.join("\n"))
        },
    }
}

fn evaluate_deep_clean_status(
    removed: usize,
    removed_dirs: usize,
    skipped: usize,
    scheduled_reboot: usize,
    errs_empty: bool,
) -> (bool, bool) {
    let all_locked_scheduled = errs_empty && scheduled_reboot > 0 && scheduled_reboot == skipped;
    let ok = errs_empty && (removed > 0 || removed_dirs > 0 || skipped == 0 || all_locked_scheduled);
    let partial = (removed > 0 || removed_dirs > 0) && skipped > 0 && !all_locked_scheduled;
    (ok || partial, partial)
}

pub fn fix_deep_clean_temp(
    issue: &DiagnosticIssue,
    paths: &[String],
    schedule_reboot_if_locked: bool,
) -> FixItemResult {
    let mut freed = 0u64;
    let mut removed = 0usize;
    let mut removed_dirs = 0usize;
    let mut skipped = 0usize;
    let mut scheduled_reboot = 0usize;
    let mut locking_procs: Vec<String> = Vec::new();
    let mut errs = Vec::new();

    for p in paths {
        let res = deep_clean_temp_path(Path::new(p), true, schedule_reboot_if_locked);
        freed = freed.saturating_add(res.freed_bytes);
        removed += res.removed_count;
        removed_dirs += res.removed_dirs;
        skipped += res.skipped_count;
        scheduled_reboot += res.scheduled_reboot_count;
        for proc_label in res.locking_processes {
            if !locking_procs.contains(&proc_label) {
                locking_procs.push(proc_label);
            }
        }
        errs.extend(res.errors);
    }

    let errs_empty = errs.is_empty();
    let all_locked_scheduled = errs_empty && scheduled_reboot > 0 && scheduled_reboot == skipped;
    let (success, partial) =
        evaluate_deep_clean_status(removed, removed_dirs, skipped, scheduled_reboot, errs_empty);

    let mut details = Vec::new();
    if removed_dirs > 0 {
        details.push(format!("Swept {removed_dirs} empty subfolder(s) bottom-up."));
    }
    if !locking_procs.is_empty() {
        details.push(format!("Locking processes: {}", locking_procs.join(", ")));
    }
    if scheduled_reboot > 0 {
        details.push(format!(
            "Scheduled {scheduled_reboot} locked file(s) for deletion on next reboot (MoveFileExW)."
        ));
    }
    details.extend(errs.iter().cloned());

    let lock_suffix_en = if locking_procs.is_empty() {
        String::new()
    } else {
        format!(" Locking process(es): {}.", locking_procs.join(", "))
    };
    let reboot_suffix_en = if scheduled_reboot > 0 {
        format!(" {scheduled_reboot} file(s) scheduled for reboot deletion.")
    } else {
        String::new()
    };
    let lock_suffix_fa = if locking_procs.is_empty() {
        String::new()
    } else {
        format!(" پردازه‌های قفل‌کننده: {}.", locking_procs.join("، "))
    };
    let reboot_suffix_fa = if scheduled_reboot > 0 {
        format!(" تعداد {scheduled_reboot} فایل برای حذف در ری‌استارت بعدی زمان‌بندی شد.")
    } else {
        String::new()
    };

    let message_en = if all_locked_scheduled {
        format!(
            "Deep Temp clean: removed {removed} file(s) & {removed_dirs} empty folder(s); scheduled {scheduled_reboot} locked item(s) for deletion on next reboot.{lock_suffix_en}"
        )
    } else {
        format!(
            "Deep Temp clean: removed {removed} file(s) & {removed_dirs} empty folder(s), skipped {skipped} locked item(s).{lock_suffix_en}{reboot_suffix_en}"
        )
    };
    let message_fa = if all_locked_scheduled {
        format!(
            "پاکسازی عمیق Temp: {removed} فایل و {removed_dirs} پوشه خالی پاکسازی شد؛ {scheduled_reboot} مورد قفل‌شده برای حذف در ری‌استارت بعدی زمان‌بندی شد.{lock_suffix_fa}"
        )
    } else {
        format!(
            "پاکسازی عمیق Temp: {removed} فایل و {removed_dirs} پوشه خالی پاکسازی شد ({skipped} مورد قفل‌شده رد شد).{lock_suffix_fa}{reboot_suffix_fa}"
        )
    };

    FixItemResult {
        issue_id: issue.id.clone(),
        title_en: issue.title_en.clone(),
        title_fa: issue.title_fa.clone(),
        success,
        partial,
        message_en,
        message_fa,
        freed_bytes: freed,
        items_fixed: removed + removed_dirs,
        items_skipped: skipped,
        backup_ids: vec![],
        raw_output: if details.is_empty() {
            None
        } else {
            Some(details.join("\n"))
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::{self, OpenOptions};
    use std::io::Write;
    use std::os::windows::fs::OpenOptionsExt;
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
    fn test_fix_deep_clean_temp_surfaces_locking_processes() {
        let tmp = TestTempDir::new("winmedic_deep_temp_fix");
        let sub = tmp.0.join("sub\\empty");
        fs::create_dir_all(&sub).unwrap();
        let clean_file = tmp.0.join("sub\\clean.tmp");
        fs::write(&clean_file, vec![7u8; 256]).unwrap();

        let locked = tmp.0.join("in_use.tmp");
        let mut f = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .share_mode(0)
            .open(&locked)
            .unwrap();
        f.write_all(b"busy").unwrap();

        let issue = DiagnosticIssue {
            id: "temp_user".to_string(),
            category: IssueCategory::TempFiles,
            severity: Severity::Info,
            risk_level: RiskLevel::Safe,
            requires_admin: false,
            auto_fixable: true,
            title_en: "Test Temp".to_string(),
            title_fa: "تست".to_string(),
            summary_en: String::new(),
            summary_fa: String::new(),
            explanation_en: String::new(),
            explanation_fa: String::new(),
            fix_preview_en: String::new(),
            fix_preview_fa: String::new(),
            command_preview: None,
            reclaimable_bytes: 256,
            item_count: 2,
            affected_items: vec![],
            fix_action: FixActionKind::DeepCleanTemp {
                paths: vec![tmp.0.to_string_lossy().to_string()],
                schedule_reboot_if_locked: false,
            },
            status: "detected".to_string(),
            ignore_signature: None,
        };

        let res = fix_deep_clean_temp(&issue, &[tmp.0.to_string_lossy().to_string()], false);
        assert!(res.success);
        assert!(res.partial);
        assert_eq!(res.freed_bytes, 256);
        assert_eq!(res.items_skipped, 1);
        assert!(res.message_en.contains("Locking process(es):"));
        drop(f);
    }

    #[test]
    fn test_evaluate_deep_clean_status_all_locked_scheduled_for_reboot() {
        // All locked files scheduled for reboot with 0 immediate removals -> success: true, partial: false
        assert_eq!(evaluate_deep_clean_status(0, 0, 2, 2, true), (true, false));
        // Partial immediate removal + remaining scheduled for reboot -> success: true, partial: false
        assert_eq!(evaluate_deep_clean_status(3, 1, 2, 2, true), (true, false));
        // Partial immediate removal + locked files NOT scheduled -> success: true, partial: true
        assert_eq!(evaluate_deep_clean_status(1, 0, 1, 0, true), (true, true));
        // Locked files neither removed nor scheduled -> success: false, partial: false
        assert_eq!(evaluate_deep_clean_status(0, 0, 2, 0, true), (false, false));
        // Errors present -> success: false, partial: false
        assert_eq!(evaluate_deep_clean_status(0, 0, 2, 2, false), (false, false));
    }

    #[test]
    fn test_deep_clean_temp_defaults_to_no_reboot_scheduling_and_wer_admin_flag() {
        let tmp = TestTempDir::new("winmedic_temp_defaults");
        fs::write(tmp.0.join("sample.tmp"), b"hello").unwrap();

        let iss = make_temp_issue_with_action(
            "temp_user",
            "User Temp",
            "تمپ",
            String::new(),
            String::new(),
            String::new(),
            String::new(),
            vec![tmp.0.clone()],
            RiskLevel::Safe,
            false,
            true,
            true,
        )
        .expect("issue created");
        match iss.fix_action {
            FixActionKind::DeepCleanTemp {
                schedule_reboot_if_locked,
                ..
            } => assert!(
                !schedule_reboot_if_locked,
                "DeepCleanTemp must default schedule_reboot_if_locked to false"
            ),
            _ => panic!("expected DeepCleanTemp"),
        }

        let pd = Path::new(r"D:\ProgramData");
        assert!(wer_paths_require_admin(
            &[r"D:\ProgramData\Microsoft\Windows\WER\ReportArchive".to_string()],
            pd
        ));
        assert!(!wer_paths_require_admin(
            &[r"D:\Users\me\AppData\Local\CrashDumps".to_string()],
            pd
        ));
        assert!(!system_root_dir().as_os_str().is_empty());
        assert!(!program_data_dir().as_os_str().is_empty());
    }
}
