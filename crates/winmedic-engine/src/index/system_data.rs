use crate::safety::verdict::SafetyVerdict;
use crate::utils::cmd_utils::run_silent_with_timeout;
use crate::utils::elevation::is_elevated;
use crate::utils::fs_utils::scan_directory_safe;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::PathBuf;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

const SYSTEM_DATA_CACHE_TTL: Duration = Duration::from_secs(60);

type SystemDataCacheEntry = (Instant, Vec<SystemDataItem>);

static SYSTEM_DATA_CACHE: OnceLock<Mutex<Option<SystemDataCacheEntry>>> = OnceLock::new();

fn cache_store() -> &'static Mutex<Option<SystemDataCacheEntry>> {
    SYSTEM_DATA_CACHE.get_or_init(|| Mutex::new(None))
}

/// Invalidates the cached `inspect_hidden_system_data()` result immediately after any
/// cleanup or system slimming operation.
pub fn invalidate_system_data_cache() {
    if let Ok(mut guard) = cache_store().lock() {
        *guard = None;
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SystemDataItem {
    pub id: String,
    pub name_en: String,
    pub name_fa: String,
    pub path_or_cmd: String,
    pub size_bytes: u64,
    pub reclaimable_hint_bytes: u64,
    pub verdict: SafetyVerdict,
    pub explanation_en: String,
    pub explanation_fa: String,
    pub action_kind: String,
}

fn system_drive_letter() -> char {
    std::env::var("SystemDrive")
        .ok()
        .and_then(|s| s.trim().chars().next())
        .filter(|c| c.is_ascii_alphabetic())
        .map(|c| c.to_ascii_uppercase())
        .unwrap_or('C')
}

fn system_root_path() -> PathBuf {
    std::env::var("SystemRoot")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(format!("{}:\\Windows", system_drive_letter())))
}

/// Parses a formatted size string like `1,234.56 MB`, `4,12 GB`, `512.0 KB`, `1.234,56 GB`, or `0 bytes`.
pub fn parse_size_pair(num_raw: &str, unit_raw: &str) -> Option<u64> {
    let cleaned = num_raw
        .trim()
        .trim_matches(|c: char| !c.is_ascii_digit() && c != ',' && c != '.');
    if cleaned.is_empty() {
        return None;
    }

    let normalized = match (cleaned.rfind(','), cleaned.rfind('.')) {
        (Some(c_idx), Some(d_idx)) => {
            if c_idx > d_idx {
                // European thousands `.` and decimal `,` (e.g. `1.234,56`)
                cleaned.replace('.', "").replace(',', ".")
            } else {
                // English thousands `,` and decimal `.` (e.g. `1,234.56`)
                cleaned.replace(',', "")
            }
        }
        (Some(c_idx), None) => {
            let after_len = cleaned.len().saturating_sub(c_idx + 1);
            // Exactly 3 digits after comma and multiple commas or leading digits -> thousands separator (`1,234`)
            if after_len == 3 && cleaned.matches(',').count() >= 1 && c_idx >= 1 {
                cleaned.replace(',', "")
            } else {
                // Decimal comma (e.g. `4,12`)
                cleaned.replace(',', ".")
            }
        }
        _ => cleaned.to_string(),
    };

    let val: f64 = normalized.parse().ok()?;
    if !val.is_finite() || val < 0.0 {
        return None;
    }

    let u = unit_raw
        .trim()
        .trim_matches(|c: char| matches!(c, '(' | ')' | '%' | '.' | ',' | ';'))
        .to_uppercase();
    let mult = match u.as_str() {
        "B" | "BYTE" | "BYTES" | "OCTET" | "OCTETS" => 1.0,
        "KB" | "KIB" | "KO" | "КБ" => 1024.0,
        "MB" | "MIB" | "MO" | "МБ" => 1024.0 * 1024.0,
        "GB" | "GIB" | "GO" | "ГБ" => 1024.0 * 1024.0 * 1024.0,
        "TB" | "TIB" | "TO" | "ТБ" => 1024.0 * 1024.0 * 1024.0 * 1024.0,
        _ => return None,
    };
    Some((val * mult) as u64)
}

/// Parses `vssadmin list shadowstorage` for a specific drive letter (e.g. `'C'`),
/// handling English & localized output, multiple volumes, and thousands separators (`1,234.56 MB`).
pub fn parse_vss_used_bytes_for_drive(stdout: &str, drive_letter: char) -> u64 {
    let target_tag = format!("({}:)", drive_letter.to_ascii_uppercase());
    let mut blocks: Vec<(Option<char>, Vec<&str>)> = Vec::new();
    let mut cur_vol: Option<char> = None;
    let mut cur_lines: Vec<&str> = Vec::new();

    for raw in stdout.lines() {
        let line = raw.trim();
        if line.is_empty() {
            if !cur_lines.is_empty() {
                blocks.push((cur_vol, std::mem::take(&mut cur_lines)));
                cur_vol = None;
            }
            continue;
        }
        // Detect volume header line containing `(X:)` (locale-independent!)
        if let Some(pos) = line.find(":)") {
            if pos >= 2 {
                let bytes = line.as_bytes();
                if bytes[pos - 2] == b'(' && bytes[pos - 1].is_ascii_alphabetic() {
                    let v = (bytes[pos - 1] as char).to_ascii_uppercase();
                    if cur_vol.is_none() {
                        cur_vol = Some(v);
                    }
                }
            }
        }
        cur_lines.push(line);
    }
    if !cur_lines.is_empty() {
        blocks.push((cur_vol, cur_lines));
    }

    let extract_used_from_lines = |lines: &[&str]| -> Option<u64> {
        // Prefer explicit English "used shadow copy storage" / "allocated shadow copy"
        for line in lines {
            let low = line.to_lowercase();
            if low.contains("used shadow copy storage") || low.contains("allocated shadow copy") {
                if let Some((_, after)) = line.split_once(':') {
                    let parts: Vec<&str> = after.split_whitespace().collect();
                    if parts.len() >= 2 {
                        if let Some(bytes) = parse_size_pair(parts[0], parts[1]) {
                            return Some(bytes);
                        }
                    }
                }
            }
        }
        // Localized fallback: first `Label: <number> <unit>` line with percentage `(...)`
        for line in lines {
            if let Some((_, after)) = line.split_once(':') {
                if after.contains('(') && after.contains('%') {
                    let parts: Vec<&str> = after.split_whitespace().collect();
                    if parts.len() >= 2 {
                        if let Some(bytes) = parse_size_pair(parts[0], parts[1]) {
                            return Some(bytes);
                        }
                    }
                }
            }
        }
        None
    };

    // Match the exact target drive block first
    for (vol, lines) in &blocks {
        if *vol == Some(drive_letter.to_ascii_uppercase())
            || lines
                .iter()
                .any(|l| l.to_ascii_uppercase().contains(&target_tag))
        {
            if let Some(b) = extract_used_from_lines(lines) {
                return b;
            }
        }
    }

    // Only fall back to the first block if NO volume header was present at all
    if blocks.iter().all(|(v, _)| v.is_none()) {
        if let Some((_, lines)) = blocks.first() {
            if let Some(b) = extract_used_from_lines(lines) {
                return b;
            }
        }
    }
    0
}

pub fn parse_vss_used_bytes(stdout: &str) -> u64 {
    parse_vss_used_bytes_for_drive(stdout, system_drive_letter())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ComponentStoreAnalysis {
    pub actual_size_bytes: u64,
    pub reclaimable_bytes: u64,
    pub cleanup_recommended: bool,
}

/// Parses `DISM /Online /Cleanup-Image /AnalyzeComponentStore` output to extract true
/// non-hardlink-double-counted Component Store size and reclaimable package bytes.
pub fn parse_dism_analyze_component_store(stdout: &str) -> Option<ComponentStoreAnalysis> {
    let mut actual: Option<u64> = None;
    let mut backups: Option<u64> = None;
    let mut cache_temp: Option<u64> = None;
    let mut cleanup_recommended = false;
    let mut ordered_sizes: Vec<u64> = Vec::new();

    for raw in stdout.lines() {
        let line = raw.trim();
        let Some((lhs, rhs)) = line.split_once(':') else {
            continue;
        };
        let lhs_low = lhs.trim().to_lowercase();
        let rhs_trim = rhs.trim();

        if lhs_low.contains("component store cleanup recommended") {
            let r = rhs_trim.to_lowercase();
            cleanup_recommended = r.starts_with("yes") || r == "true" || r == "ja" || r == "oui";
            continue;
        }

        let parts: Vec<&str> = rhs_trim.split_whitespace().collect();
        if parts.len() >= 2 {
            if let Some(sz) = parse_size_pair(parts[0], parts[1]) {
                ordered_sizes.push(sz);
                if lhs_low.contains("actual size of component store") {
                    actual = Some(sz);
                } else if lhs_low.contains("backups and disabled features") {
                    backups = Some(sz);
                } else if lhs_low.contains("cache and temporary data") {
                    cache_temp = Some(sz);
                }
            }
        }
    }

    // Localized fallback: DISM prints sizes in fixed table order:
    // [0] Windows Explorer Reported Size, [1] Actual Size, [2] Shared with Windows,
    // [3] Backups and Disabled Features, [4] Cache and Temporary Data
    let actual_size_bytes = actual.or_else(|| ordered_sizes.get(1).copied())?;
    let backups_bytes = backups
        .or_else(|| ordered_sizes.get(3).copied())
        .unwrap_or(0);
    let cache_bytes = cache_temp
        .or_else(|| ordered_sizes.get(4).copied())
        .unwrap_or(0);

    let reclaimable_bytes = if cleanup_recommended {
        backups_bytes.saturating_add(cache_bytes)
    } else {
        cache_bytes
    };

    Some(ComponentStoreAnalysis {
        actual_size_bytes,
        reclaimable_bytes: reclaimable_bytes.min(actual_size_bytes),
        cleanup_recommended,
    })
}

/// Inspects Windows "Hidden in System Data" consumers transparently (WinSxS via DISM AnalyzeComponentStore,
/// Shadow Copies, hiberfil.sys, pagefile.sys, swapfile.sys, Windows.old, Delivery Optimization,
/// Crash Dumps, Superseded Drivers, Windows\Installer). Results are cached for 60s in memory.
pub fn inspect_hidden_system_data() -> Vec<SystemDataItem> {
    if let Ok(guard) = cache_store().lock() {
        if let Some((ts, ref cached)) = *guard {
            if ts.elapsed() < SYSTEM_DATA_CACHE_TTL {
                return cached.clone();
            }
        }
    }

    let items = inspect_hidden_system_data_fresh();
    if let Ok(mut guard) = cache_store().lock() {
        *guard = Some((Instant::now(), items.clone()));
    }
    items
}

fn inspect_hidden_system_data_fresh() -> Vec<SystemDataItem> {
    let mut items = Vec::new();
    let drv = system_drive_letter();
    let drv_root = format!("{drv}:\\");
    let win_root = system_root_path();
    let elevated = is_elevated();

    // 1a. hiberfil.sys (distinct entry with optional reduced-mode action)
    let hiber_path = PathBuf::from(&drv_root).join("hiberfil.sys");
    if let Ok(meta) = fs::metadata(&hiber_path) {
        let sz = meta.len();
        if sz > 0 {
            let reclaim_hint = if sz >= 2 * 1024 * 1024 * 1024 {
                (sz * 4) / 10
            } else {
                0
            };
            items.push(SystemDataItem {
                id: "sys_hiberfil".to_string(),
                name_en: "Hibernation Image (hiberfil.sys)".to_string(),
                name_fa: "فایل تصویر Hibernation (hiberfil.sys)".to_string(),
                path_or_cmd: hiber_path.to_string_lossy().to_string(),
                size_bytes: sz,
                reclaimable_hint_bytes: reclaim_hint,
                verdict: SafetyVerdict::CheckFirst {
                    reason_en: "Never deleted directly — use `powercfg /h /type reduced` to shrink ~40% while keeping Fast Startup.".to_string(),
                    reason_fa: "هرگز مستقیم حذف نمی‌شود — با `powercfg /h /type reduced` می‌توان حدود ۴۰٪ حجم آن را با حفظ Fast Startup کاهش داد.".to_string(),
                },
                explanation_en: "Windows uses hiberfil.sys for Fast Startup and Hibernation. Switching to reduced mode keeps Fast Startup active while reclaiming gigabytes safely.".to_string(),
                explanation_fa: "ویندوز از hiberfil.sys برای شروع سریع و Hibernate استفاده می‌کند. حالت reduced ضمن حفظ Fast Startup فضای قابل‌توجهی آزاد می‌کند.".to_string(),
                action_kind: if reclaim_hint > 0 {
                    "hibernation_reduce".to_string()
                } else {
                    "info_only".to_string()
                },
            });
        }
    }

    // 1b. pagefile.sys (distinct kernel virtual memory entry)
    let page_path = PathBuf::from(&drv_root).join("pagefile.sys");
    if let Ok(meta) = fs::metadata(&page_path) {
        let sz = meta.len();
        if sz > 0 {
            items.push(SystemDataItem {
                id: "sys_pagefile".to_string(),
                name_en: "Virtual Memory Paging File (pagefile.sys)".to_string(),
                name_fa: "فایل حافظه مجازی ویندوز (pagefile.sys)".to_string(),
                path_or_cmd: page_path.to_string_lossy().to_string(),
                size_bytes: sz,
                reclaimable_hint_bytes: 0,
                verdict: SafetyVerdict::Protected {
                    reason_en: "Managed exclusively by the Windows Kernel — never deleted directly.".to_string(),
                    reason_fa: "به‌طور انحصاری توسط کرنل ویندوز مدیریت می‌شود — هرگز مستقیم حذف نمی‌شود.".to_string(),
                },
                explanation_en: "Windows uses pagefile.sys to back system RAM and capture crash dumps. Adjust only via System Properties → Performance → Virtual Memory.".to_string(),
                explanation_fa: "ویندوز از pagefile.sys برای پشتیبانی رم سیستم و ثبت کرش‌ها استفاده می‌کند.".to_string(),
                action_kind: "info_only".to_string(),
            });
        }
    }

    // 1c. swapfile.sys (distinct UWP/modern app swap entry)
    let swap_path = PathBuf::from(&drv_root).join("swapfile.sys");
    if let Ok(meta) = fs::metadata(&swap_path) {
        let sz = meta.len();
        if sz > 0 {
            items.push(SystemDataItem {
                id: "sys_swapfile".to_string(),
                name_en: "Modern App Swap File (swapfile.sys)".to_string(),
                name_fa: "فایل Swap برنامه‌های مدرن (swapfile.sys)".to_string(),
                path_or_cmd: swap_path.to_string_lossy().to_string(),
                size_bytes: sz,
                reclaimable_hint_bytes: 0,
                verdict: SafetyVerdict::Protected {
                    reason_en: "Reserved by Windows Memory Manager for Store/UWP app suspension.".to_string(),
                    reason_fa: "رزروشده توسط مدیر حافظه ویندوز برای برنامه‌های UWP/Store.".to_string(),
                },
                explanation_en: "Compact swap file used by Windows when suspending UWP/Microsoft Store applications.".to_string(),
                explanation_fa: "فایل Swap سبک مورد استفاده ویندوز هنگام تعلیق برنامه‌های Microsoft Store.".to_string(),
                action_kind: "info_only".to_string(),
            });
        }
    }

    // 2. Windows Component Store (WinSxS) — truthful DISM /AnalyzeComponentStore when elevated
    let winsxs_dir = win_root.join("WinSxS");
    if winsxs_dir.exists() {
        let analysis = if elevated {
            run_silent_with_timeout(
                "dism.exe",
                &["/Online", "/Cleanup-Image", "/AnalyzeComponentStore"],
                25_000,
            )
            .ok()
            .filter(|r| r.success)
            .and_then(|r| parse_dism_analyze_component_store(&r.stdout))
        } else {
            None
        };

        let (size_bytes, reclaimable_hint_bytes, detail_en, detail_fa) = match analysis {
            Some(a) => (
                a.actual_size_bytes,
                a.reclaimable_bytes,
                if a.cleanup_recommended {
                    "DISM reports superseded Windows Update backups can be safely compacted via `/StartComponentCleanup`."
                } else {
                    "Measured accurately via DISM `/AnalyzeComponentStore` (hardlinks excluded). Component Store is currently healthy."
                },
                if a.cleanup_recommended {
                    "ابزار DISM توصیه می‌کند نسخه‌های قدیمی آپدیت‌ها با دستور رسمی `/StartComponentCleanup` پاکسازی شوند."
                } else {
                    "حجم واقعی توسط DISM `/AnalyzeComponentStore` (بدون دوگانه‌شماری Hardlink) اندازه‌گیری شد و مخزن سالم است."
                },
            ),
            None => {
                // Non-admin fallback: avoid claiming a fabricated 20% reclaimable estimate!
                let approx = scan_directory_safe(&winsxs_dir, Some(2), 1).total_bytes;
                (
                    approx,
                    0,
                    "Contains core Windows files and superseded update backups. Run as Administrator for exact DISM Component Store analysis & cleanup.",
                    "شامل فایل‌های هسته و بکاپ آپدیت‌های ویندوز است. برای اندازه‌گیری دقیق و پاکسازی رسمی DISM با دسترسی مدیر اجرا کنید.",
                )
            }
        };

        items.push(SystemDataItem {
            id: "sys_winsxs".to_string(),
            name_en: "Windows Component Store (WinSxS)".to_string(),
            name_fa: "مخزن کامپوننت‌های ویندوز (WinSxS)".to_string(),
            path_or_cmd: "DISM /Online /Cleanup-Image /StartComponentCleanup".to_string(),
            size_bytes,
            reclaimable_hint_bytes,
            verdict: SafetyVerdict::Protected {
                reason_en: "Only official DISM /StartComponentCleanup may safely compact WinSxS.".to_string(),
                reason_fa: "فقط دستور رسمی DISM /StartComponentCleanup مجاز به پاکسازی ایمن WinSxS است.".to_string(),
            },
            explanation_en: detail_en.to_string(),
            explanation_fa: detail_fa.to_string(),
            action_kind: "dism_cleanup".to_string(),
        });
    }

    // 3. Volume Shadow Copies / System Restore Points (drive-scoped + locale-aware parser)
    let vss_bytes = if elevated {
        run_silent_with_timeout("vssadmin.exe", &["list", "shadowstorage"], 3000)
            .ok()
            .filter(|r| r.success)
            .map(|r| parse_vss_used_bytes_for_drive(&r.stdout, drv))
            .unwrap_or(0)
    } else {
        0
    };
    items.push(SystemDataItem {
        id: "sys_shadow_copies".to_string(),
        name_en: "System Restore Points & Shadow Copies".to_string(),
        name_fa: "نقاط بازیابی ویندوز (Shadow Copies)".to_string(),
        path_or_cmd: "vssadmin list shadowstorage".to_string(),
        size_bytes: vss_bytes,
        reclaimable_hint_bytes: 0,
        verdict: SafetyVerdict::CheckFirst {
            reason_en: "Always keep at least your newest Restore Point before freeing older snapshots.".to_string(),
            reason_fa: "همیشه حداقل جدیدترین نقطه بازیابی خود را حفظ کنید.".to_string(),
        },
        explanation_en: if elevated {
            "Snapshots used by Windows System Restore to roll back updates or driver issues.".to_string()
        } else {
            "Run as Administrator to measure exact Volume Shadow Copy storage usage.".to_string()
        },
        explanation_fa: if elevated {
            "اسنپ‌شات‌های بازیابی ویندوز برای بازگردانی تنظیمات پس از نصب درایور یا آپدیت.".to_string()
        } else {
            "برای اندازه‌گیری دقیق فضای Shadow Copies با دسترسی مدیر اجرا کنید.".to_string()
        },
        action_kind: "manage_restore_points".to_string(),
    });

    // 4. Previous Windows Installation (Windows.old)
    let win_old = PathBuf::from(&drv_root).join("Windows.old");
    if win_old.exists() {
        let st = scan_directory_safe(&win_old, Some(3), 1);
        items.push(SystemDataItem {
            id: "sys_windows_old".to_string(),
            name_en: "Previous Windows Installation (Windows.old)".to_string(),
            name_fa: format!("نسخه قبلی ویندوز ({drv}:\\Windows.old)"),
            path_or_cmd: win_old.to_string_lossy().to_string(),
            size_bytes: st.total_bytes,
            reclaimable_hint_bytes: st.total_bytes,
            verdict: SafetyVerdict::CheckFirst {
                reason_en: "Removing Windows.old prevents rolling back to your previous Windows build.".to_string(),
                reason_fa: "حذف Windows.old امکان بازگشت به نسخه قبلی ویندوز را از بین می‌برد.".to_string(),
            },
            explanation_en: "Created during a major Windows upgrade and auto-deleted by Windows after 10 days. Use Disk Cleanup (cleanmgr) to remove safely.".to_string(),
            explanation_fa: "هنگام ارتقای ویندوز ساخته می‌شود و پس از ۱۰ روز خودکار پاک می‌شود. برای حذف ایمن از Disk Cleanup استفاده کنید.".to_string(),
            action_kind: "clean_windows_old".to_string(),
        });
    }

    // 5. Delivery Optimization Cache
    let do_dir = win_root.join(
        r"ServiceProfiles\NetworkService\AppData\Local\Microsoft\Windows\DeliveryOptimization\Cache",
    );
    if do_dir.exists() {
        let st = scan_directory_safe(&do_dir, Some(3), 1);
        if st.total_bytes > 0 {
            items.push(SystemDataItem {
                id: "sys_delivery_opt".to_string(),
                name_en: "Delivery Optimization Update Cache".to_string(),
                name_fa: "کش بهینه‌سازی تحویل آپدیت ویندوز".to_string(),
                path_or_cmd: do_dir.to_string_lossy().to_string(),
                size_bytes: st.total_bytes,
                reclaimable_hint_bytes: st.total_bytes,
                verdict: SafetyVerdict::Safe,
                explanation_en: "Cached peer-to-peer Windows Update and Store chunks. Completely safe to clear.".to_string(),
                explanation_fa: "بخش‌های کش‌شده آپدیت ویندوز و Microsoft Store؛ پاکسازی آن کاملاً ایمن است.".to_string(),
                action_kind: "clean_delivery_opt".to_string(),
            });
        }
    }

    // 6. Kernel Crash Dumps (`MEMORY.DMP`, `Minidump`, `LiveKernelReports`)
    let mut dump_bytes = 0u64;
    let mem_dmp = win_root.join("MEMORY.DMP");
    if let Ok(m) = fs::metadata(&mem_dmp) {
        dump_bytes = dump_bytes.saturating_add(m.len());
    }
    for sub in ["Minidump", "LiveKernelReports"] {
        let d = win_root.join(sub);
        if d.exists() && d.is_dir() {
            dump_bytes = dump_bytes.saturating_add(scan_directory_safe(&d, Some(3), 1).total_bytes);
        }
    }
    if dump_bytes > 0 {
        items.push(SystemDataItem {
            id: "sys_crash_dumps".to_string(),
            name_en: "Kernel Crash Dumps (MEMORY.DMP / LiveKernelReports)".to_string(),
            name_fa: "فایل‌های گزارش کرش کرنل (MEMORY.DMP / LiveKernelReports)".to_string(),
            path_or_cmd: format!("{} ; {}", mem_dmp.display(), win_root.join("LiveKernelReports").display()),
            size_bytes: dump_bytes,
            reclaimable_hint_bytes: dump_bytes,
            verdict: SafetyVerdict::Safe,
            explanation_en: "Memory dumps saved after BSOD or live kernel watchdog events. Safe to clear once troubleshooting is finished.".to_string(),
            explanation_fa: "دامپ‌های حافظه ثبت‌شده پس از صفحه آبی یا خطای کرنل؛ پس از عیب‌یابی کاملاً ایمن برای پاکسازی هستند.".to_string(),
            action_kind: "clean_crash_dumps".to_string(),
        });
    }

    // 7. Superseded Third-Party Driver Packages in DriverStore (`pnputil`)
    let superseded_drivers = crate::scanners::core_health::scan_superseded_driver_packages();
    if !superseded_drivers.is_empty() {
        let drv_bytes: u64 = superseded_drivers.iter().map(|d| d.estimated_bytes).sum();
        items.push(SystemDataItem {
            id: "sys_driver_store".to_string(),
            name_en: format!("Superseded Third-Party Drivers ({} old packages)", superseded_drivers.len()),
            name_fa: format!("درایورهای قدیمی جایگزین‌شده ({} بسته قدیمی)", superseded_drivers.len()),
            path_or_cmd: "pnputil /delete-driver oemXX.inf".to_string(),
            size_bytes: drv_bytes,
            reclaimable_hint_bytes: drv_bytes,
            verdict: SafetyVerdict::CheckFirst {
                reason_en: "Only older, unbound third-party driver versions are removed (active & newest versions are strictly preserved).".to_string(),
                reason_fa: "تنها نسخه‌های قدیمی و غیرمتصل درایورها حذف می‌شوند (نسخه‌های فعال و جدیدتر کاملاً حفظ می‌شوند).".to_string(),
            },
            explanation_en: "Windows DriverStore keeps previous GPU/chipset driver versions after upgrades. Removing unbound superseded versions reclaims space safely via pnputil.".to_string(),
            explanation_fa: "مخزن DriverStore ویندوز پس از هر آپدیت درایور، نسخه‌های قبلی را نگه می‌دارد که حذف نسخه‌های بلااستفاده فضای دیسک را آزاد می‌کند.".to_string(),
            action_kind: "clean_driver_store".to_string(),
        });
    }

    // 8. Windows\Installer (explicitly Protected + explained!)
    let inst_dir = win_root.join("Installer");
    if inst_dir.exists() {
        let st = scan_directory_safe(&inst_dir, Some(2), 1);
        if st.total_bytes > 0 {
            items.push(SystemDataItem {
                id: "sys_installer".to_string(),
                name_en: "Windows Installer Cache (Protected)".to_string(),
                name_fa: "کش نصب‌کننده ویندوز Windows\\Installer (محافظت‌شده)".to_string(),
                path_or_cmd: inst_dir.to_string_lossy().to_string(),
                size_bytes: st.total_bytes,
                reclaimable_hint_bytes: 0,
                verdict: SafetyVerdict::Protected {
                    reason_en: "Required by Windows to repair, update, and cleanly uninstall installed apps.".to_string(),
                    reason_fa: "موردنیاز ویندوز برای آپدیت، تعمیر و حذف صحیح برنامه‌های نصب‌شده.".to_string(),
                },
                explanation_en: "WinMedic intentionally protects this directory because deleting .msi/.msp files breaks future app updates and uninstallers.".to_string(),
                explanation_fa: "WinMedic به‌عمد این پوشه را محافظت می‌کند زیرا حذف فایل‌های .msi باعث خرابی آپدیت و Uninstall برنامه‌ها می‌شود.".to_string(),
                action_kind: "info_only".to_string(),
            });
        }
    }

    items.sort_by_key(|a| std::cmp::Reverse(a.size_bytes));
    items
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_vss_used_bytes_thousands_commas_and_multi_volume() {
        let multi_vol = "\
vssadmin 1.1 - Volume Shadow Copy Service administrative command-line tool
Shadow Copy Storage association
   For volume: (D:)\\\\?\\Volume{1111}\\
   Shadow Copy Storage volume: (D:)\\\\?\\Volume{1111}\\
   Used Shadow Copy Storage space: 9.50 GB (1%)
   Allocated Shadow Copy Storage space: 10.00 GB (2%)

Shadow Copy Storage association
   For volume: (C:)\\\\?\\Volume{2222}\\
   Shadow Copy Storage volume: (C:)\\\\?\\Volume{2222}\\
   Used Shadow Copy Storage space: 1,234.56 MB (1%)
   Allocated Shadow Copy Storage space: 2,048 MB (2%)
";
        let c_bytes = parse_vss_used_bytes_for_drive(multi_vol, 'C');
        let expected_c = (1234.56_f64 * 1024.0 * 1024.0) as u64;
        assert!((c_bytes as i64 - expected_c as i64).abs() < 4096);

        let d_bytes = parse_vss_used_bytes_for_drive(multi_vol, 'D');
        let expected_d = (9.50_f64 * 1024.0 * 1024.0 * 1024.0) as u64;
        assert!((d_bytes as i64 - expected_d as i64).abs() < 4096);

        // European decimal comma (German locale)
        let de_out = "\
Schattenkopie-Speicherassoziation
   Für Volume: (C:)\\\\?\\Volume{2222}\\
   Verwendeter Schattenkopie-Speicherbereich: 4,25 GB (1%)
";
        let de_bytes = parse_vss_used_bytes_for_drive(de_out, 'C');
        let expected_de = (4.25_f64 * 1024.0 * 1024.0 * 1024.0) as u64;
        assert!((de_bytes as i64 - expected_de as i64).abs() < 4096);
    }

    #[test]
    fn test_parse_dism_analyze_component_store() {
        let sample = "\
Deployment Image Servicing and Management tool
Version: 10.0.26100.1

Component Store (WinSxS) information:

Windows Explorer Reported Size of Component Store : 12.40 GB

Actual Size of Component Store : 8.50 GB

    Shared with Windows : 6.80 GB
    Backups and Disabled Features : 1.50 GB
    Cache and Temporary Data : 200.00 MB

Date of Last Cleanup : 2026-10-01 12:00:00

Number of Reclaimable Packages : 4
Component Store Cleanup Recommended : Yes
";
        let parsed = parse_dism_analyze_component_store(sample).expect("must parse DISM analysis");
        assert!(parsed.cleanup_recommended);
        let exp_actual = (8.50_f64 * 1024.0 * 1024.0 * 1024.0) as u64;
        let exp_reclaim = (1.50_f64 * 1024.0 * 1024.0 * 1024.0) as u64
            + (200.0_f64 * 1024.0 * 1024.0) as u64;
        assert!((parsed.actual_size_bytes as i64 - exp_actual as i64).abs() < 4096);
        assert!((parsed.reclaimable_bytes as i64 - exp_reclaim as i64).abs() < 4096);
    }
}
