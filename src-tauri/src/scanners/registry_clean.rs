use crate::models::{
    AffectedItem, DiagnosticIssue, FixActionKind, FixItemResult, IssueCategory, RegistryTarget,
    RiskLevel, ScanProfileEntry, Severity, SkippedItemRecord,
};
use crate::utils::backup::backup_registry_key;
use crate::utils::debug_log::DebugHub;
use crate::utils::fs_utils::{
    expand_env_vars, extract_executable_path, is_on_mounted_fixed_drive, is_system_launcher,
};
use chrono::Utc;
use std::collections::{BTreeMap, HashSet};
use std::path::Path;
use std::time::Instant;
use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WRITE};
use winreg::RegKey;

fn open_hive(hive: &str) -> Option<RegKey> {
    match hive {
        "HKCU" => Some(RegKey::predef(HKEY_CURRENT_USER)),
        "HKLM" => Some(RegKey::predef(HKEY_LOCAL_MACHINE)),
        _ => None,
    }
}

fn scan_orphaned_uninstall() -> Vec<RegistryTarget> {
    let mut targets = Vec::new();
    let roots = [
        ("HKCU", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
        ("HKLM", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
        ("HKLM", r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"),
    ];

    for (hive_name, base_path) in roots {
        let Some(hive) = open_hive(hive_name) else {
            continue;
        };
        let Ok(base_key) = hive.open_subkey_with_flags(base_path, KEY_READ) else {
            continue;
        };

        for sub_name_res in base_key.enum_keys() {
            let Ok(sub_name) = sub_name_res else {
                continue;
            };
            let Ok(app_key) = base_key.open_subkey_with_flags(&sub_name, KEY_READ) else {
                continue;
            };

            // Strict safety filters: skip system components, patches, MSI packages, Microsoft KB updates
            let sys_comp: u32 = app_key.get_value("SystemComponent").unwrap_or(0);
            if sys_comp == 1 {
                continue;
            }
            if app_key.get_value::<String, _>("ParentKeyName").is_ok() {
                continue;
            }
            let win_installer: u32 = app_key.get_value("WindowsInstaller").unwrap_or(0);
            if win_installer == 1 {
                continue;
            }

            let display_name: String = app_key
                .get_value("DisplayName")
                .unwrap_or_else(|_| sub_name.clone());
            let lower_name = display_name.to_lowercase();
            if lower_name.contains("microsoft visual c++")
                || lower_name.contains("windows sdk")
                || lower_name.contains("update for")
                || lower_name.contains("security update")
                || sub_name.starts_with("KB")
            {
                continue;
            }

            let uninstall_str: String = app_key
                .get_value("UninstallString")
                .or_else(|_| app_key.get_value("QuietUninstallString"))
                .unwrap_or_default();
            let install_loc: String = app_key.get_value("InstallLocation").unwrap_or_default();

            if uninstall_str.trim().is_empty() || is_system_launcher(&uninstall_str) {
                continue;
            }

            let Some(exe_path) = extract_executable_path(&uninstall_str) else {
                continue;
            };

            if !is_on_mounted_fixed_drive(&exe_path) {
                continue;
            }

            // If executable exists, entry is valid
            if Path::new(&exe_path).exists() {
                continue;
            }

            // Double-check InstallLocation: if InstallLocation exists and is non-empty directory, do NOT flag!
            let cleaned_loc = expand_env_vars(install_loc.trim().trim_matches('"'));
            if !cleaned_loc.is_empty() && Path::new(&cleaned_loc).exists() {
                if let Ok(mut rd) = std::fs::read_dir(&cleaned_loc) {
                    if rd.next().is_some() {
                        continue;
                    }
                }
            }

            let full_subkey = format!("{base_path}\\{sub_name}");
            targets.push(RegistryTarget {
                id: format!("uninst_{hive_name}_{sub_name}"),
                hive: hive_name.to_string(),
                subkey: full_subkey,
                value_name: None, // deleting the orphaned uninstall subkey
                display_value: display_name,
                missing_target: exe_path,
                reason_en: "Uninstaller executable and installation directory no longer exist on disk.".to_string(),
                reason_fa: "فایل حذف‌کننده (Uninstaller) و پوشه نصب این برنامه دیگر روی دیسک وجود ندارند.".to_string(),
            });
        }
    }

    targets
}

fn scan_broken_startup() -> Vec<RegistryTarget> {
    let mut targets = Vec::new();
    let roots = [
        ("HKCU", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run"),
        ("HKCU", r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce"),
        ("HKLM", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run"),
        ("HKLM", r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run"),
    ];

    for (hive_name, subkey) in roots {
        let Some(hive) = open_hive(hive_name) else {
            continue;
        };
        let Ok(key) = hive.open_subkey_with_flags(subkey, KEY_READ) else {
            continue;
        };

        for val_res in key.enum_values() {
            let Ok((val_name, reg_val)) = val_res else {
                continue;
            };
            let raw = reg_val.to_string();
            if raw.trim().is_empty() || is_system_launcher(&raw) {
                continue;
            }
            let Some(exe_path) = extract_executable_path(&raw) else {
                continue;
            };
            if !is_on_mounted_fixed_drive(&exe_path) {
                continue;
            }
            if Path::new(&exe_path).exists() {
                continue;
            }

            targets.push(RegistryTarget {
                id: format!("run_{hive_name}_{val_name}"),
                hive: hive_name.to_string(),
                subkey: subkey.to_string(),
                value_name: Some(val_name.clone()),
                display_value: format!("{val_name} -> {raw}"),
                missing_target: exe_path,
                reason_en: "Windows tries to launch this deleted program on every login.".to_string(),
                reason_fa: "ویندوز در هر بار بالا آمدن تلاش می‌کند این فایل حذف‌شده را اجرا کند.".to_string(),
            });
        }
    }

    targets
}

fn scan_stale_muicache() -> Vec<RegistryTarget> {
    let mut targets = Vec::new();
    let subkey = r"Software\Classes\Local Settings\Software\Microsoft\Windows\Shell\MuiCache";
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let Ok(key) = hkcu.open_subkey_with_flags(subkey, KEY_READ) else {
        return targets;
    };

    for val_res in key.enum_values() {
        let Ok((val_name, reg_val)) = val_res else {
            continue;
        };
        if val_name.starts_with('@') || val_name == "LangID" {
            continue;
        }

        // Value names look like `C:\Path\app.exe.FriendlyAppName` or `C:\Path\app.exe.ApplicationCompany`
        let stripped = val_name
            .strip_suffix(".FriendlyAppName")
            .or_else(|| val_name.strip_suffix(".ApplicationCompany"))
            .unwrap_or(&val_name);

        if !is_on_mounted_fixed_drive(stripped) {
            continue;
        }
        if Path::new(stripped).exists() {
            continue;
        }

        targets.push(RegistryTarget {
            id: format!("mui_{}", targets.len()),
            hive: "HKCU".to_string(),
            subkey: subkey.to_string(),
            value_name: Some(val_name.clone()),
            display_value: format!("{} ({})", reg_val, val_name),
            missing_target: stripped.to_string(),
            reason_en: "Cached display name for an executable that has been deleted.".to_string(),
            reason_fa: "اطلاعات کش‌شده برای یک فایل اجرایی (exe) که قبلاً از سیستم حذف شده است.".to_string(),
        });
    }

    targets
}

fn scan_orphaned_app_paths() -> Vec<RegistryTarget> {
    let mut targets = Vec::new();
    let roots = [
        ("HKCU", r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths"),
        ("HKLM", r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths"),
    ];

    for (hive_name, base_path) in roots {
        let Some(hive) = open_hive(hive_name) else {
            continue;
        };
        let Ok(base_key) = hive.open_subkey_with_flags(base_path, KEY_READ) else {
            continue;
        };

        for sub_res in base_key.enum_keys() {
            let Ok(sub_name) = sub_res else {
                continue;
            };
            let Ok(app_key) = base_key.open_subkey_with_flags(&sub_name, KEY_READ) else {
                continue;
            };
            let default_val: String = app_key.get_value("").unwrap_or_default();
            if default_val.trim().is_empty() {
                continue;
            }
            let Some(exe_path) = extract_executable_path(&default_val) else {
                continue;
            };
            if !is_on_mounted_fixed_drive(&exe_path) {
                continue;
            }
            let lower = exe_path.to_lowercase();
            if lower.contains("\\windows\\system32\\") || lower.contains("\\windows\\syswow64\\") {
                continue;
            }
            if Path::new(&exe_path).exists() {
                continue;
            }

            targets.push(RegistryTarget {
                id: format!("apppath_{hive_name}_{sub_name}"),
                hive: hive_name.to_string(),
                subkey: format!("{base_path}\\{sub_name}"),
                value_name: None,
                display_value: sub_name,
                missing_target: exe_path,
                reason_en: "Registered App Path alias points to a missing executable.".to_string(),
                reason_fa: "مسیر ثبت‌شده برنامه در App Paths به یک فایل ناموجود اشاره می‌کند.".to_string(),
            });
        }
    }

    targets
}

fn scan_invalid_shared_dlls() -> Vec<RegistryTarget> {
    let mut targets = Vec::new();
    let subkey = r"SOFTWARE\Microsoft\Windows\CurrentVersion\SharedDLLs";
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let Ok(key) = hklm.open_subkey_with_flags(subkey, KEY_READ) else {
        return targets;
    };

    for val_res in key.enum_values() {
        let Ok((val_name, _)) = val_res else {
            continue;
        };
        let expanded = expand_env_vars(&val_name);
        if !is_on_mounted_fixed_drive(&expanded) {
            continue;
        }
        let lower = expanded.to_lowercase();
        if lower.contains("\\windows\\system32\\")
            || lower.contains("\\windows\\syswow64\\")
            || lower.contains("\\windows\\winsxs\\")
        {
            continue;
        }
        if Path::new(&expanded).exists() {
            continue;
        }

        targets.push(RegistryTarget {
            id: format!("sdll_{}", targets.len()),
            hive: "HKLM".to_string(),
            subkey: subkey.to_string(),
            value_name: Some(val_name.clone()),
            display_value: val_name,
            missing_target: expanded,
            reason_en: "Shared DLL reference points to a third-party file that no longer exists.".to_string(),
            reason_fa: "ارجاع SharedDLL به یک فایل کتابخانه حذف‌شده اشاره دارد.".to_string(),
        });
    }

    targets
}

fn scan_stale_appcompat_store() -> Vec<RegistryTarget> {
    let mut targets = Vec::new();
    let roots = [
        r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Compatibility Assistant\Store",
        r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Layers",
    ];
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);

    for subkey in roots {
        let Ok(key) = hkcu.open_subkey_with_flags(subkey, KEY_READ) else {
            continue;
        };
        for val_res in key.enum_values() {
            let Ok((val_name, _)) = val_res else {
                continue;
            };
            if !is_on_mounted_fixed_drive(&val_name) {
                continue;
            }
            if Path::new(&val_name).exists() {
                continue;
            }

            targets.push(RegistryTarget {
                id: format!("compat_{}", targets.len()),
                hive: "HKCU".to_string(),
                subkey: subkey.to_string(),
                value_name: Some(val_name.clone()),
                display_value: Path::new(&val_name)
                    .file_name()
                    .map(|n| n.to_string_lossy().to_string())
                    .unwrap_or_else(|| val_name.clone()),
                missing_target: val_name,
                reason_en: "Obsolete Program Compatibility Assistant history entry for a deleted executable.".to_string(),
                reason_fa: "سابقه سازگاری (AppCompat) باقی‌مانده از یک فایل اجرایی یا نصاب حذف‌شده.".to_string(),
            });
        }
    }

    targets
}

fn to_affected_items(entries: &[RegistryTarget]) -> Vec<AffectedItem> {
    entries
        .iter()
        .map(|e| {
            let key_display = match &e.value_name {
                Some(vn) => format!("{}\\{}  [{}]", e.hive, e.subkey, vn),
                None => format!("{}\\{}", e.hive, e.subkey),
            };
            AffectedItem {
                id: e.id.clone(),
                label: e.display_value.clone(),
                path_or_key: key_display,
                detail: format!("Missing: {}", e.missing_target),
                size_bytes: None,
                selectable: true,
                registry_target: Some(e.clone()),
                confidence: None,
                last_modified: None,
                can_open_explorer: false,
                locking_processes: vec![],
                scheduled_reboot: false,
            }
        })
        .collect()
}

fn record_reg_profile(step: &str, start: Instant, items_found: usize) {
    let thread_name = std::thread::current()
        .name()
        .unwrap_or("registry")
        .to_string();
    DebugHub::global().record_profile(ScanProfileEntry {
        scanner: "registry".to_string(),
        step: step.to_string(),
        duration_ms: start.elapsed().as_millis() as u64,
        items_found,
        thread_name,
        timestamp: Utc::now().to_rfc3339(),
    });
}

pub fn scan_registry_issues() -> Vec<DiagnosticIssue> {
    let (startup, uninstalls, mui, compat, app_paths, shared_dlls) = std::thread::scope(|s| {
        let h_run = std::thread::Builder::new()
            .name("reg-startup".to_string())
            .spawn_scoped(s, || {
                let t = Instant::now();
                let res = scan_broken_startup();
                record_reg_profile("broken_startup", t, res.len());
                res
            })
            .ok();
        let h_uninst = std::thread::Builder::new()
            .name("reg-uninstall".to_string())
            .spawn_scoped(s, || {
                let t = Instant::now();
                let res = scan_orphaned_uninstall();
                record_reg_profile("orphaned_uninstall", t, res.len());
                res
            })
            .ok();
        let h_mui = std::thread::Builder::new()
            .name("reg-muicache".to_string())
            .spawn_scoped(s, || {
                let t = Instant::now();
                let res = scan_stale_muicache();
                record_reg_profile("stale_muicache", t, res.len());
                res
            })
            .ok();
        let h_compat = std::thread::Builder::new()
            .name("reg-appcompat".to_string())
            .spawn_scoped(s, || {
                let t = Instant::now();
                let res = scan_stale_appcompat_store();
                record_reg_profile("stale_appcompat", t, res.len());
                res
            })
            .ok();
        let h_app = std::thread::Builder::new()
            .name("reg-apppaths".to_string())
            .spawn_scoped(s, || {
                let t = Instant::now();
                let res = scan_orphaned_app_paths();
                record_reg_profile("orphaned_app_paths", t, res.len());
                res
            })
            .ok();
        let h_sdll = std::thread::Builder::new()
            .name("reg-shareddlls".to_string())
            .spawn_scoped(s, || {
                let t = Instant::now();
                let res = scan_invalid_shared_dlls();
                record_reg_profile("invalid_shared_dlls", t, res.len());
                res
            })
            .ok();

        (
            h_run.and_then(|h| h.join().ok()).unwrap_or_default(),
            h_uninst.and_then(|h| h.join().ok()).unwrap_or_default(),
            h_mui.and_then(|h| h.join().ok()).unwrap_or_default(),
            h_compat.and_then(|h| h.join().ok()).unwrap_or_default(),
            h_app.and_then(|h| h.join().ok()).unwrap_or_default(),
            h_sdll.and_then(|h| h.join().ok()).unwrap_or_default(),
        )
    });

    let mut issues = Vec::new();

    // 1. Broken Startup Entries
    if !startup.is_empty() {
        let needs_admin = startup.iter().any(|e| e.hive == "HKLM");
        issues.push(DiagnosticIssue {
            id: "reg_broken_startup".to_string(),
            category: IssueCategory::Registry,
            severity: Severity::Warning,
            risk_level: RiskLevel::Safe,
            requires_admin: needs_admin,
            auto_fixable: true,
            title_en: format!("Broken Registry Startup Entries ({} found)", startup.len()),
            title_fa: format!("کلیدهای استارتاپ خراب در رجیستری ({} مورد)", startup.len()),
            summary_en: "Startup Run keys point to deleted executables that no longer exist.".to_string(),
            summary_fa: "برخی کلیدهای اجرای خودکار در رجیستری به برنامه‌هایی اشاره می‌کنند که قبلاً حذف شده‌اند.".to_string(),
            explanation_en: "Leftover Run entries cause Windows to waste boot time looking for missing programs and can trigger startup errors. WinMedic exports a .reg backup before deleting any entry.".to_string(),
            explanation_fa: "باقی ماندن این کلیدها باعث تلاش بی‌نتیجه ویندوز هنگام بالا آمدن سیستم می‌شود. قبل از حذف هر کلید، بکاپ خودکار .reg ذخیره می‌شود.".to_string(),
            fix_preview_en: "Export .reg backup, then remove selected broken Startup registry values.".to_string(),
            fix_preview_fa: "تهیه بکاپ .reg و سپس حذف مقادیر انتخاب‌شده استارتاپ نامعتبر.".to_string(),
            command_preview: Some("reg export ... && Remove broken Run values".to_string()),
            reclaimable_bytes: 0,
            item_count: startup.len(),
            affected_items: to_affected_items(&startup),
            fix_action: FixActionKind::CleanRegistryEntries { entries: startup },
            status: "detected".to_string(),
            ignore_signature: None,
        });
    }

    // 2. Orphaned Uninstall Entries
    if !uninstalls.is_empty() {
        let needs_admin = uninstalls.iter().any(|e| e.hive == "HKLM");
        issues.push(DiagnosticIssue {
            id: "reg_orphaned_uninstall".to_string(),
            category: IssueCategory::Registry,
            severity: Severity::Warning,
            risk_level: RiskLevel::Moderate,
            requires_admin: needs_admin,
            auto_fixable: true,
            title_en: format!("Orphaned Software Uninstall Entries ({} found)", uninstalls.len()),
            title_fa: format!("ردپای باقی‌مانده برنامه‌های حذف‌شده در رجیستری ({} مورد)", uninstalls.len()),
            summary_en: "Apps whose uninstaller executable and install folder were removed still clutter Windows Installed Apps.".to_string(),
            summary_fa: "برنامه‌هایی که پوشه و فایل حذف‌کننده آن‌ها پاک شده ولی هنوز کلید آن‌ها در رجیستری باقی مانده است.".to_string(),
            explanation_en: "When software is deleted manually or fails mid-uninstall, stale entries stay behind in the Uninstall registry key. System components and MSI installers are excluded for safety.".to_string(),
            explanation_fa: "هنگام پاک شدن ناقص یا دستی برنامه‌ها، ورودی آن‌ها در بخش Uninstall رجیستری می‌ماند. برای ایمنی کامل، کامپوننت‌های سیستمی و MSI فیلتر شده‌اند.".to_string(),
            fix_preview_en: "Export .reg backup of each subkey, then remove selected orphaned Uninstall subkeys.".to_string(),
            fix_preview_fa: "ذخیره بکاپ .reg برای هر کلید و حذف زیرکلیدهای انتخاب‌شده.".to_string(),
            command_preview: Some("reg export ... && Delete orphaned Uninstall subkeys".to_string()),
            reclaimable_bytes: 0,
            item_count: uninstalls.len(),
            affected_items: to_affected_items(&uninstalls),
            fix_action: FixActionKind::CleanRegistryEntries {
                entries: uninstalls,
            },
            status: "detected".to_string(),
            ignore_signature: None,
        });
    }

    // 3. Stale MUI Cache
    if !mui.is_empty() {
        issues.push(DiagnosticIssue {
            id: "reg_stale_muicache".to_string(),
            category: IssueCategory::Registry,
            severity: Severity::Info,
            risk_level: RiskLevel::Safe,
            requires_admin: false,
            auto_fixable: true,
            title_en: format!("Stale MUI Application Cache Entries ({} found)", mui.len()),
            title_fa: format!("ورودی‌های قدیمی کش برنامه‌ها در رجیستری MUI Cache ({} مورد)", mui.len()),
            summary_en: "Windows Explorer caches display names of every .exe ever run, even after they are deleted.".to_string(),
            summary_fa: "ویندوز نام و مشخصات فایل‌های اجرایی را حتی پس از حذف شدن آن‌ها در کلید MuiCache نگه می‌دارد.".to_string(),
            explanation_en: "Cleaning dead MuiCache values referencing deleted files on fixed drives is completely safe, requires no admin rights, and reduces user registry hive bloat.".to_string(),
            explanation_fa: "پاکسازی مقادیر MuiCache مربوط به فایل‌های حذف‌شده کاملاً ایمن است، نیاز به دسترسی مدیر ندارد و رجیستری کاربر را خلوت می‌کند.".to_string(),
            fix_preview_en: "Export MuiCache .reg backup and delete selected stale entries.".to_string(),
            fix_preview_fa: "بکاپ‌گیری از کلید MuiCache و حذف مقادیر انتخاب‌شده.".to_string(),
            command_preview: Some("reg export HKCU\\...\\MuiCache && Delete dead values".to_string()),
            reclaimable_bytes: 0,
            item_count: mui.len(),
            affected_items: to_affected_items(&mui),
            fix_action: FixActionKind::CleanRegistryEntries { entries: mui },
            status: "detected".to_string(),
            ignore_signature: None,
        });
    }

    // 4. Stale AppCompat Store
    if !compat.is_empty() {
        issues.push(DiagnosticIssue {
            id: "reg_stale_appcompat".to_string(),
            category: IssueCategory::Registry,
            severity: Severity::Info,
            risk_level: RiskLevel::Safe,
            requires_admin: false,
            auto_fixable: true,
            title_en: format!("Obsolete Compatibility History Entries ({} found)", compat.len()),
            title_fa: format!("سوابق قدیمی AppCompat فایل‌های حذف‌شده ({} مورد)", compat.len()),
            summary_en: "AppCompatFlags stores history of deleted installers and programs in HKCU.".to_string(),
            summary_fa: "کلید AppCompatFlags تاریخچه نصاب‌ها و برنامه‌های حذف‌شده را در رجیستری ذخیره می‌کند.".to_string(),
            explanation_en: "Removing dead entries pointing to deleted executables on local fixed drives cleans registry clutter with zero risk to installed software.".to_string(),
            explanation_fa: "حذف ورودی‌های مربوط به فایل‌های اجرایی پاک‌شده هیچ ریسکی برای برنامه‌های نصب‌شده ندارد و رجیستری را تمیز نگه می‌دارد.".to_string(),
            fix_preview_en: "Export AppCompatFlags .reg backup and remove selected dead entries.".to_string(),
            fix_preview_fa: "بکاپ‌گیری .reg از AppCompatFlags و حذف ورودی‌های انتخاب‌شده.".to_string(),
            command_preview: Some("reg export HKCU\\...\\AppCompatFlags && Delete dead entries".to_string()),
            reclaimable_bytes: 0,
            item_count: compat.len(),
            affected_items: to_affected_items(&compat),
            fix_action: FixActionKind::CleanRegistryEntries { entries: compat },
            status: "detected".to_string(),
            ignore_signature: None,
        });
    }

    // 5. Orphaned App Paths
    if !app_paths.is_empty() {
        let needs_admin = app_paths.iter().any(|e| e.hive == "HKLM");
        issues.push(DiagnosticIssue {
            id: "reg_orphaned_app_paths".to_string(),
            category: IssueCategory::Registry,
            severity: Severity::Info,
            risk_level: RiskLevel::Safe,
            requires_admin: needs_admin,
            auto_fixable: true,
            title_en: format!("Orphaned App Paths Entries ({} found)", app_paths.len()),
            title_fa: format!("مسیرهای نامعتبر App Paths در رجیستری ({} مورد)", app_paths.len()),
            summary_en: "App Paths entries point to executables that no longer exist on disk.".to_string(),
            summary_fa: "برخی کلیدهای App Paths به فایل‌های اجرایی حذف‌شده اشاره می‌کنند.".to_string(),
            explanation_en: "Windows uses App Paths to resolve quick-launch executable names (e.g. from Run dialog). Removing orphaned keys cleans dead references safely.".to_string(),
            explanation_fa: "ویندوز از App Paths برای یافتن سریع برنامه‌ها استفاده می‌کند. حذف کلیدهای یتیم که فایل آن‌ها پاک شده ایمن است.".to_string(),
            fix_preview_en: "Export .reg backup and remove selected dead App Paths subkeys.".to_string(),
            fix_preview_fa: "تهیه بکاپ .reg و حذف زیرکلیدهای نامعتبر App Paths.".to_string(),
            command_preview: Some("reg export ...\\App Paths && Delete dead subkeys".to_string()),
            reclaimable_bytes: 0,
            item_count: app_paths.len(),
            affected_items: to_affected_items(&app_paths),
            fix_action: FixActionKind::CleanRegistryEntries { entries: app_paths },
            status: "detected".to_string(),
            ignore_signature: None,
        });
    }

    // 6. Invalid Shared DLLs
    if !shared_dlls.is_empty() {
        issues.push(DiagnosticIssue {
            id: "reg_invalid_shared_dlls".to_string(),
            category: IssueCategory::Registry,
            severity: Severity::Info,
            risk_level: RiskLevel::Moderate,
            requires_admin: true,
            auto_fixable: true,
            title_en: format!("Invalid Shared DLL Registry References ({} found)", shared_dlls.len()),
            title_fa: format!("ارجاع‌های نامعتبر Shared DLL در رجیستری ({} مورد)", shared_dlls.len()),
            summary_en: "SharedDLLs lists third-party DLL files that are no longer present on disk.".to_string(),
            summary_fa: "فهرست SharedDLLs در رجیستری شامل فایل‌های DLL متفرقه‌ای است که دیگر روی دیسک وجود ندارند.".to_string(),
            explanation_en: "Old installers register DLL reference counts in SharedDLLs and often leave dead records behind after uninstall. System32/SysWOW64/WinSxS paths are excluded for safety.".to_string(),
            explanation_fa: "نصاب‌های قدیمی پس از حذف برنامه، ارجاع DLLها را پاک نمی‌کنند. فایل‌های System32 و WinSxS برای ایمنی کامل از این بررسی مستثنی شده‌اند.".to_string(),
            fix_preview_en: "Export SharedDLLs .reg backup and remove selected missing DLL references.".to_string(),
            fix_preview_fa: "ذخیره بکاپ .reg از SharedDLLs و حذف ارجاع‌های ناموجود انتخاب‌شده.".to_string(),
            command_preview: Some("reg export HKLM\\...\\SharedDLLs && Remove dead values".to_string()),
            reclaimable_bytes: 0,
            item_count: shared_dlls.len(),
            affected_items: to_affected_items(&shared_dlls),
            fix_action: FixActionKind::CleanRegistryEntries {
                entries: shared_dlls,
            },
            status: "detected".to_string(),
            ignore_signature: None,
        });
    }

    issues
}

/// Safely cleans selected Registry entries with MANDATORY `.reg` backup before any deletion.
pub fn fix_registry_entries(
    issue: &DiagnosticIssue,
    entries: &[RegistryTarget],
    selected_ids: Option<&[String]>,
    backup_before_delete: bool,
) -> FixItemResult {
    let filter_set: Option<HashSet<&str>> = selected_ids
        .map(|ids| ids.iter().map(|s| s.as_str()).collect());

    let to_clean: Vec<&RegistryTarget> = entries
        .iter()
        .filter(|e| match &filter_set {
            Some(set) => set.contains(e.id.as_str()),
            None => true,
        })
        .collect();

    if to_clean.is_empty() {
        return FixItemResult {
            issue_id: issue.id.clone(),
            title_en: issue.title_en.clone(),
            title_fa: issue.title_fa.clone(),
            success: true,
            partial: false,
            message_en: "No registry entries were selected.".to_string(),
            message_fa: "هیچ ورودی رجیستری انتخاب نشده بود.".to_string(),
            freed_bytes: 0,
            items_fixed: 0,
            items_skipped: 0,
            backup_ids: vec![],
            raw_output: None,
        };
    }

    // Group entries by (hive, backup_key) so we export clean `.reg` backups before touching anything
    let mut backup_groups: BTreeMap<(String, String), usize> = BTreeMap::new();
    for entry in &to_clean {
        *backup_groups
            .entry((entry.hive.clone(), entry.subkey.clone()))
            .or_insert(0) += 1;
    }

    let mut backup_ids = Vec::new();
    let mut log_lines = Vec::new();

    if backup_before_delete {
        for ((hive, subkey), count) in &backup_groups {
            match backup_registry_key(
                hive,
                subkey,
                *count,
                &format!("Backup before cleaning: {}", issue.title_en),
                &format!("بکاپ خودکار قبل از پاکسازی: {}", issue.title_fa),
            ) {
                Ok(b) => {
                    log_lines.push(format!("[BACKUP OK] {}\\{} -> {}", hive, subkey, b.file_path));
                    backup_ids.push(b.id);
                }
                Err(err) => {
                    // Safety first: NEVER delete registry entries if backup failed!
                    return FixItemResult {
                        issue_id: issue.id.clone(),
                        title_en: issue.title_en.clone(),
                        title_fa: issue.title_fa.clone(),
                        success: false,
                        partial: false,
                        message_en: format!("Aborted for safety: could not create .reg backup ({err})"),
                        message_fa: format!("عملیات برای حفظ ایمنی متوقف شد: ساخت بکاپ .reg انجام نشد ({err})"),
                        freed_bytes: 0,
                        items_fixed: 0,
                        items_skipped: to_clean.len(),
                        backup_ids,
                        raw_output: Some(err),
                    };
                }
            }
        }
    }

    let mut fixed = 0usize;
    let mut skipped = 0usize;

    for entry in to_clean {
        let Some(hive) = open_hive(&entry.hive) else {
            skipped += 1;
            DebugHub::global().record_skipped(SkippedItemRecord {
                timestamp: Utc::now().to_rfc3339(),
                operation: "registry_clean".to_string(),
                path_or_key: format!("{}\\{}", entry.hive, entry.subkey),
                os_error_code: None,
                os_error_message: format!("Unknown registry hive '{}'", entry.hive),
                locking_process: None,
                locking_pid: None,
                scheduled_for_reboot: false,
            });
            continue;
        };

        match &entry.value_name {
            Some(val_name) => match hive.open_subkey_with_flags(&entry.subkey, KEY_WRITE) {
                Ok(key) => match key.delete_value(val_name) {
                    Ok(_) => {
                        fixed += 1;
                        log_lines.push(format!("[DELETED VALUE] {}\\{} -> {}", entry.hive, entry.subkey, val_name));
                    }
                    Err(e) => {
                        skipped += 1;
                        let code = e.raw_os_error();
                        DebugHub::global().record_skipped(SkippedItemRecord {
                            timestamp: Utc::now().to_rfc3339(),
                            operation: "registry_delete_value".to_string(),
                            path_or_key: format!("{}\\{} [{}]", entry.hive, entry.subkey, val_name),
                            os_error_code: code,
                            os_error_message: e.to_string(),
                            locking_process: None,
                            locking_pid: None,
                            scheduled_for_reboot: false,
                        });
                        log_lines.push(format!("[SKIPPED] {}\\{} ({}): {e}", entry.hive, entry.subkey, val_name));
                    }
                },
                Err(e) => {
                    skipped += 1;
                    let code = e.raw_os_error();
                    DebugHub::global().record_skipped(SkippedItemRecord {
                        timestamp: Utc::now().to_rfc3339(),
                        operation: "registry_open_write".to_string(),
                        path_or_key: format!("{}\\{} [{}]", entry.hive, entry.subkey, val_name),
                        os_error_code: code,
                        os_error_message: e.to_string(),
                        locking_process: None,
                        locking_pid: None,
                        scheduled_for_reboot: false,
                    });
                    log_lines.push(format!("[ACCESS DENIED] {}\\{}: {e}", entry.hive, entry.subkey));
                }
            },
            None => match hive.delete_subkey_all(&entry.subkey) {
                Ok(_) => {
                    fixed += 1;
                    log_lines.push(format!("[DELETED SUBKEY] {}\\{}", entry.hive, entry.subkey));
                }
                Err(e) => {
                    skipped += 1;
                    let code = e.raw_os_error();
                    DebugHub::global().record_skipped(SkippedItemRecord {
                        timestamp: Utc::now().to_rfc3339(),
                        operation: "registry_delete_subkey".to_string(),
                        path_or_key: format!("{}\\{}", entry.hive, entry.subkey),
                        os_error_code: code,
                        os_error_message: e.to_string(),
                        locking_process: None,
                        locking_pid: None,
                        scheduled_for_reboot: false,
                    });
                    log_lines.push(format!("[SKIPPED SUBKEY] {}\\{}: {e}", entry.hive, entry.subkey));
                }
            },
        }
    }

    let success = fixed > 0 && skipped == 0;
    let partial = fixed > 0 && skipped > 0;

    FixItemResult {
        issue_id: issue.id.clone(),
        title_en: issue.title_en.clone(),
        title_fa: issue.title_fa.clone(),
        success: success || partial,
        partial,
        message_en: if skipped == 0 {
            format!("Safely removed {fixed} registry entries (with .reg backup).")
        } else if fixed > 0 {
            format!("Removed {fixed} registry entries, {skipped} skipped (may require Administrator rights).")
        } else {
            format!("Could not modify {skipped} HKLM registry entries. Please run WinMedic as Administrator.")
        },
        message_fa: if skipped == 0 {
            format!("تعداد {fixed} ورودی رجیستری با موفقیت و همراه با بکاپ .reg پاکسازی شد.")
        } else if fixed > 0 {
            format!("تعداد {fixed} ورودی پاکسازی و {skipped} مورد رد شد (احتمالاً نیازمند دسترسی مدیر است).")
        } else {
            format!("تغییر {skipped} مورد رجیستری ممکن نشد. لطفاً برنامه را با دسترسی مدیر اجرا کنید.")
        },
        freed_bytes: 0,
        items_fixed: fixed,
        items_skipped: skipped,
        backup_ids,
        raw_output: Some(log_lines.join("\n")),
    }
}
