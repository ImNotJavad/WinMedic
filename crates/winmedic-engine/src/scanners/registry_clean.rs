use crate::models::{
    AffectedItem, DiagnosticIssue, FixActionKind, FixItemResult, IssueCategory, RegistryTarget,
    RiskLevel, ScanProfileEntry, Severity, SkippedItemRecord,
};
use crate::utils::backup::{backup_registry_key_with_view, RegistryView};
use crate::utils::debug_log::DebugHub;
use crate::utils::fs_utils::{
    expand_env_vars, extract_executable_path, is_on_mounted_fixed_drive, is_system_launcher,
};
use chrono::Utc;
use std::collections::{BTreeMap, HashSet};
use std::path::Path;
use std::time::Instant;
use winreg::enums::{
    HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_32KEY, KEY_WOW64_64KEY, KEY_WRITE,
};
use winreg::RegKey;

fn open_hive(hive: &str) -> Option<RegKey> {
    match hive {
        "HKCU" => Some(RegKey::predef(HKEY_CURRENT_USER)),
        "HKLM" => Some(RegKey::predef(HKEY_LOCAL_MACHINE)),
        _ => None,
    }
}

fn wow64_access_flag(subkey: &str, view: RegistryView) -> u32 {
    if subkey.to_lowercase().contains("wow6432node") {
        KEY_WOW64_64KEY
    } else {
        match view {
            RegistryView::Reg32 => KEY_WOW64_32KEY,
            RegistryView::Auto | RegistryView::Reg64 => KEY_WOW64_64KEY,
        }
    }
}

fn registry_view_for_subkey(subkey: &str) -> RegistryView {
    // Subkeys using explicit `WOW6432Node` must use `/reg:64` to avoid double-redirection;
    // native 64-bit subkeys also use `/reg:64` explicitly.
    let _ = subkey;
    RegistryView::Reg64
}

fn open_subkey_view(
    hive: &RegKey,
    subkey: &str,
    access: u32,
    view: RegistryView,
) -> std::io::Result<RegKey> {
    hive.open_subkey_with_flags(subkey, access | wow64_access_flag(subkey, view))
}

/// Strictly identifies built-in Windows, SystemApps, System32, SysWOW64, WinSxS, WindowsApps,
/// and core Microsoft OS component paths that must NEVER be flagged as orphaned.
pub fn is_protected_system_path(path: &str) -> bool {
    let norm = path.trim().replace('/', "\\").to_lowercase();
    if norm.is_empty() {
        return true;
    }

    const PROTECTED_SEGMENTS: &[&str] = &[
        "\\windows\\system32\\",
        "\\windows\\syswow64\\",
        "\\windows\\winsxs\\",
        "\\windows\\systemapps\\",
        "\\windows\\immersivecontrolpanel\\",
        "\\windows\\servicing\\",
        "\\windows\\microsoft.net\\",
        "\\windows\\shellcomponents\\",
        "\\windows\\shellexperiences\\",
        "\\windows\\systemresources\\",
        "\\program files\\windowsapps\\",
        "\\program files\\windows defender\\",
        "\\program files\\windows nt\\",
        "\\program files\\windows mail\\",
        "\\program files\\windows media player\\",
        "\\program files\\windows photo viewer\\",
        "\\program files\\windows sidebar\\",
        "\\program files\\windows security\\",
        "\\program files\\windows powershell\\",
        "\\program files\\internet explorer\\",
        "\\program files\\common files\\microsoft shared\\",
        "\\program files (x86)\\windows",
        "\\program files (x86)\\internet explorer\\",
        "\\program files (x86)\\common files\\microsoft shared\\",
        "\\programdata\\microsoft\\windows defender\\",
        "\\appdata\\local\\microsoft\\windowsapps\\",
    ];

    if PROTECTED_SEGMENTS.iter().any(|seg| norm.contains(seg)) {
        return true;
    }

    const PROTECTED_SUFFIXES: &[&str] = &[
        "\\windows\\system32",
        "\\windows\\syswow64",
        "\\windows\\winsxs",
        "\\windows\\systemapps",
        "\\windows\\explorer.exe",
        "\\windows\\regedit.exe",
        "\\windows\\notepad.exe",
        "\\windows\\hh.exe",
        "\\windows\\winhlp32.exe",
        "\\windows\\splwow64.exe",
        "\\windows\\bfsvc.exe",
        "\\windows\\write.exe",
    ];

    PROTECTED_SUFFIXES.iter().any(|suf| norm.ends_with(suf))
}

/// Checks whether a target file/path exists on disk, accounting for UWP `IO_REPARSE_TAG_APPEXECLINK`
/// (where `Path::exists()` can return `false` while `symlink_metadata()` returns `Ok`) and
/// ACL-protected paths (where `PermissionDenied` means the entry exists and must not be flagged).
pub fn target_path_exists(path: &str) -> bool {
    let p = Path::new(path);
    if p.exists() {
        return true;
    }
    match std::fs::symlink_metadata(p) {
        Ok(_) => true,
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => true,
        Err(_) => false,
    }
}

fn view_tag_for_path(path: &str) -> &'static str {
    if path.to_lowercase().contains("wow6432node") {
        "wow32"
    } else {
        "64"
    }
}

fn make_uninstall_id(hive: &str, base_path: &str, sub_name: &str) -> String {
    let view = view_tag_for_path(base_path);
    format!("uninst_{hive}_{view}_{sub_name}")
}

fn make_run_id(hive: &str, subkey: &str, val_name: &str) -> String {
    let lower = subkey.to_lowercase();
    let is_wow = lower.contains("wow6432node");
    let is_once = lower.ends_with("\\runonce");
    let scope = match (is_wow, is_once) {
        (false, false) => "run64",
        (false, true) => "runonce64",
        (true, false) => "run32",
        (true, true) => "runonce32",
    };
    format!("run_{hive}_{scope}_{val_name}")
}

fn make_apppath_id(hive: &str, base_path: &str, sub_name: &str) -> String {
    let view = view_tag_for_path(base_path);
    format!("apppath_{hive}_{view}_{sub_name}")
}

/// Parses a `MuiCache` value name into its underlying file path, stripping `.FriendlyAppName` /
/// `.ApplicationCompany` and trailing resource suffixes like `,-101` or `,0` while preserving
/// legitimate commas inside folder names (e.g. `C:\Acme, Inc\app.exe`).
pub fn parse_muicache_target_path(val_name: &str) -> Option<String> {
    let trimmed = val_name.trim();
    if trimmed.is_empty()
        || trimmed.starts_with('@')
        || trimmed.eq_ignore_ascii_case("LangID")
    {
        return None;
    }

    let without_prop = trimmed
        .strip_suffix(".FriendlyAppName")
        .or_else(|| trimmed.strip_suffix(".ApplicationCompany"))
        .unwrap_or(trimmed);

    // Strip trailing `,-<resid>` or `,<resid>` resource ID suffix (e.g. `shell.dll,-101`)
    let without_resid = if let Some((before, after)) = without_prop.rsplit_once(',') {
        let idx = after.trim();
        let digits = idx.strip_prefix('-').unwrap_or(idx);
        if !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()) {
            before.trim()
        } else {
            without_prop
        }
    } else {
        without_prop
    };

    let expanded = expand_env_vars(without_resid.trim().trim_matches('"'));
    let cleaned = expanded.trim().to_string();
    if cleaned.is_empty() {
        None
    } else {
        Some(cleaned)
    }
}

/// Parses a Windows Firewall rule value string (pipe-delimited `k=v` pairs) and extracts
/// `(expanded_app_path, rule_name)` if it belongs to a non-system, non-UWP third-party executable.
pub fn parse_firewall_rule_app(rule_data: &str) -> Option<(String, Option<String>)> {
    let mut app_raw: Option<&str> = None;
    let mut rule_name: Option<String> = None;

    for part in rule_data.split('|') {
        let p = part.trim();
        if p.len() >= 4 && p[..4].eq_ignore_ascii_case("app=") {
            app_raw = Some(p[4..].trim());
        } else if p.len() >= 5 && p[..5].eq_ignore_ascii_case("name=") {
            rule_name = Some(p[5..].trim().to_string());
        } else if (p.len() >= 9 && p[..9].eq_ignore_ascii_case("apppkgid="))
            || (p.len() >= 6 && p[..6].eq_ignore_ascii_case("luown="))
        {
            // UWP / Store AppContainer rule — never flag
            return None;
        }
    }

    // Built-in localized Windows Firewall rules use `@FirewallAPI.dll,-...` or `@{Microsoft...}`
    if let Some(ref name) = rule_name {
        if name.starts_with('@') {
            return None;
        }
    }

    let raw = app_raw?;
    if raw.is_empty() || raw.eq_ignore_ascii_case("system") {
        return None;
    }

    let expanded = expand_env_vars(raw.trim_matches('"'));
    if !is_on_mounted_fixed_drive(&expanded) || is_protected_system_path(&expanded) {
        return None;
    }

    Some((expanded, rule_name))
}

/// Extracts a third-party executable path from a File Association `shell\open\command` string,
/// returning `None` for system launchers, protected OS paths, or non-fixed drives.
pub fn parse_file_assoc_command_target(cmd: &str) -> Option<String> {
    let trimmed = cmd.trim();
    if trimmed.is_empty() || is_system_launcher(trimmed) {
        return None;
    }
    let exe_path = extract_executable_path(trimmed)?;
    if !is_on_mounted_fixed_drive(&exe_path) || is_protected_system_path(&exe_path) {
        return None;
    }
    Some(exe_path)
}

/// TOCTOU guard: re-verifies right before deletion that the target referenced by `entry`
/// is STILL missing (and still on a mounted fixed drive and not a protected OS path).
pub fn is_toctou_entry_still_missing(entry: &RegistryTarget) -> bool {
    let target = entry.missing_target.trim();
    if target.is_empty() {
        return false;
    }

    // Special format for StartupApproved entries pointing to a missing Run/Run32 registry value:
    // `REG:<HIVE>\<SUBKEY> [<VALUE_NAME>]`
    if let Some(rest) = target.strip_prefix("REG:") {
        let Some((hive_and_key, val_bracket)) = rest.rsplit_once(" [") else {
            return false;
        };
        let Some(val_name) = val_bracket.strip_suffix(']') else {
            return false;
        };
        let Some((hive_name, subkey)) = hive_and_key.split_once('\\') else {
            return false;
        };
        let Some(hive) = open_hive(hive_name) else {
            return false;
        };
        let Ok(key) = open_subkey_view(&hive, subkey, KEY_READ, registry_view_for_subkey(subkey))
        else {
            // Run key itself does not exist -> value is indeed missing
            return true;
        };
        return key.get_raw_value(val_name).is_err();
    }

    if !is_on_mounted_fixed_drive(target) || is_protected_system_path(target) {
        return false;
    }
    !target_path_exists(target)
}

fn scan_orphaned_uninstall() -> Vec<RegistryTarget> {
    let mut targets = Vec::new();
    let roots = [
        (
            "HKCU",
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
            RegistryView::Reg64,
        ),
        (
            "HKLM",
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
            RegistryView::Reg64,
        ),
        (
            "HKLM",
            r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
            RegistryView::Reg64,
        ),
    ];

    for (hive_name, base_path, view) in roots {
        let Some(hive) = open_hive(hive_name) else {
            continue;
        };
        let Ok(base_key) = open_subkey_view(&hive, base_path, KEY_READ, view) else {
            continue;
        };

        for sub_name_res in base_key.enum_keys() {
            let Ok(sub_name) = sub_name_res else {
                continue;
            };
            let Ok(app_key) = open_subkey_view(&base_key, &sub_name, KEY_READ, view) else {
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
            let display_icon: String = app_key.get_value("DisplayIcon").unwrap_or_default();

            if uninstall_str.trim().is_empty() || is_system_launcher(&uninstall_str) {
                continue;
            }

            let Some(exe_path) = extract_executable_path(&uninstall_str) else {
                continue;
            };

            if !is_on_mounted_fixed_drive(&exe_path) || is_protected_system_path(&exe_path) {
                continue;
            }

            // If uninstaller executable exists, entry is valid
            if target_path_exists(&exe_path) {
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

            // Triple-check DisplayIcon: if DisplayIcon points to an existing non-system binary/icon,
            // the application is still installed (do NOT flag!).
            if !display_icon.trim().is_empty() {
                if let Some(icon_path) = extract_executable_path(&display_icon) {
                    if !is_protected_system_path(&icon_path) && target_path_exists(&icon_path) {
                        continue;
                    }
                }
            }

            let full_subkey = format!("{base_path}\\{sub_name}");
            targets.push(RegistryTarget {
                id: make_uninstall_id(hive_name, base_path, &sub_name),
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
        ("HKLM", r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce"),
        (
            "HKLM",
            r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
        ),
        (
            "HKLM",
            r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce",
        ),
    ];

    for (hive_name, subkey) in roots {
        let Some(hive) = open_hive(hive_name) else {
            continue;
        };
        let Ok(key) = open_subkey_view(&hive, subkey, KEY_READ, RegistryView::Reg64) else {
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
            if !is_on_mounted_fixed_drive(&exe_path) || is_protected_system_path(&exe_path) {
                continue;
            }
            if target_path_exists(&exe_path) {
                continue;
            }

            targets.push(RegistryTarget {
                id: make_run_id(hive_name, subkey, &val_name),
                hive: hive_name.to_string(),
                subkey: subkey.to_string(),
                value_name: Some(val_name.clone()),
                display_value: format!("{val_name} -> {raw}"),
                missing_target: exe_path,
                reason_en: "Windows tries to launch this deleted program on every login."
                    .to_string(),
                reason_fa: "ویندوز در هر بار بالا آمدن تلاش می‌کند این فایل حذف‌شده را اجرا کند."
                    .to_string(),
            });
        }
    }

    targets
}

fn scan_stale_muicache() -> Vec<RegistryTarget> {
    let mut targets = Vec::new();
    let subkey = r"Software\Classes\Local Settings\Software\Microsoft\Windows\Shell\MuiCache";
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let Ok(key) = open_subkey_view(&hkcu, subkey, KEY_READ, RegistryView::Reg64) else {
        return targets;
    };

    for val_res in key.enum_values() {
        let Ok((val_name, reg_val)) = val_res else {
            continue;
        };
        let Some(target_path) = parse_muicache_target_path(&val_name) else {
            continue;
        };

        if !is_on_mounted_fixed_drive(&target_path) || is_protected_system_path(&target_path) {
            continue;
        }
        if target_path_exists(&target_path) {
            continue;
        }

        targets.push(RegistryTarget {
            id: format!("mui_{}", targets.len()),
            hive: "HKCU".to_string(),
            subkey: subkey.to_string(),
            value_name: Some(val_name.clone()),
            display_value: format!("{} ({})", reg_val, val_name),
            missing_target: target_path,
            reason_en: "Cached display name for an executable that has been deleted.".to_string(),
            reason_fa: "اطلاعات کش‌شده برای یک فایل اجرایی (exe) که قبلاً از سیستم حذف شده است."
                .to_string(),
        });
    }

    targets
}

fn scan_orphaned_app_paths() -> Vec<RegistryTarget> {
    let mut targets = Vec::new();
    let roots = [
        ("HKCU", r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths"),
        ("HKLM", r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths"),
        (
            "HKLM",
            r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\App Paths",
        ),
    ];

    for (hive_name, base_path) in roots {
        let Some(hive) = open_hive(hive_name) else {
            continue;
        };
        let Ok(base_key) = open_subkey_view(&hive, base_path, KEY_READ, RegistryView::Reg64) else {
            continue;
        };

        for sub_res in base_key.enum_keys() {
            let Ok(sub_name) = sub_res else {
                continue;
            };
            let Ok(app_key) = open_subkey_view(&base_key, &sub_name, KEY_READ, RegistryView::Reg64)
            else {
                continue;
            };
            let default_val: String = app_key.get_value("").unwrap_or_default();
            if default_val.trim().is_empty() {
                continue;
            }
            let Some(exe_path) = extract_executable_path(&default_val) else {
                continue;
            };
            if !is_on_mounted_fixed_drive(&exe_path) || is_protected_system_path(&exe_path) {
                continue;
            }
            if target_path_exists(&exe_path) {
                continue;
            }

            targets.push(RegistryTarget {
                id: make_apppath_id(hive_name, base_path, &sub_name),
                hive: hive_name.to_string(),
                subkey: format!("{base_path}\\{sub_name}"),
                value_name: None,
                display_value: sub_name,
                missing_target: exe_path,
                reason_en: "Registered App Path alias points to a missing executable.".to_string(),
                reason_fa: "مسیر ثبت‌شده برنامه در App Paths به یک فایل ناموجود اشاره می‌کند."
                    .to_string(),
            });
        }
    }

    targets
}

fn scan_invalid_shared_dlls() -> Vec<RegistryTarget> {
    let mut targets = Vec::new();
    let roots = [
        (
            "64",
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\SharedDLLs",
        ),
        (
            "wow32",
            r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\SharedDLLs",
        ),
    ];
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);

    for (view_tag, subkey) in roots {
        let Ok(key) = open_subkey_view(&hklm, subkey, KEY_READ, RegistryView::Reg64) else {
            continue;
        };

        for val_res in key.enum_values() {
            let Ok((val_name, _)) = val_res else {
                continue;
            };
            let expanded = expand_env_vars(&val_name);
            if !is_on_mounted_fixed_drive(&expanded) || is_protected_system_path(&expanded) {
                continue;
            }
            if target_path_exists(&expanded) {
                continue;
            }

            targets.push(RegistryTarget {
                id: format!("sdll_{view_tag}_{}", targets.len()),
                hive: "HKLM".to_string(),
                subkey: subkey.to_string(),
                value_name: Some(val_name.clone()),
                display_value: val_name,
                missing_target: expanded,
                reason_en: "Shared DLL reference points to a third-party file that no longer exists."
                    .to_string(),
                reason_fa: "ارجاع SharedDLL به یک فایل کتابخانه حذف‌شده اشاره دارد.".to_string(),
            });
        }
    }

    targets
}

fn scan_stale_appcompat_store() -> Vec<RegistryTarget> {
    let mut targets = Vec::new();
    let roots = [
        (
            "HKCU",
            "store",
            r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Compatibility Assistant\Store",
        ),
        (
            "HKCU",
            "layers64",
            r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Layers",
        ),
        (
            "HKLM",
            "layers64",
            r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Layers",
        ),
        (
            "HKLM",
            "layers32",
            r"SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Layers",
        ),
    ];

    for (hive_name, scope_tag, subkey) in roots {
        let Some(hive) = open_hive(hive_name) else {
            continue;
        };
        let Ok(key) = open_subkey_view(&hive, subkey, KEY_READ, RegistryView::Reg64) else {
            continue;
        };
        for val_res in key.enum_values() {
            let Ok((val_name, _)) = val_res else {
                continue;
            };
            let expanded = expand_env_vars(val_name.trim().trim_matches('"'));
            if !is_on_mounted_fixed_drive(&expanded) || is_protected_system_path(&expanded) {
                continue;
            }
            if target_path_exists(&expanded) {
                continue;
            }

            targets.push(RegistryTarget {
                id: format!("compat_{hive_name}_{scope_tag}_{}", targets.len()),
                hive: hive_name.to_string(),
                subkey: subkey.to_string(),
                value_name: Some(val_name.clone()),
                display_value: Path::new(&expanded)
                    .file_name()
                    .map(|n| n.to_string_lossy().to_string())
                    .unwrap_or_else(|| expanded.clone()),
                missing_target: expanded,
                reason_en: "Obsolete Program Compatibility Assistant history entry for a deleted executable.".to_string(),
                reason_fa: "سابقه سازگاری (AppCompat) باقی‌مانده از یک فایل اجرایی یا نصاب حذف‌شده.".to_string(),
            });
        }
    }

    targets
}

/// Scans `Explorer\StartupApproved\{Run,Run32,StartupFolder}` for orphaned approval records
/// whose corresponding Run value or Startup folder item no longer exists.
fn scan_orphaned_startup_approved() -> Vec<RegistryTarget> {
    let mut targets = Vec::new();

    let run_pairs: &[(&str, &str, &str, &str)] = &[
        (
            "HKCU",
            "run",
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run",
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
        ),
        (
            "HKCU",
            "run32",
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run32",
            r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
        ),
        (
            "HKLM",
            "run",
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run",
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
        ),
        (
            "HKLM",
            "run32",
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run32",
            r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
        ),
    ];

    const PROTECTED_STARTUP_NAMES: &[&str] = &[
        "securityhealth",
        "windowsdefender",
        "onedrive",
        "microsoftedge",
        "realtek",
    ];

    for (hive_name, scope, approved_subkey, run_subkey) in run_pairs {
        let Some(hive) = open_hive(hive_name) else {
            continue;
        };
        let Ok(approved_key) =
            open_subkey_view(&hive, approved_subkey, KEY_READ, RegistryView::Reg64)
        else {
            continue;
        };

        let mut active_run_names: HashSet<String> = HashSet::new();
        if let Ok(run_key) = open_subkey_view(&hive, run_subkey, KEY_READ, RegistryView::Reg64) {
            for (name, _) in run_key.enum_values().flatten() {
                active_run_names.insert(name.to_lowercase());
            }
        }
        // For HKCU Run32, also check native HKCU\Run so we never false-positive
        if *hive_name == "HKCU" && *scope == "run32" {
            if let Ok(run_key) = open_subkey_view(
                &hive,
                r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
                KEY_READ,
                RegistryView::Reg64,
            ) {
                for (name, _) in run_key.enum_values().flatten() {
                    active_run_names.insert(name.to_lowercase());
                }
            }
        }

        for (val_name, _) in approved_key.enum_values().flatten() {
            let lower = val_name.to_lowercase();
            if lower.is_empty()
                || PROTECTED_STARTUP_NAMES
                    .iter()
                    .any(|p| lower.contains(p))
            {
                continue;
            }
            if active_run_names.contains(&lower) {
                continue;
            }

            targets.push(RegistryTarget {
                id: format!("stapp_{hive_name}_{scope}_{val_name}"),
                hive: (*hive_name).to_string(),
                subkey: (*approved_subkey).to_string(),
                value_name: Some(val_name.clone()),
                display_value: format!("{val_name} ({hive_name} {scope})"),
                missing_target: format!("REG:{hive_name}\\{run_subkey} [{val_name}]"),
                reason_en: "StartupApproved record remains for a startup entry that no longer exists.".to_string(),
                reason_fa: "رکورد StartupApproved برای یک برنامه استارتاپ حذف‌شده باقی مانده است.".to_string(),
            });
        }
    }

    // StartupFolder entries
    let folder_pairs: Vec<(&str, &str, String)> = vec![
        (
            "HKCU",
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\StartupFolder",
            expand_env_vars(r"%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup"),
        ),
        (
            "HKLM",
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\StartupFolder",
            expand_env_vars(r"%ProgramData%\Microsoft\Windows\Start Menu\Programs\Startup"),
        ),
    ];

    for (hive_name, approved_subkey, folder_dir) in folder_pairs {
        if !is_on_mounted_fixed_drive(&folder_dir) || !Path::new(&folder_dir).is_dir() {
            continue;
        }
        let Some(hive) = open_hive(hive_name) else {
            continue;
        };
        let Ok(approved_key) =
            open_subkey_view(&hive, approved_subkey, KEY_READ, RegistryView::Reg64)
        else {
            continue;
        };

        for (val_name, _) in approved_key.enum_values().flatten() {
            let lower = val_name.to_lowercase();
            if lower.is_empty() || lower == "desktop.ini" {
                continue;
            }
            let expected_path = Path::new(&folder_dir).join(&val_name);
            let expected_str = expected_path.to_string_lossy().to_string();
            if !is_on_mounted_fixed_drive(&expected_str) || target_path_exists(&expected_str) {
                continue;
            }

            targets.push(RegistryTarget {
                id: format!("stapp_{hive_name}_folder_{val_name}"),
                hive: hive_name.to_string(),
                subkey: approved_subkey.to_string(),
                value_name: Some(val_name.clone()),
                display_value: format!("{val_name} (StartupFolder)"),
                missing_target: expected_str,
                reason_en: "StartupApproved record points to a deleted Startup folder shortcut."
                    .to_string(),
                reason_fa: "رکورد StartupApproved به میانبر حذف‌شده پوشه Startup اشاره می‌کند."
                    .to_string(),
            });
        }
    }

    targets
}

/// Scans HKCU File Associations (`Software\Classes\Applications\*` and `Explorer\FileExts\*\OpenWithList`)
/// pointing to deleted third-party executables on a mounted fixed drive.
fn scan_orphaned_file_associations() -> Vec<RegistryTarget> {
    let mut targets = Vec::new();
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let mut broken_app_exes: HashSet<String> = HashSet::new();

    // 1. HKCU\Software\Classes\Applications\<app.exe>\shell\{open,edit}\command
    let apps_base = r"Software\Classes\Applications";
    if let Ok(apps_key) = open_subkey_view(&hkcu, apps_base, KEY_READ, RegistryView::Reg64) {
        for app_name in apps_key.enum_keys().flatten() {
            let cmd_candidates = [
                format!("{app_name}\\shell\\open\\command"),
                format!("{app_name}\\shell\\edit\\command"),
            ];
            let mut found_cmd = None;
            for rel in &cmd_candidates {
                if let Ok(cmd_key) = open_subkey_view(&apps_key, rel, KEY_READ, RegistryView::Reg64)
                {
                    let val: String = cmd_key.get_value("").unwrap_or_default();
                    if !val.trim().is_empty() {
                        found_cmd = Some(val);
                        break;
                    }
                }
            }
            let Some(cmd_str) = found_cmd else {
                continue;
            };
            let Some(exe_path) = parse_file_assoc_command_target(&cmd_str) else {
                continue;
            };
            if target_path_exists(&exe_path) {
                continue;
            }

            broken_app_exes.insert(app_name.to_lowercase());
            targets.push(RegistryTarget {
                id: format!("fassoc_app_{app_name}"),
                hive: "HKCU".to_string(),
                subkey: format!("{apps_base}\\{app_name}"),
                value_name: None,
                display_value: format!("Applications\\{app_name}"),
                missing_target: exe_path,
                reason_en: "Per-user file association command points to a deleted executable."
                    .to_string(),
                reason_fa: "فرمان باز کردن فایل (File Association) به یک فایل اجرایی حذف‌شده اشاره می‌کند."
                    .to_string(),
            });
        }
    }

    // 2. HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\FileExts\<ext>\OpenWithList
    let file_exts_base = r"Software\Microsoft\Windows\CurrentVersion\Explorer\FileExts";
    if let Ok(exts_key) = open_subkey_view(&hkcu, file_exts_base, KEY_READ, RegistryView::Reg64) {
        for ext_name in exts_key.enum_keys().flatten() {
            if !ext_name.starts_with('.') {
                continue;
            }
            let owl_rel = format!("{ext_name}\\OpenWithList");
            let Ok(owl_key) = open_subkey_view(&exts_key, &owl_rel, KEY_READ, RegistryView::Reg64)
            else {
                continue;
            };
            for (val_name, reg_val) in owl_key.enum_values().flatten() {
                if val_name.eq_ignore_ascii_case("MRUList") || val_name.len() != 1 {
                    continue;
                }
                let raw = reg_val.to_string();
                let trimmed = raw.trim().trim_matches('"');
                if trimmed.is_empty() {
                    continue;
                }

                // Case A: full path in OpenWithList
                if trimmed.contains('\\') || trimmed.contains('/') {
                    let Some(exe_path) = parse_file_assoc_command_target(trimmed) else {
                        continue;
                    };
                    if target_path_exists(&exe_path) {
                        continue;
                    }
                    targets.push(RegistryTarget {
                        id: format!("fassoc_owl_{ext_name}_{val_name}"),
                        hive: "HKCU".to_string(),
                        subkey: format!("{file_exts_base}\\{owl_rel}"),
                        value_name: Some(val_name.clone()),
                        display_value: format!("{ext_name} OpenWith -> {trimmed}"),
                        missing_target: exe_path,
                        reason_en: "OpenWithList entry references a deleted third-party executable."
                            .to_string(),
                        reason_fa: "ورودی OpenWithList به یک فایل اجرایی حذف‌شده اشاره دارد."
                            .to_string(),
                    });
                } else if broken_app_exes.contains(&trimmed.to_lowercase()) {
                    // Case B: bare exe name confirmed broken in HKCU\Software\Classes\Applications
                    let app_subkey = format!("{apps_base}\\{trimmed}");
                    let missing_exe = targets
                        .iter()
                        .find(|t| t.subkey.eq_ignore_ascii_case(&app_subkey))
                        .map(|t| t.missing_target.clone())
                        .unwrap_or_default();
                    if missing_exe.is_empty() {
                        continue;
                    }
                    targets.push(RegistryTarget {
                        id: format!("fassoc_owl_{ext_name}_{val_name}"),
                        hive: "HKCU".to_string(),
                        subkey: format!("{file_exts_base}\\{owl_rel}"),
                        value_name: Some(val_name.clone()),
                        display_value: format!("{ext_name} OpenWith -> {trimmed}"),
                        missing_target: missing_exe,
                        reason_en: "OpenWithList entry references an uninstalled application."
                            .to_string(),
                        reason_fa: "ورودی OpenWithList به یک برنامه حذف‌شده اشاره دارد.".to_string(),
                    });
                }
            }
        }
    }

    targets
}

/// Scans Windows Firewall rules for entries whose `App=<path>` points to a deleted third-party
/// executable on a mounted fixed drive, strictly skipping OS/system/UWP rules.
fn scan_orphaned_firewall_rules() -> Vec<RegistryTarget> {
    let mut targets = Vec::new();
    let subkey =
        r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules";
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let Ok(key) = open_subkey_view(&hklm, subkey, KEY_READ, RegistryView::Reg64) else {
        return targets;
    };

    for (val_name, reg_val) in key.enum_values().flatten() {
        let raw = reg_val.to_string();
        let Some((app_path, rule_name)) = parse_firewall_rule_app(&raw) else {
            continue;
        };
        if target_path_exists(&app_path) {
            continue;
        }

        let label = rule_name
            .filter(|n| !n.is_empty())
            .unwrap_or_else(|| val_name.clone());
        targets.push(RegistryTarget {
            id: format!("fwrule_{}", targets.len()),
            hive: "HKLM".to_string(),
            subkey: subkey.to_string(),
            value_name: Some(val_name),
            display_value: label,
            missing_target: app_path,
            reason_en: "Windows Firewall rule references a deleted third-party executable."
                .to_string(),
            reason_fa: "قانون فایروال ویندوز به یک فایل اجرایی متفرقه حذف‌شده اشاره می‌کند."
                .to_string(),
        });
    }

    targets
}

fn resolve_clsid_inproc_server(clsid: &str) -> Option<String> {
    let lookups = [
        ("HKCU", format!(r"Software\Classes\CLSID\{clsid}\InprocServer32")),
        ("HKLM", format!(r"SOFTWARE\Classes\CLSID\{clsid}\InprocServer32")),
        (
            "HKLM",
            format!(r"SOFTWARE\WOW6432Node\Classes\CLSID\{clsid}\InprocServer32"),
        ),
    ];

    for (hive_name, path) in lookups {
        let Some(hive) = open_hive(hive_name) else {
            continue;
        };
        if let Ok(key) = open_subkey_view(&hive, &path, KEY_READ, RegistryView::Reg64) {
            if let Ok(val) = key.get_value::<String, _>("") {
                let trimmed = val.trim();
                if !trimmed.is_empty() {
                    return Some(trimmed.to_string());
                }
            }
        }
    }
    None
}

/// Scans third-party Explorer ShellEx `ContextMenuHandlers` whose CLSID `InprocServer32` DLL
/// no longer exists on disk, strictly excluding Microsoft/Windows/System32/SysWOW64/WinSxS/UWP.
fn scan_broken_com_shellex() -> Vec<RegistryTarget> {
    let mut targets = Vec::new();
    let scopes = [
        ("HKCU", r"Software\Classes\*\shellex\ContextMenuHandlers"),
        ("HKCU", r"Software\Classes\Directory\shellex\ContextMenuHandlers"),
        (
            "HKCU",
            r"Software\Classes\Directory\Background\shellex\ContextMenuHandlers",
        ),
        ("HKCU", r"Software\Classes\Folder\shellex\ContextMenuHandlers"),
        ("HKLM", r"SOFTWARE\Classes\*\shellex\ContextMenuHandlers"),
        ("HKLM", r"SOFTWARE\Classes\Directory\shellex\ContextMenuHandlers"),
        (
            "HKLM",
            r"SOFTWARE\Classes\Directory\Background\shellex\ContextMenuHandlers",
        ),
        ("HKLM", r"SOFTWARE\Classes\Folder\shellex\ContextMenuHandlers"),
    ];

    for (hive_name, base_path) in scopes {
        let Some(hive) = open_hive(hive_name) else {
            continue;
        };
        let Ok(base_key) = open_subkey_view(&hive, base_path, KEY_READ, RegistryView::Reg64) else {
            continue;
        };

        for handler_name in base_key.enum_keys().flatten() {
            let Ok(handler_key) =
                open_subkey_view(&base_key, &handler_name, KEY_READ, RegistryView::Reg64)
            else {
                continue;
            };
            let clsid: String = handler_key.get_value("").unwrap_or_default();
            let clsid = clsid.trim();
            if !(clsid.starts_with('{') && clsid.ends_with('}') && clsid.len() == 38) {
                continue;
            }

            let Some(dll_raw) = resolve_clsid_inproc_server(clsid) else {
                continue;
            };
            let expanded = expand_env_vars(dll_raw.trim().trim_matches('"'));
            if !is_on_mounted_fixed_drive(&expanded) || is_protected_system_path(&expanded) {
                continue;
            }
            let lower = expanded.to_lowercase();
            if lower.contains("\\microsoft\\") || lower.contains("\\windows\\") {
                continue;
            }
            if target_path_exists(&expanded) {
                continue;
            }

            targets.push(RegistryTarget {
                id: format!("shellex_{hive_name}_{}", targets.len()),
                hive: hive_name.to_string(),
                subkey: format!("{base_path}\\{handler_name}"),
                value_name: None,
                display_value: format!("{handler_name} ({clsid})"),
                missing_target: expanded,
                reason_en: "Third-party Explorer context menu extension points to a missing DLL."
                    .to_string(),
                reason_fa: "افزونه منوی راست‌کلیک متفرقه به یک فایل DLL ناموجود اشاره می‌کند."
                    .to_string(),
            });
        }
    }

    targets
}

/// Scans `HKLM` and `HKCU` Font registry references pointing to deleted `.ttf`/`.otf`/`.ttc` files.
fn scan_stale_fonts() -> Vec<RegistryTarget> {
    let mut targets = Vec::new();
    let win_fonts_dir = expand_env_vars(r"%WINDIR%\Fonts");
    let user_fonts_dir = expand_env_vars(r"%LOCALAPPDATA%\Microsoft\Windows\Fonts");

    const CORE_WINDOWS_FONTS: &[&str] = &[
        "segoe", "arial", "times", "cour", "tahoma", "verdana", "calibri", "cambria", "consola",
        "marlett", "symbol", "wingding", "micross", "lucon", "georgia", "trebuc", "comic",
        "impact", "bahnschrift", "aptos",
    ];

    let roots = [
        (
            "HKLM",
            r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Fonts",
            win_fonts_dir,
        ),
        (
            "HKCU",
            r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Fonts",
            user_fonts_dir,
        ),
    ];

    for (hive_name, subkey, default_dir) in roots {
        let Some(hive) = open_hive(hive_name) else {
            continue;
        };
        let Ok(key) = open_subkey_view(&hive, subkey, KEY_READ, RegistryView::Reg64) else {
            continue;
        };

        for (font_name, reg_val) in key.enum_values().flatten() {
            let raw = reg_val.to_string();
            let trimmed = raw.trim().trim_matches('"');
            if trimmed.is_empty() {
                continue;
            }

            let lower_file = trimmed.to_lowercase();
            let valid_ext = lower_file.ends_with(".ttf")
                || lower_file.ends_with(".otf")
                || lower_file.ends_with(".ttc");
            if !valid_ext {
                continue;
            }

            let file_only = Path::new(&lower_file)
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_default();
            if CORE_WINDOWS_FONTS.iter().any(|p| file_only.starts_with(p)) {
                continue;
            }

            let resolved = if trimmed.contains('\\') || trimmed.contains('/') {
                expand_env_vars(trimmed)
            } else {
                Path::new(&default_dir)
                    .join(trimmed)
                    .to_string_lossy()
                    .to_string()
            };

            if !is_on_mounted_fixed_drive(&resolved) || is_protected_system_path(&resolved) {
                continue;
            }
            if target_path_exists(&resolved) {
                continue;
            }

            targets.push(RegistryTarget {
                id: format!("font_{hive_name}_{}", targets.len()),
                hive: hive_name.to_string(),
                subkey: subkey.to_string(),
                value_name: Some(font_name.clone()),
                display_value: format!("{font_name} ({trimmed})"),
                missing_target: resolved,
                reason_en: "Font registry entry points to a deleted font file.".to_string(),
                reason_fa: "ورودی فونت در رجیستری به یک فایل فونت حذف‌شده اشاره می‌کند.".to_string(),
            });
        }
    }

    targets
}

/// Read-only / inspect-only detection of orphaned third-party Win32 services whose `ImagePath`
/// points to a missing executable on a mounted fixed drive. Strictly skips kernel/FS drivers
/// (`Type` 1, 2, 8) and all Windows/Microsoft paths. NEVER auto-deletes!
fn scan_orphaned_services_readonly() -> Vec<RegistryTarget> {
    let mut targets = Vec::new();
    let base_path = r"SYSTEM\CurrentControlSet\Services";
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let Ok(base_key) = open_subkey_view(&hklm, base_path, KEY_READ, RegistryView::Reg64) else {
        return targets;
    };

    for svc_name in base_key.enum_keys().flatten() {
        let Ok(svc_key) = open_subkey_view(&base_key, &svc_name, KEY_READ, RegistryView::Reg64)
        else {
            continue;
        };

        // Only inspect Win32 user-mode services (0x10 = OwnProcess, 0x20 = ShareProcess, + interactive 0x100)
        // NEVER flag kernel drivers (1), file system drivers (2), or recognizer drivers (8)!
        let svc_type: u32 = svc_key.get_value("Type").unwrap_or(0);
        let is_win32_service = (svc_type & 0x30) != 0 && (svc_type & 0x0F) == 0;
        if !is_win32_service {
            continue;
        }

        let image_path: String = svc_key.get_value("ImagePath").unwrap_or_default();
        let trimmed = image_path.trim();
        if trimmed.is_empty() || is_system_launcher(trimmed) {
            continue;
        }
        let lower_raw = trimmed.to_lowercase();
        if lower_raw.starts_with("\\systemroot\\")
            || lower_raw.starts_with("system32\\")
            || lower_raw.contains("svchost.exe")
        {
            continue;
        }

        let Some(exe_path) = extract_executable_path(trimmed) else {
            continue;
        };
        if !is_on_mounted_fixed_drive(&exe_path) || is_protected_system_path(&exe_path) {
            continue;
        }
        if target_path_exists(&exe_path) {
            continue;
        }

        let display_name: String = svc_key
            .get_value("DisplayName")
            .unwrap_or_else(|_| svc_name.clone());
        let label = if display_name.starts_with('@') {
            svc_name.clone()
        } else {
            format!("{display_name} ({svc_name})")
        };

        targets.push(RegistryTarget {
            id: format!("svc_ro_{svc_name}"),
            hive: "HKLM".to_string(),
            subkey: format!("{base_path}\\{svc_name}"),
            value_name: None,
            display_value: label,
            missing_target: exe_path,
            reason_en: "Inspect-only: third-party Win32 service references a missing executable."
                .to_string(),
            reason_fa: "فقط مشاهده: سرویس متفرقه ویندوز به یک فایل اجرایی ناموجود اشاره می‌کند."
                .to_string(),
        });
    }

    targets
}

fn to_affected_items_with_selectable(
    entries: &[RegistryTarget],
    selectable: bool,
) -> Vec<AffectedItem> {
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
                selectable,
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

fn to_affected_items(entries: &[RegistryTarget]) -> Vec<AffectedItem> {
    to_affected_items_with_selectable(entries, true)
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
    let (
        startup,
        uninstalls,
        mui,
        compat,
        app_paths,
        shared_dlls,
        startup_approved,
        file_assoc,
        firewall_rules,
        com_shellex,
        stale_fonts,
        orphaned_services,
    ) = std::thread::scope(|s| {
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
        let h_stapp = std::thread::Builder::new()
            .name("reg-startup-approved".to_string())
            .spawn_scoped(s, || {
                let t = Instant::now();
                let res = scan_orphaned_startup_approved();
                record_reg_profile("orphaned_startup_approved", t, res.len());
                res
            })
            .ok();
        let h_fassoc = std::thread::Builder::new()
            .name("reg-file-assoc".to_string())
            .spawn_scoped(s, || {
                let t = Instant::now();
                let res = scan_orphaned_file_associations();
                record_reg_profile("orphaned_file_assoc", t, res.len());
                res
            })
            .ok();
        let h_fw = std::thread::Builder::new()
            .name("reg-firewall".to_string())
            .spawn_scoped(s, || {
                let t = Instant::now();
                let res = scan_orphaned_firewall_rules();
                record_reg_profile("orphaned_firewall_rules", t, res.len());
                res
            })
            .ok();
        let h_com = std::thread::Builder::new()
            .name("reg-com-shellex".to_string())
            .spawn_scoped(s, || {
                let t = Instant::now();
                let res = scan_broken_com_shellex();
                record_reg_profile("broken_com_shellex", t, res.len());
                res
            })
            .ok();
        let h_fonts = std::thread::Builder::new()
            .name("reg-fonts".to_string())
            .spawn_scoped(s, || {
                let t = Instant::now();
                let res = scan_stale_fonts();
                record_reg_profile("stale_fonts", t, res.len());
                res
            })
            .ok();
        let h_svcs = std::thread::Builder::new()
            .name("reg-services-ro".to_string())
            .spawn_scoped(s, || {
                let t = Instant::now();
                let res = scan_orphaned_services_readonly();
                record_reg_profile("orphaned_services_ro", t, res.len());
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
            h_stapp.and_then(|h| h.join().ok()).unwrap_or_default(),
            h_fassoc.and_then(|h| h.join().ok()).unwrap_or_default(),
            h_fw.and_then(|h| h.join().ok()).unwrap_or_default(),
            h_com.and_then(|h| h.join().ok()).unwrap_or_default(),
            h_fonts.and_then(|h| h.join().ok()).unwrap_or_default(),
            h_svcs.and_then(|h| h.join().ok()).unwrap_or_default(),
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
            summary_en: "Startup Run/RunOnce keys point to deleted executables that no longer exist."
                .to_string(),
            summary_fa: "برخی کلیدهای اجرای خودکار در رجیستری به برنامه‌هایی اشاره می‌کنند که قبلاً حذف شده‌اند."
                .to_string(),
            explanation_en: "Leftover Run entries cause Windows to waste boot time looking for missing programs and can trigger startup errors. WinMedic exports a .reg backup before deleting any entry."
                .to_string(),
            explanation_fa: "باقی ماندن این کلیدها باعث تلاش بی‌نتیجه ویندوز هنگام بالا آمدن سیستم می‌شود. قبل از حذف هر کلید، بکاپ خودکار .reg ذخیره می‌شود."
                .to_string(),
            fix_preview_en: "Export .reg backup, then remove selected broken Startup registry values."
                .to_string(),
            fix_preview_fa: "تهیه بکاپ .reg و سپس حذف مقادیر انتخاب‌شده استارتاپ نامعتبر."
                .to_string(),
            command_preview: Some("reg export ... /reg:64 && Remove broken Run values".to_string()),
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
            title_en: format!(
                "Orphaned Software Uninstall Entries ({} found)",
                uninstalls.len()
            ),
            title_fa: format!(
                "ردپای باقی‌مانده برنامه‌های حذف‌شده در رجیستری ({} مورد)",
                uninstalls.len()
            ),
            summary_en: "Apps whose uninstaller executable and install folder were removed still clutter Windows Installed Apps."
                .to_string(),
            summary_fa: "برنامه‌هایی که پوشه و فایل حذف‌کننده آن‌ها پاک شده ولی هنوز کلید آن‌ها در رجیستری باقی مانده است."
                .to_string(),
            explanation_en: "When software is deleted manually or fails mid-uninstall, stale entries stay behind in the Uninstall registry key. System components, MSI installers, and apps with valid DisplayIcon binaries are excluded for safety."
                .to_string(),
            explanation_fa: "هنگام پاک شدن ناقص یا دستی برنامه‌ها، ورودی آن‌ها در بخش Uninstall رجیستری می‌ماند. برای ایمنی کامل، کامپوننت‌های سیستمی، MSI و برنامه‌های دارای DisplayIcon معتبر فیلتر شده‌اند."
                .to_string(),
            fix_preview_en: "Export .reg backup of each subkey, then remove selected orphaned Uninstall subkeys."
                .to_string(),
            fix_preview_fa: "ذخیره بکاپ .reg برای هر کلید و حذف زیرکلیدهای انتخاب‌شده.".to_string(),
            command_preview: Some(
                "reg export ... /reg:64 && Delete orphaned Uninstall subkeys".to_string(),
            ),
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
            title_fa: format!(
                "ورودی‌های قدیمی کش برنامه‌ها در رجیستری MUI Cache ({} مورد)",
                mui.len()
            ),
            summary_en: "Windows Explorer caches display names of every .exe ever run, even after they are deleted."
                .to_string(),
            summary_fa: "ویندوز نام و مشخصات فایل‌های اجرایی را حتی پس از حذف شدن آن‌ها در کلید MuiCache نگه می‌دارد."
                .to_string(),
            explanation_en: "Cleaning dead MuiCache values referencing deleted files on fixed drives is completely safe, requires no admin rights, and reduces user registry hive bloat."
                .to_string(),
            explanation_fa: "پاکسازی مقادیر MuiCache مربوط به فایل‌های حذف‌شده کاملاً ایمن است، نیاز به دسترسی مدیر ندارد و رجیستری کاربر را خلوت می‌کند."
                .to_string(),
            fix_preview_en: "Export MuiCache .reg backup and delete selected stale entries."
                .to_string(),
            fix_preview_fa: "بکاپ‌گیری از کلید MuiCache و حذف مقادیر انتخاب‌شده.".to_string(),
            command_preview: Some(
                "reg export HKCU\\...\\MuiCache /reg:64 && Delete dead values".to_string(),
            ),
            reclaimable_bytes: 0,
            item_count: mui.len(),
            affected_items: to_affected_items(&mui),
            fix_action: FixActionKind::CleanRegistryEntries { entries: mui },
            status: "detected".to_string(),
            ignore_signature: None,
        });
    }

    // 4. Stale AppCompat Store & Layers (HKCU + HKLM + WOW6432Node)
    if !compat.is_empty() {
        let needs_admin = compat.iter().any(|e| e.hive == "HKLM");
        issues.push(DiagnosticIssue {
            id: "reg_stale_appcompat".to_string(),
            category: IssueCategory::Registry,
            severity: Severity::Info,
            risk_level: RiskLevel::Safe,
            requires_admin: needs_admin,
            auto_fixable: true,
            title_en: format!(
                "Obsolete Compatibility History Entries ({} found)",
                compat.len()
            ),
            title_fa: format!(
                "سوابق قدیمی AppCompat فایل‌های حذف‌شده ({} مورد)",
                compat.len()
            ),
            summary_en: "AppCompatFlags stores history and compatibility layers of deleted installers and programs."
                .to_string(),
            summary_fa: "کلید AppCompatFlags تاریخچه و تنظیمات سازگاری نصاب‌ها و برنامه‌های حذف‌شده را ذخیره می‌کند."
                .to_string(),
            explanation_en: "Removing dead entries pointing to deleted executables on local fixed drives cleans registry clutter with zero risk to installed software."
                .to_string(),
            explanation_fa: "حذف ورودی‌های مربوط به فایل‌های اجرایی پاک‌شده هیچ ریسکی برای برنامه‌های نصب‌شده ندارد و رجیستری را تمیز نگه می‌دارد."
                .to_string(),
            fix_preview_en: "Export AppCompatFlags .reg backup and remove selected dead entries."
                .to_string(),
            fix_preview_fa: "بکاپ‌گیری .reg از AppCompatFlags و حذف ورودی‌های انتخاب‌شده."
                .to_string(),
            command_preview: Some(
                "reg export ...\\AppCompatFlags /reg:64 && Delete dead entries".to_string(),
            ),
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
            title_fa: format!(
                "مسیرهای نامعتبر App Paths در رجیستری ({} مورد)",
                app_paths.len()
            ),
            summary_en: "App Paths entries point to third-party executables that no longer exist on disk."
                .to_string(),
            summary_fa: "برخی کلیدهای App Paths به فایل‌های اجرایی حذف‌شده اشاره می‌کنند."
                .to_string(),
            explanation_en: "Windows uses App Paths to resolve quick-launch executable names (e.g. from Run dialog). Built-in Windows, SystemApps, and UWP paths are strictly excluded."
                .to_string(),
            explanation_fa: "ویندوز از App Paths برای یافتن سریع برنامه‌ها استفاده می‌کند. مسیرهای سیستمی، SystemApps و UWP برای ایمنی کامل مستثنی شده‌اند."
                .to_string(),
            fix_preview_en: "Export .reg backup and remove selected dead App Paths subkeys."
                .to_string(),
            fix_preview_fa: "تهیه بکاپ .reg و حذف زیرکلیدهای نامعتبر App Paths.".to_string(),
            command_preview: Some(
                "reg export ...\\App Paths /reg:64 && Delete dead subkeys".to_string(),
            ),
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
            title_en: format!(
                "Invalid Shared DLL Registry References ({} found)",
                shared_dlls.len()
            ),
            title_fa: format!(
                "ارجاع‌های نامعتبر Shared DLL در رجیستری ({} مورد)",
                shared_dlls.len()
            ),
            summary_en: "SharedDLLs lists third-party DLL files that are no longer present on disk."
                .to_string(),
            summary_fa: "فهرست SharedDLLs در رجیستری شامل فایل‌های DLL متفرقه‌ای است که دیگر روی دیسک وجود ندارند."
                .to_string(),
            explanation_en: "Old installers register DLL reference counts in SharedDLLs and often leave dead records behind after uninstall. System32/SysWOW64/WinSxS paths are excluded for safety."
                .to_string(),
            explanation_fa: "نصاب‌های قدیمی پس از حذف برنامه، ارجاع DLLها را پاک نمی‌کنند. فایل‌های System32 و WinSxS برای ایمنی کامل از این بررسی مستثنی شده‌اند."
                .to_string(),
            fix_preview_en: "Export SharedDLLs .reg backup and remove selected missing DLL references."
                .to_string(),
            fix_preview_fa: "ذخیره بکاپ .reg از SharedDLLs و حذف ارجاع‌های ناموجود انتخاب‌شده."
                .to_string(),
            command_preview: Some(
                "reg export HKLM\\...\\SharedDLLs /reg:64 && Remove dead values".to_string(),
            ),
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

    // 7. Orphaned Explorer\StartupApproved entries
    if !startup_approved.is_empty() {
        let needs_admin = startup_approved.iter().any(|e| e.hive == "HKLM");
        issues.push(DiagnosticIssue {
            id: "reg_orphaned_startup_approved".to_string(),
            category: IssueCategory::Registry,
            severity: Severity::Info,
            risk_level: RiskLevel::Safe,
            requires_admin: needs_admin,
            auto_fixable: true,
            title_en: format!(
                "Orphaned StartupApproved Records ({} found)",
                startup_approved.len()
            ),
            title_fa: format!(
                "رکوردهای یتیم StartupApproved در رجیستری ({} مورد)",
                startup_approved.len()
            ),
            summary_en: "Task Manager StartupApproved entries remain for startup programs that were already removed."
                .to_string(),
            summary_fa: "رکوردهای وضعیت استارتاپ در StartupApproved مربوط به برنامه‌هایی است که دیگر وجود ندارند."
                .to_string(),
            explanation_en: "Windows stores enabled/disabled startup state in Explorer\\StartupApproved\\{Run,Run32,StartupFolder} even after the underlying Run key or Startup shortcut is deleted."
                .to_string(),
            explanation_fa: "ویندوز وضعیت فعال/غیرفعال استارتاپ برنامه‌ها را حتی پس از حذف کلید Run یا میانبر Startup در کلید StartupApproved نگه می‌دارد."
                .to_string(),
            fix_preview_en: "Export StartupApproved .reg backup and delete selected orphaned values."
                .to_string(),
            fix_preview_fa: "بکاپ‌گیری .reg از StartupApproved و حذف مقادیر یتیم انتخاب‌شده."
                .to_string(),
            command_preview: Some(
                "reg export ...\\StartupApproved /reg:64 && Delete orphaned values".to_string(),
            ),
            reclaimable_bytes: 0,
            item_count: startup_approved.len(),
            affected_items: to_affected_items(&startup_approved),
            fix_action: FixActionKind::CleanRegistryEntries {
                entries: startup_approved,
            },
            status: "detected".to_string(),
            ignore_signature: None,
        });
    }

    // 8. Orphaned File Associations & OpenWith (HKCU, no Admin needed)
    if !file_assoc.is_empty() {
        issues.push(DiagnosticIssue {
            id: "reg_orphaned_file_assoc".to_string(),
            category: IssueCategory::Registry,
            severity: Severity::Info,
            risk_level: RiskLevel::Safe,
            requires_admin: false,
            auto_fixable: true,
            title_en: format!(
                "Orphaned File Associations & OpenWith Entries ({} found)",
                file_assoc.len()
            ),
            title_fa: format!(
                "انجمن‌های فایل (File Associations) و OpenWith نامعتبر ({} مورد)",
                file_assoc.len()
            ),
            summary_en: "Per-user Applications commands and OpenWithList entries point to deleted third-party executables."
                .to_string(),
            summary_fa: "برخی ورودی‌های Applications و OpenWithList کاربر به برنامه‌های حذف‌شده اشاره می‌کنند."
                .to_string(),
            explanation_en: "Cleaning broken HKCU file association commands and OpenWithList items referencing deleted third-party executables requires no Administrator rights and removes dead entries from Windows 'Open with' menus."
                .to_string(),
            explanation_fa: "پاکسازی ورودی‌های خراب Applications و OpenWithList در HKCU بدون نیاز به دسترسی مدیر، گزینه‌های ازکارافتاده را از منوی Open with حذف می‌کند."
                .to_string(),
            fix_preview_en: "Export .reg backup and remove selected broken file association entries."
                .to_string(),
            fix_preview_fa: "تهیه بکاپ .reg و حذف ورودی‌های خراب انتخاب‌شده.".to_string(),
            command_preview: Some(
                "reg export HKCU\\Software\\Classes\\Applications /reg:64 && Clean dead entries"
                    .to_string(),
            ),
            reclaimable_bytes: 0,
            item_count: file_assoc.len(),
            affected_items: to_affected_items(&file_assoc),
            fix_action: FixActionKind::CleanRegistryEntries {
                entries: file_assoc,
            },
            status: "detected".to_string(),
            ignore_signature: None,
        });
    }

    // 9. Orphaned Windows Firewall Rules
    if !firewall_rules.is_empty() {
        issues.push(DiagnosticIssue {
            id: "reg_orphaned_firewall_rules".to_string(),
            category: IssueCategory::Registry,
            severity: Severity::Info,
            risk_level: RiskLevel::Safe,
            requires_admin: true,
            auto_fixable: true,
            title_en: format!(
                "Orphaned Windows Firewall Rules ({} found)",
                firewall_rules.len()
            ),
            title_fa: format!(
                "قوانین یتیم فایروال ویندوز ({} مورد)",
                firewall_rules.len()
            ),
            summary_en: "Firewall rules remain for third-party executables that have been deleted from disk."
                .to_string(),
            summary_fa: "قوانین فایروال برای برخی فایل‌های اجرایی متفرقه که قبلاً پاک شده‌اند هنوز در رجیستری باقی مانده‌اند."
                .to_string(),
            explanation_en: "Uninstalled programs frequently leave behind Windows Defender Firewall rules. Built-in OS rules, UWP AppContainer rules, and System paths are strictly excluded."
                .to_string(),
            explanation_fa: "برنامه‌های حذف‌شده معمولاً قوانین فایروال خود را پاک نمی‌کنند. قوانین پیش‌فرض ویندوز، UWP و مسیرهای سیستمی برای ایمنی کامل مستثنی شده‌اند."
                .to_string(),
            fix_preview_en: "Export FirewallRules .reg backup and delete selected orphaned rules."
                .to_string(),
            fix_preview_fa: "بکاپ‌گیری .reg از FirewallRules و حذف قوانین یتیم انتخاب‌شده."
                .to_string(),
            command_preview: Some(
                "reg export HKLM\\...\\FirewallRules /reg:64 && Delete orphaned rules".to_string(),
            ),
            reclaimable_bytes: 0,
            item_count: firewall_rules.len(),
            affected_items: to_affected_items(&firewall_rules),
            fix_action: FixActionKind::CleanRegistryEntries {
                entries: firewall_rules,
            },
            status: "detected".to_string(),
            ignore_signature: None,
        });
    }

    // 10. Broken Third-Party COM / Shell Extensions
    if !com_shellex.is_empty() {
        let needs_admin = com_shellex.iter().any(|e| e.hive == "HKLM");
        issues.push(DiagnosticIssue {
            id: "reg_broken_com_shellex".to_string(),
            category: IssueCategory::Registry,
            severity: Severity::Warning,
            risk_level: RiskLevel::Moderate,
            requires_admin: needs_admin,
            auto_fixable: true,
            title_en: format!(
                "Broken Third-Party Shell Context Menu Extensions ({} found)",
                com_shellex.len()
            ),
            title_fa: format!(
                "افزونه‌های خراب منوی راست‌کلیک ShellEx ({} مورد)",
                com_shellex.len()
            ),
            summary_en: "Third-party Explorer context menu handlers point to missing InprocServer32 DLLs."
                .to_string(),
            summary_fa: "برخی افزونه‌های منوی راست‌کلیک متفرقه به فایل‌های DLL ناموجود اشاره می‌کنند."
                .to_string(),
            explanation_en: "Broken ShellEx context menu handlers force Explorer to probe missing DLLs on every right-click. All Microsoft, Windows, System32, SysWOW64, WinSxS, and UWP handlers are strictly excluded."
                .to_string(),
            explanation_fa: "افزونه‌های خراب منوی راست‌کلیک باعث جستجوی ناموفق اکسپلورر در هر راست‌کلیک می‌شوند. تمامی افزونه‌های مایکروسافت و ویندوز مستثنی شده‌اند."
                .to_string(),
            fix_preview_en: "Export ContextMenuHandlers .reg backup and remove selected broken handler subkeys."
                .to_string(),
            fix_preview_fa: "بکاپ‌گیری .reg و حذف زیرکلیدهای افزونه خراب انتخاب‌شده.".to_string(),
            command_preview: Some(
                "reg export ...\\ContextMenuHandlers /reg:64 && Remove broken handlers".to_string(),
            ),
            reclaimable_bytes: 0,
            item_count: com_shellex.len(),
            affected_items: to_affected_items(&com_shellex),
            fix_action: FixActionKind::CleanRegistryEntries {
                entries: com_shellex,
            },
            status: "detected".to_string(),
            ignore_signature: None,
        });
    }

    // 11. Stale Font Registry References
    if !stale_fonts.is_empty() {
        let needs_admin = stale_fonts.iter().any(|e| e.hive == "HKLM");
        issues.push(DiagnosticIssue {
            id: "reg_stale_fonts".to_string(),
            category: IssueCategory::Registry,
            severity: Severity::Info,
            risk_level: RiskLevel::Safe,
            requires_admin: needs_admin,
            auto_fixable: true,
            title_en: format!(
                "Stale Font Registry References ({} found)",
                stale_fonts.len()
            ),
            title_fa: format!(
                "ارجاع‌های قدیمی فونت در رجیستری ({} مورد)",
                stale_fonts.len()
            ),
            summary_en: "Registered font entries point to .ttf/.otf font files that no longer exist on disk."
                .to_string(),
            summary_fa: "برخی فونت‌های ثبت‌شده در رجیستری به فایل‌های فونت حذف‌شده اشاره می‌کنند."
                .to_string(),
            explanation_en: "Removing dead third-party font references cleans the Windows Font table without touching any core Windows system fonts."
                .to_string(),
            explanation_fa: "حذف ارجاع فونت‌های حذف‌شده جدول فونت ویندوز را بدون دست زدن به فونت‌های سیستمی تمیز می‌کند."
                .to_string(),
            fix_preview_en: "Export Fonts .reg backup and delete selected stale font values."
                .to_string(),
            fix_preview_fa: "بکاپ‌گیری .reg از کلید Fonts و حذف مقادیر ناموجود انتخاب‌شده."
                .to_string(),
            command_preview: Some(
                "reg export ...\\Fonts /reg:64 && Delete stale font values".to_string(),
            ),
            reclaimable_bytes: 0,
            item_count: stale_fonts.len(),
            affected_items: to_affected_items(&stale_fonts),
            fix_action: FixActionKind::CleanRegistryEntries {
                entries: stale_fonts,
            },
            status: "detected".to_string(),
            ignore_signature: None,
        });
    }

    // 12. Orphaned Third-Party Services (Read-Only / Inspect-Only — NEVER auto-delete!)
    if !orphaned_services.is_empty() {
        issues.push(DiagnosticIssue {
            id: "reg_orphaned_services".to_string(),
            category: IssueCategory::Registry,
            severity: Severity::Info,
            risk_level: RiskLevel::Advanced,
            requires_admin: true,
            auto_fixable: false,
            title_en: format!(
                "Orphaned Third-Party Services — Inspect Only ({} found)",
                orphaned_services.len()
            ),
            title_fa: format!(
                "سرویس‌های متفرقه یتیم — فقط مشاهده ({} مورد)",
                orphaned_services.len()
            ),
            summary_en: "Third-party Win32 services reference missing executables. Listed for manual inspection only."
                .to_string(),
            summary_fa: "برخی سرویس‌های متفرقه ویندوز به فایل‌های اجرایی ناموجود اشاره می‌کنند. این موارد فقط جهت بررسی دستی نمایش داده می‌شوند."
                .to_string(),
            explanation_en: "For maximum OS stability, WinMedic NEVER auto-deletes Windows services or kernel drivers. Review these entries manually via services.msc or `sc query` before removing anything."
                .to_string(),
            explanation_fa: "برای حفظ کامل پایداری ویندوز، WinMedic هرگز سرویس‌ها یا درایورهای کرنل را به‌صورت خودکار حذف نمی‌کند. این موارد را به‌صورت دستی در services.msc بررسی کنید."
                .to_string(),
            fix_preview_en: "Read-only diagnostic: inspect manually in services.msc (no automatic deletion)."
                .to_string(),
            fix_preview_fa: "تشخیص فقط‌خواندنی: بررسی دستی در services.msc (بدون حذف خودکار)."
                .to_string(),
            command_preview: Some("sc query <service_name> (Inspect-only)".to_string()),
            reclaimable_bytes: 0,
            item_count: orphaned_services.len(),
            affected_items: to_affected_items_with_selectable(&orphaned_services, false),
            fix_action: FixActionKind::ManualGuidanceOnly,
            status: "detected".to_string(),
            ignore_signature: None,
        });
    }

    issues
}

/// Pre-checks `KEY_WRITE` access (with explicit WOW64 view) so non-admin runs NEVER create
/// orphaned `.reg` backups for HKLM keys that cannot be modified.
fn check_entry_writable(entry: &RegistryTarget) -> Result<(), std::io::Error> {
    let Some(hive) = open_hive(&entry.hive) else {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("Unknown registry hive '{}'", entry.hive),
        ));
    };
    let view = registry_view_for_subkey(&entry.subkey);
    match &entry.value_name {
        Some(_) => {
            let _ = open_subkey_view(&hive, &entry.subkey, KEY_WRITE, view)?;
            Ok(())
        }
        None => {
            let _ = open_subkey_view(&hive, &entry.subkey, KEY_READ | KEY_WRITE, view)?;
            if let Some((parent, _)) = entry.subkey.rsplit_once('\\') {
                let _ = open_subkey_view(&hive, parent, KEY_WRITE, view)?;
            }
            Ok(())
        }
    }
}

fn delete_subkey_with_view(hive: &RegKey, subkey: &str, view: RegistryView) -> std::io::Result<()> {
    if let Some((parent_path, leaf_name)) = subkey.rsplit_once('\\') {
        let parent = open_subkey_view(hive, parent_path, KEY_READ | KEY_WRITE, view)?;
        parent.delete_subkey_all(leaf_name)
    } else {
        hive.delete_subkey_all(subkey)
    }
}

/// Safely cleans selected Registry entries with:
/// 1. Read-only (`!issue.auto_fixable`) protection
/// 2. Pre-backup `KEY_WRITE` + TOCTOU validation (no orphan `.reg` backups on Access Denied)
/// 3. MANDATORY `.reg` backup via `backup_registry_key_with_view` before any deletion
/// 4. Final TOCTOU re-check right before deleting each key/value
pub fn fix_registry_entries(
    issue: &DiagnosticIssue,
    entries: &[RegistryTarget],
    selected_ids: Option<&[String]>,
    _backup_before_delete: bool,
) -> FixItemResult {
    // Hard guard: never mutate read-only / inspect-only registry findings
    if !issue.auto_fixable {
        return FixItemResult {
            issue_id: issue.id.clone(),
            title_en: issue.title_en.clone(),
            title_fa: issue.title_fa.clone(),
            success: false,
            partial: false,
            message_en: "Inspect-only issue: automatic registry deletion is disabled for safety."
                .to_string(),
            message_fa: "مورد فقط‌مشاهده: حذف خودکار رجیستری برای حفظ ایمنی غیرفعال است."
                .to_string(),
            freed_bytes: 0,
            items_fixed: 0,
            items_skipped: entries.len(),
            backup_ids: vec![],
            raw_output: None,
        };
    }

    let filter_set: Option<HashSet<&str>> =
        selected_ids.map(|ids| ids.iter().map(|s| s.as_str()).collect());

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

    let mut log_lines = Vec::new();
    let mut skipped = 0usize;
    let mut ready_to_clean: Vec<&RegistryTarget> = Vec::with_capacity(to_clean.len());

    // Pre-check KEY_WRITE and TOCTOU BEFORE creating any `.reg` backup (prevents orphan backups on HKLM Access Denied)
    for entry in to_clean {
        if !is_toctou_entry_still_missing(entry) {
            skipped += 1;
            DebugHub::global().record_skipped(SkippedItemRecord {
                timestamp: Utc::now().to_rfc3339(),
                operation: "registry_toctou_skip".to_string(),
                path_or_key: format!("{}\\{}", entry.hive, entry.subkey),
                os_error_code: None,
                os_error_message: format!(
                    "TOCTOU guard: target '{}' now exists, is protected, or drive unmounted",
                    entry.missing_target
                ),
                locking_process: None,
                locking_pid: None,
                scheduled_for_reboot: false,
            });
            log_lines.push(format!(
                "[TOCTOU SKIPPED] {}\\{} (target now exists or protected: {})",
                entry.hive, entry.subkey, entry.missing_target
            ));
            continue;
        }

        if let Err(e) = check_entry_writable(entry) {
            skipped += 1;
            let code = e.raw_os_error();
            DebugHub::global().record_skipped(SkippedItemRecord {
                timestamp: Utc::now().to_rfc3339(),
                operation: "registry_precheck_write".to_string(),
                path_or_key: format!("{}\\{}", entry.hive, entry.subkey),
                os_error_code: code,
                os_error_message: e.to_string(),
                locking_process: None,
                locking_pid: None,
                scheduled_for_reboot: false,
            });
            log_lines.push(format!(
                "[ACCESS DENIED PRE-CHECK] {}\\{}: {e}",
                entry.hive, entry.subkey
            ));
            continue;
        }

        ready_to_clean.push(entry);
    }

    if ready_to_clean.is_empty() {
        return FixItemResult {
            issue_id: issue.id.clone(),
            title_en: issue.title_en.clone(),
            title_fa: issue.title_fa.clone(),
            success: false,
            partial: false,
            message_en: format!(
                "Skipped {skipped} registry entries (Administrator rights required or target reappeared). No backup or changes were made."
            ),
            message_fa: format!(
                "تعداد {skipped} مورد رجیستری رد شد (نیازمند دسترسی مدیر یا بازگشت فایل هدف). هیچ تغییری اعمال نشد."
            ),
            freed_bytes: 0,
            items_fixed: 0,
            items_skipped: skipped,
            backup_ids: vec![],
            raw_output: Some(log_lines.join("\n")),
        };
    }

    // Group writable entries by (hive, subkey) and ENFORCE mandatory `.reg` backup before touching anything
    let mut backup_groups: BTreeMap<(String, String), usize> = BTreeMap::new();
    for entry in &ready_to_clean {
        *backup_groups
            .entry((entry.hive.clone(), entry.subkey.clone()))
            .or_insert(0) += 1;
    }

    let mut backup_ids = Vec::new();
    for ((hive, subkey), count) in &backup_groups {
        let view = registry_view_for_subkey(subkey);
        match backup_registry_key_with_view(
            hive,
            subkey,
            *count,
            &format!("Backup before cleaning: {}", issue.title_en),
            &format!("بکاپ خودکار قبل از پاکسازی: {}", issue.title_fa),
            view,
        ) {
            Ok(b) => {
                log_lines.push(format!(
                    "[BACKUP OK] {}\\{} -> {}",
                    hive, subkey, b.file_path
                ));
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
                    message_en: format!(
                        "Aborted for safety: could not create .reg backup ({err})"
                    ),
                    message_fa: format!(
                        "عملیات برای حفظ ایمنی متوقف شد: ساخت بکاپ .reg انجام نشد ({err})"
                    ),
                    freed_bytes: 0,
                    items_fixed: 0,
                    items_skipped: ready_to_clean.len() + skipped,
                    backup_ids,
                    raw_output: Some(err),
                };
            }
        }
    }

    let mut fixed = 0usize;

    for entry in ready_to_clean {
        // Final TOCTOU re-check immediately before deletion
        if !is_toctou_entry_still_missing(entry) {
            skipped += 1;
            log_lines.push(format!(
                "[TOCTOU SKIPPED] {}\\{} (target reappeared before delete)",
                entry.hive, entry.subkey
            ));
            continue;
        }

        let Some(hive) = open_hive(&entry.hive) else {
            skipped += 1;
            continue;
        };
        let view = registry_view_for_subkey(&entry.subkey);

        match &entry.value_name {
            Some(val_name) => match open_subkey_view(&hive, &entry.subkey, KEY_WRITE, view) {
                Ok(key) => match key.delete_value(val_name) {
                    Ok(_) => {
                        fixed += 1;
                        log_lines.push(format!(
                            "[DELETED VALUE] {}\\{} -> {}",
                            entry.hive, entry.subkey, val_name
                        ));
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
                        log_lines.push(format!(
                            "[SKIPPED] {}\\{} ({}): {e}",
                            entry.hive, entry.subkey, val_name
                        ));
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
                    log_lines.push(format!(
                        "[ACCESS DENIED] {}\\{}: {e}",
                        entry.hive, entry.subkey
                    ));
                }
            },
            None => match delete_subkey_with_view(&hive, &entry.subkey, view) {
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
                    log_lines.push(format!(
                        "[SKIPPED SUBKEY] {}\\{}: {e}",
                        entry.hive, entry.subkey
                    ));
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
            format!(
                "Removed {fixed} registry entries, {skipped} skipped (may require Administrator rights)."
            )
        } else {
            format!(
                "Could not modify {skipped} registry entries. Please run WinMedic as Administrator."
            )
        },
        message_fa: if skipped == 0 {
            format!("تعداد {fixed} ورودی رجیستری با موفقیت و همراه با بکاپ .reg پاکسازی شد.")
        } else if fixed > 0 {
            format!(
                "تعداد {fixed} ورودی پاکسازی و {skipped} مورد رد شد (احتمالاً نیازمند دسترسی مدیر است)."
            )
        } else {
            format!(
                "تغییر {skipped} مورد رجیستری ممکن نشد. لطفاً برنامه را با دسترسی مدیر اجرا کنید."
            )
        },
        freed_bytes: 0,
        items_fixed: fixed,
        items_skipped: skipped,
        backup_ids,
        raw_output: Some(log_lines.join("\n")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use uuid::Uuid;

    struct TempFileGuard(PathBuf);
    impl Drop for TempFileGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    #[test]
    fn test_wow64_and_run_id_uniqueness() {
        let id_u64 = make_uninstall_id(
            "HKLM",
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
            "MyApp",
        );
        let id_u32 = make_uninstall_id(
            "HKLM",
            r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
            "MyApp",
        );
        let id_ucu = make_uninstall_id(
            "HKCU",
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
            "MyApp",
        );
        assert_ne!(id_u64, id_u32);
        assert_ne!(id_u64, id_ucu);
        assert_ne!(id_u32, id_ucu);

        let r_cu_run = make_run_id(
            "HKCU",
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
            "Updater",
        );
        let r_cu_once = make_run_id(
            "HKCU",
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
            "Updater",
        );
        let r_lm_run64 = make_run_id(
            "HKLM",
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
            "Updater",
        );
        let r_lm_once64 = make_run_id(
            "HKLM",
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
            "Updater",
        );
        let r_lm_run32 = make_run_id(
            "HKLM",
            r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
            "Updater",
        );
        let r_lm_once32 = make_run_id(
            "HKLM",
            r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce",
            "Updater",
        );

        let all_ids: HashSet<String> = [
            r_cu_run,
            r_cu_once,
            r_lm_run64,
            r_lm_once64,
            r_lm_run32,
            r_lm_once32,
        ]
        .into_iter()
        .collect();
        assert_eq!(all_ids.len(), 6);

        let ap_64 = make_apppath_id(
            "HKLM",
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths",
            "tool.exe",
        );
        let ap_32 = make_apppath_id(
            "HKLM",
            r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\App Paths",
            "tool.exe",
        );
        assert_ne!(ap_64, ap_32);
    }

    #[test]
    fn test_muicache_resource_suffix_stripping() {
        assert_eq!(
            parse_muicache_target_path(r"C:\Apps\Demo\tool.exe.FriendlyAppName").as_deref(),
            Some(r"C:\Apps\Demo\tool.exe")
        );
        assert_eq!(
            parse_muicache_target_path(r"C:\Apps\Demo\tool.exe.ApplicationCompany").as_deref(),
            Some(r"C:\Apps\Demo\tool.exe")
        );
        assert_eq!(
            parse_muicache_target_path(r"C:\Apps\Demo\shell.dll,-101.FriendlyAppName").as_deref(),
            Some(r"C:\Apps\Demo\shell.dll")
        );
        assert_eq!(
            parse_muicache_target_path(r"C:\Apps\Demo\shell.dll,-2048").as_deref(),
            Some(r"C:\Apps\Demo\shell.dll")
        );
        // Preserves commas inside legitimate directory names
        assert_eq!(
            parse_muicache_target_path(r"C:\Program Files\Acme, Inc\app.exe.FriendlyAppName")
                .as_deref(),
            Some(r"C:\Program Files\Acme, Inc\app.exe")
        );
        // Indirect @-strings and LangID must be skipped
        assert_eq!(parse_muicache_target_path("@C:\\Windows\\System32\\shell32.dll,-1"), None);
        assert_eq!(parse_muicache_target_path("LangID"), None);
    }

    #[test]
    fn test_protected_system_paths_exclude_windows11_systemapps() {
        assert!(is_protected_system_path(
            r"C:\WINDOWS\SystemApps\MicrosoftWindows.Client.Core_cw5n1h2txyewy\ShellMcpServers.Packaging.exe"
        ));
        assert!(is_protected_system_path(r"C:\Windows\System32\cmd.exe"));
        assert!(is_protected_system_path(r"C:\Windows\SysWOW64\msiexec.exe"));
        assert!(is_protected_system_path(
            r"C:\Windows\WinSxS\amd64_foo\bar.dll"
        ));
        assert!(is_protected_system_path(
            r"C:\Program Files\WindowsApps\Microsoft.WindowsTerminal_1.0\wt.exe"
        ));
        assert!(is_protected_system_path(
            r"C:\Users\Alice\AppData\Local\Microsoft\WindowsApps\wt.exe"
        ));
        // Third-party paths must NOT be protected
        assert!(!is_protected_system_path(
            r"C:\Program Files\AcmeApp\acme.exe"
        ));
        assert!(!is_protected_system_path(
            r"C:\Users\Alice\AppData\Local\Programs\CustomTool\tool.exe"
        ));
    }

    #[test]
    fn test_firewall_rule_app_parser() {
        let third_party = r"v2.31|Action=Allow|Active=TRUE|Dir=In|Protocol=6|App=C:\Program Files\OldVendor\oldapp.exe|Name=OldVendor App|";
        assert_eq!(
            parse_firewall_rule_app(third_party),
            Some((
                r"C:\Program Files\OldVendor\oldapp.exe".to_string(),
                Some("OldVendor App".to_string())
            ))
        );

        // System32 / protected paths rejected
        let sys_rule = r"v2.31|Action=Allow|Active=TRUE|Dir=In|App=%SystemRoot%\system32\svchost.exe|Name=MySvc|";
        assert_eq!(parse_firewall_rule_app(sys_rule), None);

        // Localized built-in Windows rules rejected
        let builtin_rule = r"v2.31|Action=Allow|Active=TRUE|Dir=In|App=C:\Program Files\Foo\foo.exe|Name=@FirewallAPI.dll,-28752|";
        assert_eq!(parse_firewall_rule_app(builtin_rule), None);

        // UWP AppContainer rules rejected
        let uwp_rule = r"v2.31|Action=Allow|Active=TRUE|Dir=Out|App=C:\Program Files\Foo\foo.exe|AppPkgId=S-1-15-2-123|Name=StoreApp|";
        assert_eq!(parse_firewall_rule_app(uwp_rule), None);

        // Kernel "System" pseudo-app rejected
        let kernel_rule = r"v2.31|Action=Allow|Active=TRUE|Dir=In|App=System|Name=Kernel|";
        assert_eq!(parse_firewall_rule_app(kernel_rule), None);
    }

    #[test]
    fn test_file_assoc_command_target_parsing() {
        assert_eq!(
            parse_file_assoc_command_target(r#""C:\Program Files\Acme, Inc\editor.exe" "%1""#)
                .as_deref(),
            Some(r"C:\Program Files\Acme, Inc\editor.exe")
        );
        // System launchers & OS binaries must be excluded
        assert_eq!(
            parse_file_assoc_command_target(r#"C:\Windows\System32\notepad.exe "%1""#),
            None
        );
        assert_eq!(
            parse_file_assoc_command_target(r#"rundll32.exe shell32.dll,OpenAs_RunDLL %1"#),
            None
        );
        assert_eq!(
            parse_file_assoc_command_target(
                r#""C:\WINDOWS\SystemApps\MicrosoftWindows.Client.Core_cw5n1h2txyewy\app.exe" "%1""#
            ),
            None
        );
    }

    #[test]
    fn test_toctou_guard_logic_zero_registry_mutation() {
        let missing_path = std::env::temp_dir().join(format!(
            "winmedic_toctou_missing_{}.exe",
            Uuid::new_v4()
        ));
        let missing_str = missing_path.to_string_lossy().to_string();

        let make_target = |target: String| RegistryTarget {
            id: "test_1".to_string(),
            hive: "HKCU".to_string(),
            subkey: r"SOFTWARE\NonExistent\Test".to_string(),
            value_name: Some("Val".to_string()),
            display_value: "Test".to_string(),
            missing_target: target,
            reason_en: String::new(),
            reason_fa: String::new(),
        };

        // 1. Missing third-party file on mounted fixed drive -> TOCTOU allows cleanup
        assert!(is_toctou_entry_still_missing(&make_target(missing_str.clone())));

        // 2. If the file reappears on disk before deletion -> TOCTOU blocks cleanup!
        std::fs::write(&missing_path, b"reappeared").expect("create temp file");
        let _guard = TempFileGuard(missing_path);
        assert!(!is_toctou_entry_still_missing(&make_target(missing_str)));

        // 3. Protected OS path -> TOCTOU always blocks cleanup
        assert!(!is_toctou_entry_still_missing(&make_target(
            r"C:\WINDOWS\SystemApps\MicrosoftWindows.Client.Core_cw5n1h2txyewy\ShellMcpServers.Packaging.exe"
                .to_string()
        )));

        // 4. Empty or unmounted drive -> TOCTOU always blocks cleanup
        assert!(!is_toctou_entry_still_missing(&make_target(String::new())));
        assert!(!is_toctou_entry_still_missing(&make_target(
            r"\\offline-server\share\app.exe".to_string()
        )));
    }

    #[test]
    fn test_fix_registry_entries_blocks_readonly_services_without_mutation() {
        let ro_entry = RegistryTarget {
            id: "svc_ro_DemoSvc".to_string(),
            hive: "HKLM".to_string(),
            subkey: r"SYSTEM\CurrentControlSet\Services\DemoSvc".to_string(),
            value_name: None,
            display_value: "DemoSvc".to_string(),
            missing_target: r"C:\NonExistent\demosvc.exe".to_string(),
            reason_en: "Inspect-only".to_string(),
            reason_fa: "فقط مشاهده".to_string(),
        };
        let issue = DiagnosticIssue {
            id: "reg_orphaned_services".to_string(),
            category: IssueCategory::Registry,
            severity: Severity::Info,
            risk_level: RiskLevel::Advanced,
            requires_admin: true,
            auto_fixable: false,
            title_en: "Orphaned Services".to_string(),
            title_fa: "سرویس‌ها".to_string(),
            summary_en: String::new(),
            summary_fa: String::new(),
            explanation_en: String::new(),
            explanation_fa: String::new(),
            fix_preview_en: String::new(),
            fix_preview_fa: String::new(),
            command_preview: None,
            reclaimable_bytes: 0,
            item_count: 1,
            affected_items: to_affected_items_with_selectable(std::slice::from_ref(&ro_entry), false),
            fix_action: FixActionKind::ManualGuidanceOnly,
            status: "detected".to_string(),
            ignore_signature: None,
        };

        let res = fix_registry_entries(&issue, &[ro_entry], None, true);
        assert!(!res.success);
        assert_eq!(res.items_fixed, 0);
        assert_eq!(res.items_skipped, 1);
        assert!(res.backup_ids.is_empty());
    }
}
