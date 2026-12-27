use crate::models::ActionLogEntry;
use crate::utils::backup::{append_action_log, backup_registry_key_with_view, RegistryView};
use crate::utils::elevation::is_elevated;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::path::Path;
use uuid::Uuid;
use winreg::enums::*;
use winreg::RegKey;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ContextMenuScope {
    AllFiles,
    Directory,
    DirectoryBackground,
    Folder,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ContextMenuKind {
    ShellCommand,
    ShellExHandler,
    ModernAppx,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ContextMenuEntry {
    pub id: String,
    pub scope: ContextMenuScope,
    pub kind: ContextMenuKind,
    pub hive: String, // "HKCR" | "HKCU"
    pub subkey: String,
    pub name: String,
    pub label: String,
    pub target_path: String,
    pub clsid: Option<String>,
    pub is_disabled: bool,
    pub is_orphaned: bool,
    pub is_protected: bool,
    pub requires_admin: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ContextMenuScanReport {
    pub entries: Vec<ContextMenuEntry>,
    pub orphaned_count: usize,
    pub disabled_count: usize,
    pub is_admin: bool,
}

const PROTECTED_VERBS: &[&str] = &[
    "open",
    "opennewprocess",
    "opennewwindow",
    "edit",
    "print",
    "printto",
    "runas",
    "runasuser",
    "properties",
    "find",
    "cmd",
    "copyaspath",
    "pintohome",
    "pintostartscreen",
    "winmedic",
    "explore",
];

const PROTECTED_SHELLEX_NAMES: &[&str] = &[
    "openwith",
    "copyaspath",
    "modernsharing",
    "sendtopair",
    "pintohome",
    "pintostartscreen",
    "workfolders",
    "sharing",
    "new",
    "crypto",
];

fn expand_env_vars(raw: &str) -> String {
    let mut out = raw.to_string();
    for var in ["SystemRoot", "windir", "ProgramFiles", "ProgramFiles(x86)", "CommonProgramFiles", "LOCALAPPDATA", "APPDATA", "USERPROFILE"] {
        let needle_pct = format!("%{var}%");
        if let Ok(val) = std::env::var(var) {
            let low_out = out.to_lowercase();
            let low_n = needle_pct.to_lowercase();
            if let Some(pos) = low_out.find(&low_n) {
                out.replace_range(pos..pos + needle_pct.len(), &val);
            }
        }
    }
    out
}

fn is_protected_entry(name: &str, label: &str, target_path: &str, kind: ContextMenuKind) -> bool {
    let nl = name.trim().to_lowercase();
    let ll = label.trim().to_lowercase();
    let tl = target_path.trim().to_lowercase();

    if nl.contains("winmedic") || ll.contains("winmedic") {
        return true;
    }
    // Never protect via substring blindly; protect built-in Windows shell verbs & core DLLs.
    if kind == ContextMenuKind::ShellCommand && (PROTECTED_VERBS.contains(&nl.as_str()) || nl == "powershell") {
        return true;
    }
    if kind == ContextMenuKind::ShellExHandler && PROTECTED_SHELLEX_NAMES.contains(&nl.as_str()) {
        return true;
    }
    if kind == ContextMenuKind::ModernAppx
        && (nl.starts_with("microsoft.windows")
            || nl.starts_with("windows.")
            || nl.starts_with("microsoftwindows."))
    {
        return true;
    }
    let sys_root = std::env::var("SystemRoot")
        .unwrap_or_else(|_| r"C:\Windows".to_string())
        .trim_end_matches('\\')
        .to_lowercase();
    let core_dlls = [
        format!("{sys_root}\\system32\\shell32.dll"),
        format!("{sys_root}\\system32\\windows.storage.dll"),
        format!("{sys_root}\\system32\\zipfldr.dll"),
        format!("{sys_root}\\system32\\twinui.pcshell.dll"),
        format!("{sys_root}\\system32\\explorerframe.dll"),
        format!("{sys_root}\\system32\\cryptext.dll"),
    ];
    core_dlls.contains(&tl)
}

fn load_blocked_clsids() -> HashSet<String> {
    let mut set = HashSet::new();
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    if let Ok(key) = hkcu.open_subkey_with_flags(
        r"Software\Microsoft\Windows\CurrentVersion\Shell Extensions\Blocked",
        KEY_READ,
    ) {
        for (name, _) in key.enum_values().flatten() {
            set.insert(name.trim().to_lowercase());
        }
    }
    set
}

fn resolve_clsid_binary(clsid: &str) -> String {
    let trimmed = clsid.trim();
    if !trimmed.starts_with('{') || !trimmed.ends_with('}') {
        return String::new();
    }
    let hkcr = RegKey::predef(HKEY_CLASSES_ROOT);
    let path = format!(r"CLSID\{trimmed}\InprocServer32");
    if let Ok(key) = hkcr.open_subkey_with_flags(&path, KEY_READ) {
        if let Ok(raw) = key.get_value::<String, _>("") {
            return expand_env_vars(raw.trim().trim_matches('"'));
        }
    }
    String::new()
}

fn extract_cmd_binary_path(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if let Some(rest) = trimmed.strip_prefix('"') {
        if let Some(end) = rest.find('"') {
            return rest[..end].trim().to_string();
        }
    }
    let low = trimmed.to_lowercase();
    for ext in [".exe", ".dll", ".bat", ".cmd"] {
        if let Some(idx) = low.find(ext) {
            return trimmed[..idx + ext.len()].trim().to_string();
        }
    }
    trimmed
        .split_whitespace()
        .next()
        .unwrap_or(trimmed)
        .to_string()
}

fn is_path_orphaned(target_path: &str) -> bool {
    let trimmed = target_path.trim().trim_matches('"');
    if trimmed.is_empty() {
        return false;
    }
    let low = trimmed.to_lowercase();
    // Skip Windows Store / URI / system launchers
    if low.starts_with("ms-")
        || low.ends_with("explorer.exe")
        || low.ends_with("rundll32.exe")
        || low.ends_with("cmd.exe")
    {
        return false;
    }
    let expanded = expand_env_vars(trimmed);
    let p = Path::new(&expanded);
    if !p.is_absolute() {
        return false;
    }
    !p.exists()
}

fn scan_scope(
    hive_label: &str,
    root: &RegKey,
    base_prefix: &str,
    scope: ContextMenuScope,
    blocked: &HashSet<String>,
    seen: &mut HashSet<String>,
    out: &mut Vec<ContextMenuEntry>,
) {
    let requires_admin = hive_label == "HKCR";

    // 1. `shell` commands
    let shell_path = format!(r"{base_prefix}\shell");
    if let Ok(shell_key) = root.open_subkey_with_flags(&shell_path, KEY_READ) {
        for name in shell_key.enum_keys().flatten() {
            let dedup_key = format!("{:?}|shell|{}", scope, name.to_lowercase());
            if !seen.insert(dedup_key) {
                continue;
            }
            let entry_subkey = format!(r"{shell_path}\{name}");
            let Ok(entry_key) = root.open_subkey_with_flags(&entry_subkey, KEY_READ) else {
                continue;
            };
            let label = entry_key
                .get_value::<String, _>("MUIVerb")
                .or_else(|_| entry_key.get_value::<String, _>(""))
                .ok()
                .filter(|s| !s.trim().is_empty() && !s.starts_with('@'))
                .unwrap_or_else(|| name.clone());
            let is_disabled = entry_key.get_raw_value("LegacyDisable").is_ok();
            let raw_cmd = entry_key
                .open_subkey_with_flags("command", KEY_READ)
                .ok()
                .and_then(|ck| ck.get_value::<String, _>("").ok())
                .unwrap_or_default();
            let target_path = if !raw_cmd.is_empty() {
                let expanded = expand_env_vars(&raw_cmd);
                extract_cmd_binary_path(&expanded)
            } else {
                String::new()
            };
            let is_protected = is_protected_entry(&name, &label, &target_path, ContextMenuKind::ShellCommand);
            let is_orphaned = !is_protected && !target_path.is_empty() && is_path_orphaned(&target_path);

            out.push(ContextMenuEntry {
                id: format!("{hive_label}:{entry_subkey}"),
                scope,
                kind: ContextMenuKind::ShellCommand,
                hive: hive_label.to_string(),
                subkey: entry_subkey,
                name,
                label,
                target_path,
                clsid: None,
                is_disabled,
                is_orphaned,
                is_protected,
                requires_admin,
            });
        }
    }

    // 2. `shellex\ContextMenuHandlers`
    let sx_path = format!(r"{base_prefix}\shellex\ContextMenuHandlers");
    if let Ok(sx_key) = root.open_subkey_with_flags(&sx_path, KEY_READ) {
        for name in sx_key.enum_keys().flatten() {
            let dedup_key = format!("{:?}|shellex|{}", scope, name.to_lowercase());
            if !seen.insert(dedup_key) {
                continue;
            }
            let entry_subkey = format!(r"{sx_path}\{name}");
            let Ok(entry_key) = root.open_subkey_with_flags(&entry_subkey, KEY_READ) else {
                continue;
            };
            let default_val = entry_key.get_value::<String, _>("").unwrap_or_default();
            let clsid = if default_val.trim().starts_with('{') {
                Some(default_val.trim().to_string())
            } else if name.trim().starts_with('{') {
                Some(name.trim().to_string())
            } else {
                None
            };
            let target_path = clsid
                .as_deref()
                .map(resolve_clsid_binary)
                .unwrap_or_default();
            let is_disabled = clsid
                .as_deref()
                .map(|c| blocked.contains(&c.to_lowercase()))
                .unwrap_or(false);
            let is_protected = is_protected_entry(&name, &name, &target_path, ContextMenuKind::ShellExHandler);
            let is_orphaned = !is_protected && clsid.is_some() && !target_path.is_empty() && is_path_orphaned(&target_path);

            out.push(ContextMenuEntry {
                id: format!("{hive_label}:{entry_subkey}"),
                scope,
                kind: ContextMenuKind::ShellExHandler,
                hive: hive_label.to_string(),
                subkey: entry_subkey,
                name: name.clone(),
                label: name,
                target_path,
                clsid,
                is_disabled,
                is_orphaned,
                is_protected,
                requires_admin,
            });
        }
    }
}

fn is_protected_modern_package(pkg_name: &str) -> bool {
    let low = pkg_name.trim().to_lowercase();
    low.starts_with("microsoft.windows")
        || low.starts_with("windows.")
        || low.starts_with("microsoftwindows.")
        || low.starts_with("microsoft.desktopappinstaller")
        || low.starts_with("microsoft.explorer")
        || low.contains("winmedic")
}

fn friendly_package_label(pkg_full_name: &str) -> String {
    let base = pkg_full_name.split('_').next().unwrap_or(pkg_full_name);
    let cleaned = base.replace('.', " ");
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        pkg_full_name.to_string()
    } else {
        trimmed.to_string()
    }
}

/// Scans modern Windows 11 MSIX / `PackagedCom` explorer context-menu handlers (read-only)
/// plus any CLSIDs already present in `HKCU\...\Shell Extensions\Blocked` not matched by classic scans.
fn scan_modern_appx_context_menus(blocked: &HashSet<String>, out: &mut Vec<ContextMenuEntry>) {
    let mut known_clsids: HashSet<String> = out
        .iter()
        .filter_map(|e| e.clsid.as_ref().map(|c| c.to_lowercase()))
        .collect();

    let caps = winmedic_platform::detect_windows_capabilities();
    let sources: [(&str, RegKey, &str); 2] = [
        (
            "HKCU",
            RegKey::predef(HKEY_CURRENT_USER),
            r"Software\Classes\PackagedCom\Package",
        ),
        (
            "HKCR",
            RegKey::predef(HKEY_LOCAL_MACHINE),
            r"SOFTWARE\Classes\PackagedCom\Package",
        ),
    ];

    if caps.has_modern_appx_context_menu {
    for (hive_label, root, base_subkey) in sources {
        let Ok(pkg_root) = root.open_subkey_with_flags(base_subkey, KEY_READ) else {
            continue;
        };
        for pkg_name in pkg_root.enum_keys().flatten() {
            let class_path = format!(r"{base_subkey}\{pkg_name}\Class");
            let Ok(class_key) = root.open_subkey_with_flags(&class_path, KEY_READ) else {
                continue;
            };
            for clsid in class_key.enum_keys().flatten() {
                let c_trim = clsid.trim();
                if !c_trim.starts_with('{') || !c_trim.ends_with('}') {
                    continue;
                }
                let c_low = c_trim.to_lowercase();
                if known_clsids.contains(&c_low) {
                    continue;
                }
                let entry_path = format!(r"{class_path}\{c_trim}");
                let Ok(ek) = root.open_subkey_with_flags(&entry_path, KEY_READ) else {
                    continue;
                };
                let display = ek.get_value::<String, _>("DisplayName").unwrap_or_default();
                let disp_low = display.to_lowercase();
                let pkg_low = pkg_name.to_lowercase();
                let looks_like_shell_ext = disp_low.contains("context")
                    || disp_low.contains("explorer")
                    || disp_low.contains("shell")
                    || blocked.contains(&c_low)
                    || pkg_low.contains("notepad")
                    || pkg_low.contains("terminal")
                    || pkg_low.contains("7zip")
                    || pkg_low.contains("nanazip")
                    || pkg_low.contains("powertoys")
                    || pkg_low.contains("vscode")
                    || pkg_low.contains("paint")
                    || pkg_low.contains("photos");
                if !looks_like_shell_ext {
                    continue;
                }

                known_clsids.insert(c_low.clone());
                let is_protected = is_protected_modern_package(&pkg_name);
                let is_disabled = blocked.contains(&c_low);
                let friendly = if !display.trim().is_empty() && !display.starts_with('@') {
                    format!("{} — {}", friendly_package_label(&pkg_name), display.trim())
                } else {
                    friendly_package_label(&pkg_name)
                };
                out.push(ContextMenuEntry {
                    id: format!("modern:{pkg_name}:{c_trim}"),
                    scope: ContextMenuScope::AllFiles,
                    kind: ContextMenuKind::ModernAppx,
                    hive: hive_label.to_string(),
                    subkey: entry_path,
                    name: pkg_name.clone(),
                    label: friendly,
                    target_path: resolve_clsid_binary(c_trim),
                    clsid: Some(c_trim.to_string()),
                    is_disabled,
                    is_orphaned: false,
                    is_protected,
                    requires_admin: false, // Blocking uses HKCU Shell Extensions\Blocked!
                });
            }
        }
    }
    }

    // Also expose any manually blocked CLSIDs not already in classic or PackagedCom lists
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    if let Ok(bk) = hkcu.open_subkey_with_flags(
        r"Software\Microsoft\Windows\CurrentVersion\Shell Extensions\Blocked",
        KEY_READ,
    ) {
        for (val_name, val_data) in bk.enum_values().flatten() {
            let trimmed = val_name.trim();
            if !trimmed.starts_with('{') || !known_clsids.insert(trimmed.to_lowercase()) {
                continue;
            }
            let raw_lbl = String::from_utf8_lossy(&val_data.bytes)
                .trim_matches('\0')
                .to_string();
            let label = if raw_lbl.is_empty() {
                trimmed.to_string()
            } else {
                raw_lbl
            };
            out.push(ContextMenuEntry {
                id: format!("blocked:{trimmed}"),
                scope: ContextMenuScope::AllFiles,
                kind: ContextMenuKind::ModernAppx,
                hive: "HKCU".to_string(),
                subkey: r"Software\Microsoft\Windows\CurrentVersion\Shell Extensions\Blocked".to_string(),
                name: label.clone(),
                label,
                target_path: resolve_clsid_binary(trimmed),
                clsid: Some(trimmed.to_string()),
                is_disabled: true,
                is_orphaned: false,
                is_protected: false,
                requires_admin: false,
            });
        }
    }
}

pub fn scan_context_menu_entries() -> ContextMenuScanReport {
    let blocked = load_blocked_clsids();
    let mut seen = HashSet::new();
    let mut entries = Vec::new();

    let hkcu_classes = RegKey::predef(HKEY_CURRENT_USER)
        .open_subkey_with_flags(r"Software\Classes", KEY_READ)
        .ok();
    let hkcr = RegKey::predef(HKEY_CLASSES_ROOT);

    let scopes = [
        ("*", ContextMenuScope::AllFiles),
        ("Directory", ContextMenuScope::Directory),
        (r"Directory\Background", ContextMenuScope::DirectoryBackground),
        ("Folder", ContextMenuScope::Folder),
    ];

    // Scan HKCU\Software\Classes first so per-user entries stay editable without Admin
    if let Some(ref classes) = hkcu_classes {
        for (prefix, scope) in scopes {
            scan_scope("HKCU", classes, prefix, scope, &blocked, &mut seen, &mut entries);
        }
    }
    for (prefix, scope) in scopes {
        scan_scope("HKCR", &hkcr, prefix, scope, &blocked, &mut seen, &mut entries);
    }

    // Scan modern Windows 11 MSIX / PackagedCom handlers
    scan_modern_appx_context_menus(&blocked, &mut entries);

    entries.sort_by(|a, b| {
        b.is_orphaned
            .cmp(&a.is_orphaned)
            .then_with(|| a.is_protected.cmp(&b.is_protected))
            .then_with(|| a.label.to_lowercase().cmp(&b.label.to_lowercase()))
    });

    let orphaned_count = entries.iter().filter(|e| e.is_orphaned).count();
    let disabled_count = entries.iter().filter(|e| e.is_disabled).count();

    ContextMenuScanReport {
        entries,
        orphaned_count,
        disabled_count,
        is_admin: is_elevated(),
    }
}

fn full_backup_subkey(entry: &ContextMenuEntry) -> String {
    if entry.hive == "HKCU" {
        format!(r"Software\Classes\{}", entry.subkey)
    } else {
        entry.subkey.clone()
    }
}

pub fn set_context_menu_enabled(entry: &ContextMenuEntry, enabled: bool) -> Result<String, String> {
    if entry.is_protected {
        return Err(format!("Refusing to modify protected Windows entry `{}`.", entry.label));
    }

    match entry.kind {
        ContextMenuKind::ShellCommand => {
            if entry.requires_admin && !is_elevated() {
                return Err("Administrator privileges required to modify system-wide context menu entries.".to_string());
            }
            let bk_subkey = full_backup_subkey(entry);
            let _ = backup_registry_key_with_view(
                &entry.hive,
                &bk_subkey,
                1,
                &format!("Context menu backup: {}", entry.label),
                &format!("بکاپ منوی راست‌کلیک: {}", entry.label),
                RegistryView::Reg64,
            )?;

            let root = if entry.hive == "HKCU" {
                RegKey::predef(HKEY_CURRENT_USER)
            } else {
                RegKey::predef(HKEY_CLASSES_ROOT)
            };
            let key = root
                .open_subkey_with_flags(&bk_subkey, KEY_SET_VALUE)
                .map_err(|e| format!("Cannot open `{}`: {e}", entry.label))?;
            if enabled {
                match key.delete_value("LegacyDisable") {
                    Ok(()) => {}
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(e) => return Err(format!("Failed enabling `{}`: {e}", entry.label)),
                }
            } else {
                key.set_value("LegacyDisable", &"")
                    .map_err(|e| format!("Failed disabling `{}`: {e}", entry.label))?;
            }
        }
        ContextMenuKind::ShellExHandler | ContextMenuKind::ModernAppx => {
            let Some(ref clsid) = entry.clsid else {
                return Err(format!("Handler `{}` has no CLSID to block/unblock.", entry.label));
            };
            let hkcu = RegKey::predef(HKEY_CURRENT_USER);
            let (blocked_key, _) = hkcu
                .create_subkey(r"Software\Microsoft\Windows\CurrentVersion\Shell Extensions\Blocked")
                .map_err(|e| format!("Cannot open Shell Extensions Blocked key: {e}"))?;
            if enabled {
                match blocked_key.delete_value(clsid) {
                    Ok(()) => {}
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(e) => return Err(format!("Failed unblocking `{}`: {e}", entry.label)),
                }
            } else {
                blocked_key
                    .set_value(clsid, &entry.label)
                    .map_err(|e| format!("Failed blocking `{}`: {e}", entry.label))?;
            }
        }
    }

    let action = if enabled { "Enabled" } else { "Disabled" };
    append_action_log(ActionLogEntry {
        id: Uuid::new_v4().to_string(),
        timestamp: Utc::now().to_rfc3339(),
        action_type: "context_menu".to_string(),
        summary_en: format!("{action} context menu item `{}`.", entry.label),
        summary_fa: format!("آیتم منوی راست‌کلیک «{}» {}.", entry.label, if enabled { "فعال شد" } else { "غیرفعال شد" }),
        success: true,
        freed_bytes: 0,
        items_affected: 1,
        details: entry.subkey.clone(),
    });
    Ok(format!("{action} `{}`.", entry.label))
}

pub fn delete_context_menu_entry(entry: &ContextMenuEntry) -> Result<String, String> {
    if entry.is_protected {
        return Err(format!("Refusing to delete protected Windows entry `{}`.", entry.label));
    }
    if entry.kind == ContextMenuKind::ModernAppx {
        return Err("Modern Windows 11 (MSIX) entries can only be safely disabled/enabled, not deleted.".to_string());
    }
    if entry.requires_admin && !is_elevated() {
        return Err("Administrator privileges required to delete system-wide context menu entries.".to_string());
    }

    let bk_subkey = full_backup_subkey(entry);
    // Mandatory .reg backup BEFORE deletion — abort if backup fails!
    backup_registry_key_with_view(
        &entry.hive,
        &bk_subkey,
        1,
        &format!("Pre-delete context menu backup: {}", entry.label),
        &format!("بکاپ پیش از حذف منوی راست‌کلیک: {}", entry.label),
        RegistryView::Reg64,
    )?;

    let root = if entry.hive == "HKCU" {
        RegKey::predef(HKEY_CURRENT_USER)
    } else {
        RegKey::predef(HKEY_CLASSES_ROOT)
    };
    root.delete_subkey_all(&bk_subkey)
        .map_err(|e| format!("Failed deleting `{}`: {e}", entry.label))?;

    append_action_log(ActionLogEntry {
        id: Uuid::new_v4().to_string(),
        timestamp: Utc::now().to_rfc3339(),
        action_type: "context_menu_delete".to_string(),
        summary_en: format!("Removed context menu item `{}` (with .reg backup).", entry.label),
        summary_fa: format!("آیتم منوی راست‌کلیک «{}» با بکاپ .reg حذف شد.", entry.label),
        success: true,
        freed_bytes: 0,
        items_affected: 1,
        details: bk_subkey,
    });
    Ok(format!("Removed `{}` (backup saved).", entry.label))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_protected_context_menu_rules() {
        assert!(is_protected_entry("open", "Open", "", ContextMenuKind::ShellCommand));
        assert!(is_protected_entry("WinMedic", "Inspect with WinMedic", "", ContextMenuKind::ShellCommand));
        assert!(is_protected_entry("OpenWith", "OpenWith", "", ContextMenuKind::ShellExHandler));
        assert!(is_protected_entry("Microsoft.Windows.Shell", "Shell", "", ContextMenuKind::ModernAppx));
        assert!(is_protected_modern_package("Microsoft.WindowsTerminal_1.21.0_x64__8wekyb3d8bbwe"));
        assert!(!is_protected_modern_package("40174MouriNaruto.NanaZip_3.1.0_x64__gnj4mf6z9tkrc"));
        assert!(!is_protected_entry("OldCustomTool", "Old Tool", r"C:\Apps\OldTool\tool.exe", ContextMenuKind::ShellCommand));
        assert_eq!(friendly_package_label("7zip.App_1.0_x64__abc"), "7zip App");
    }

    #[test]
    fn test_live_readonly_context_menu_scan() {
        let rep = scan_context_menu_entries();
        assert!(rep.orphaned_count <= rep.entries.len());
        assert!(rep.disabled_count <= rep.entries.len());
    }
}
