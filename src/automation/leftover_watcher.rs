use crate::utils::fs_utils::scan_directory_safe;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::ffi::OsStr;
use std::fs;
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tokio::sync::mpsc::UnboundedSender;
use uuid::Uuid;
use windows::core::PCWSTR;
use windows::Win32::Foundation::{CloseHandle, HANDLE, WAIT_OBJECT_0, WAIT_TIMEOUT};
use windows::Win32::System::Registry::{
    RegCloseKey, RegNotifyChangeKeyValue, RegOpenKeyExW, HKEY, HKEY_CURRENT_USER,
    HKEY_LOCAL_MACHINE, KEY_NOTIFY, KEY_READ, KEY_WOW64_32KEY, KEY_WOW64_64KEY,
    REG_NOTIFY_CHANGE_NAME,
};
use windows::Win32::System::Threading::{CreateEventW, WaitForMultipleObjects};
use winreg::enums::{HKEY_CURRENT_USER as WR_HKCU, HKEY_LOCAL_MACHINE as WR_HKLM, KEY_READ as WR_READ};
use winreg::RegKey;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UninstallSnapshotEntry {
    pub key_name: String,
    pub display_name: String,
    pub publisher: String,
    pub install_location: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DetectedUninstallEvent {
    pub id: String,
    pub app_name: String,
    pub publisher: String,
    pub leftover_paths: Vec<String>,
    pub total_bytes: u64,
    pub detected_at: String,
}

const PROTECTED_WATCH_VENDORS: &[&str] = &[
    "microsoft",
    "windows",
    "windowsapps",
    "packages",
    "google",
    "apple",
    "adobe",
    "nvidia",
    "amd",
    "intel",
    "python",
    "jetbrains",
    "oracle",
    "mozilla",
    "valve",
    "steam",
    "discord",
    "riot games",
    "epic games",
    "common files",
    "package cache",
    "usoshared",
    "usoprivate",
    "crossdevice",
    "defender",
    "crashdumps",
    "temp",
    "d3dscache",
    "programs",
    "dotnet",
    "msbuild",
    "realtek",
    "publishers",
];

fn to_wide(s: &OsStr) -> Vec<u16> {
    s.encode_wide().chain(std::iter::once(0)).collect()
}

fn read_uninstall_hive(
    scope: &str,
    hive: winreg::HKEY,
    subkey: &str,
    flags: u32,
    out: &mut HashMap<String, UninstallSnapshotEntry>,
) {
    let root = RegKey::predef(hive);
    let Ok(key) = root.open_subkey_with_flags(subkey, flags) else {
        return;
    };
    for name in key.enum_keys().flatten() {
        let Ok(sk) = key.open_subkey_with_flags(&name, flags) else {
            continue;
        };
        let display_name = sk.get_value::<String, _>("DisplayName").unwrap_or_default();
        let display_name = display_name.trim().to_string();
        if display_name.is_empty() {
            continue;
        }
        let publisher = sk
            .get_value::<String, _>("Publisher")
            .unwrap_or_default()
            .trim()
            .to_string();
        let install_location = sk
            .get_value::<String, _>("InstallLocation")
            .unwrap_or_default()
            .trim()
            .to_string();
        let id = format!("{scope}:{name}").to_lowercase();
        out.insert(
            id,
            UninstallSnapshotEntry {
                key_name: name,
                display_name,
                publisher,
                install_location,
            },
        );
    }
}

pub fn snapshot_uninstall_registry() -> HashMap<String, UninstallSnapshotEntry> {
    let mut map = HashMap::new();
    let sub = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall";
    let sub_cu = r"Software\Microsoft\Windows\CurrentVersion\Uninstall";
    read_uninstall_hive("hkcu", WR_HKCU, sub_cu, WR_READ, &mut map);
    read_uninstall_hive("hklm64", WR_HKLM, sub, WR_READ | KEY_WOW64_64KEY.0, &mut map);
    read_uninstall_hive("hklm32", WR_HKLM, sub, WR_READ | KEY_WOW64_32KEY.0, &mut map);
    map
}

/// Computes entries present in `before` that were removed from `after` (newly uninstalled apps).
pub fn diff_uninstall_snapshots(
    before: &HashMap<String, UninstallSnapshotEntry>,
    after: &HashMap<String, UninstallSnapshotEntry>,
) -> Vec<UninstallSnapshotEntry> {
    let mut removed = Vec::new();
    let mut seen_names = HashSet::new();
    for (k, entry) in before {
        if !after.contains_key(k) {
            let norm = entry.display_name.trim().to_lowercase();
            // Avoid alerting on an app that just upgraded its version key
            let still_installed = after
                .values()
                .any(|a| a.display_name.trim().to_lowercase() == norm);
            if !still_installed && seen_names.insert(norm) {
                removed.push(entry.clone());
            }
        }
    }
    removed
}

fn normalized_match_tokens(entry: &UninstallSnapshotEntry) -> Vec<String> {
    let mut tokens = Vec::new();
    let add_tok = |raw: &str, out: &mut Vec<String>| {
        let low = raw.trim().to_lowercase();
        if low.len() < 4 || PROTECTED_WATCH_VENDORS.contains(&low.as_str()) {
            return;
        }
        if !out.iter().any(|t| t == &low) {
            out.push(low);
        }
    };

    // Full display name (strip trailing version numbers like "MyApp 2.4.1")
    let dn = entry.display_name.trim();
    add_tok(dn, &mut tokens);
    let stripped_ver = dn
        .split_whitespace()
        .take_while(|w| !w.chars().next().map(|c| c.is_ascii_digit()).unwrap_or(false))
        .collect::<Vec<_>>()
        .join(" ");
    add_tok(&stripped_ver, &mut tokens);

    // Compact alphanumeric token (e.g., "My Cool App" -> "mycoolapp")
    let compact: String = stripped_ver
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .collect::<String>()
        .to_lowercase();
    if compact.len() >= 5 {
        add_tok(&compact, &mut tokens);
    }

    // Install location folder basename
    if !entry.install_location.trim().is_empty() {
        let clean = entry.install_location.trim().trim_matches('"');
        if let Some(base) = Path::new(clean).file_name().and_then(|n| n.to_str()) {
            add_tok(base, &mut tokens);
        }
    }

    tokens
}

/// Scans the given root folders (depth 1 only) for high-precision leftover directories belonging
/// to a just-uninstalled app. Strictly ignores protected OS/vendor top-level folders.
pub fn find_targeted_leftovers_in_roots(
    entry: &UninstallSnapshotEntry,
    roots: &[PathBuf],
) -> Vec<(PathBuf, u64)> {
    let tokens = normalized_match_tokens(entry);
    if tokens.is_empty() {
        return Vec::new();
    }

    let mut found = Vec::new();
    let mut seen = HashSet::new();
    for root in roots {
        let Ok(rd) = fs::read_dir(root) else {
            continue;
        };
        for item in rd.flatten() {
            let p = item.path();
            if !p.is_dir() {
                continue;
            }
            let Some(name) = p.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            let nl = name.trim().to_lowercase();
            if nl.len() < 4 || PROTECTED_WATCH_VENDORS.contains(&nl.as_str()) {
                continue;
            }
            let matched = tokens.contains(&nl);
            if matched {
                let norm = p.to_string_lossy().to_lowercase();
                if seen.insert(norm) {
                    let bytes = scan_directory_safe(&p, Some(4), 0).total_bytes;
                    found.push((p, bytes));
                }
            }
        }
    }

    found.sort_by_key(|a| std::cmp::Reverse(a.1));
    found
}

fn default_leftover_scan_roots() -> Vec<PathBuf> {
    let mut roots = Vec::new();
    if let Ok(local) = std::env::var("LOCALAPPDATA") {
        let p = PathBuf::from(&local);
        if p.is_dir() {
            roots.push(p);
        }
    }
    if let Ok(roaming) = std::env::var("APPDATA") {
        let p = PathBuf::from(&roaming);
        if p.is_dir() {
            roots.push(p);
        }
    }
    if let Ok(profile) = std::env::var("USERPROFILE") {
        let locallow = PathBuf::from(&profile).join("AppData").join("LocalLow");
        if locallow.is_dir() {
            roots.push(locallow);
        }
    }
    if let Ok(pd) = std::env::var("ProgramData") {
        let p = PathBuf::from(&pd);
        if p.is_dir() {
            roots.push(p);
        }
    }
    roots
}

/// Spawns a lightweight background OS-thread watcher using native Win32 `RegNotifyChangeKeyValue`.
/// Zero polling while idle (sleeps in `WaitForMultipleObjects` with 1500ms cancel check).
pub fn spawn_leftover_watcher(
    enabled_flag: Arc<AtomicBool>,
    tx: UnboundedSender<DetectedUninstallEvent>,
) -> std::thread::JoinHandle<()> {
    std::thread::Builder::new()
        .name("winmedic-uninstall-watcher".to_string())
        .spawn(move || {
            let specs: [(HKEY, &str, u32); 3] = [
                (
                    HKEY_CURRENT_USER,
                    r"Software\Microsoft\Windows\CurrentVersion\Uninstall",
                    (KEY_NOTIFY | KEY_READ).0,
                ),
                (
                    HKEY_LOCAL_MACHINE,
                    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
                    (KEY_NOTIFY | KEY_READ | KEY_WOW64_64KEY).0,
                ),
                (
                    HKEY_LOCAL_MACHINE,
                    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
                    (KEY_NOTIFY | KEY_READ | KEY_WOW64_32KEY).0,
                ),
            ];

            let mut watched: Vec<(HKEY, HANDLE)> = Vec::new();
            for (root, sub, flags) in specs {
                let sub_w = to_wide(OsStr::new(sub));
                let mut hkey = HKEY::default();
                let rc = unsafe {
                    RegOpenKeyExW(
                        root,
                        PCWSTR(sub_w.as_ptr()),
                        0,
                        windows::Win32::System::Registry::REG_SAM_FLAGS(flags),
                        &mut hkey,
                    )
                };
                if rc.is_err() || hkey.is_invalid() {
                    continue;
                }
                let Ok(ev) = (unsafe { CreateEventW(None, false, false, PCWSTR::null()) }) else {
                    unsafe {
                        let _ = RegCloseKey(hkey);
                    }
                    continue;
                };
                if unsafe {
                    RegNotifyChangeKeyValue(hkey, false, REG_NOTIFY_CHANGE_NAME, ev, true)
                }
                .is_ok()
                {
                    watched.push((hkey, ev));
                } else {
                    unsafe {
                        let _ = CloseHandle(ev);
                        let _ = RegCloseKey(hkey);
                    }
                }
            }

            if watched.is_empty() {
                return;
            }

            let mut last_snapshot = snapshot_uninstall_registry();
            let roots = default_leftover_scan_roots();
            let events: Vec<HANDLE> = watched.iter().map(|(_, ev)| *ev).collect();

            while enabled_flag.load(Ordering::Relaxed) {
                let wait_res = unsafe { WaitForMultipleObjects(&events, false, 1500) };
                if wait_res == WAIT_TIMEOUT {
                    continue;
                }
                let idx = wait_res.0.wrapping_sub(WAIT_OBJECT_0.0) as usize;
                if idx >= watched.len() {
                    break;
                }

                // Re-arm the triggered registry notification handle
                let (hkey, ev) = watched[idx];
                let _ = unsafe {
                    RegNotifyChangeKeyValue(hkey, false, REG_NOTIFY_CHANGE_NAME, ev, true)
                };

                // Debounce multi-key uninstallers before diffing
                std::thread::sleep(std::time::Duration::from_millis(1200));
                if !enabled_flag.load(Ordering::Relaxed) {
                    break;
                }

                let current_snapshot = snapshot_uninstall_registry();
                let removed = diff_uninstall_snapshots(&last_snapshot, &current_snapshot);
                last_snapshot = current_snapshot;

                for entry in removed {
                    let leftovers = find_targeted_leftovers_in_roots(&entry, &roots);
                    if leftovers.is_empty() {
                        continue;
                    }
                    let total_bytes: u64 = leftovers.iter().map(|(_, sz)| *sz).sum();
                    let paths: Vec<String> = leftovers
                        .into_iter()
                        .map(|(p, _)| p.to_string_lossy().to_string())
                        .collect();
                    let _ = tx.send(DetectedUninstallEvent {
                        id: Uuid::new_v4().to_string(),
                        app_name: entry.display_name,
                        publisher: entry.publisher,
                        leftover_paths: paths,
                        total_bytes,
                        detected_at: Utc::now().to_rfc3339(),
                    });
                }
            }

            for (hkey, ev) in watched {
                unsafe {
                    let _ = CloseHandle(ev);
                    let _ = RegCloseKey(hkey);
                }
            }
        })
        .expect("failed spawning uninstall leftover watcher thread")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_diff_uninstall_snapshots_detects_removed_and_ignores_upgrades() {
        let mut before = HashMap::new();
        before.insert(
            "hkcu:demo1".to_string(),
            UninstallSnapshotEntry {
                key_name: "demo1".to_string(),
                display_name: "DemoEditor 1.0".to_string(),
                publisher: "Acme".to_string(),
                install_location: r"C:\Apps\DemoEditor".to_string(),
            },
        );
        before.insert(
            "hkcu:upgraded_v1".to_string(),
            UninstallSnapshotEntry {
                key_name: "upgraded_v1".to_string(),
                display_name: "CoolTool".to_string(),
                publisher: "CoolCorp".to_string(),
                install_location: String::new(),
            },
        );

        let mut after = HashMap::new();
        after.insert(
            "hkcu:upgraded_v2".to_string(),
            UninstallSnapshotEntry {
                key_name: "upgraded_v2".to_string(),
                display_name: "CoolTool".to_string(),
                publisher: "CoolCorp".to_string(),
                install_location: String::new(),
            },
        );

        let diff = diff_uninstall_snapshots(&before, &after);
        assert_eq!(diff.len(), 1);
        assert_eq!(diff[0].display_name, "DemoEditor 1.0");
    }

    #[test]
    fn test_find_targeted_leftovers_in_temp_dir_and_protects_vendors() {
        let tmp = std::env::temp_dir().join(format!("winmedic_watch_{}", Uuid::new_v4()));
        let app_dir = tmp.join("DemoEditor");
        let ms_dir = tmp.join("Microsoft");
        fs::create_dir_all(&app_dir).unwrap();
        fs::create_dir_all(&ms_dir).unwrap();
        fs::write(app_dir.join("cache.bin"), vec![1u8; 4096]).unwrap();
        fs::write(ms_dir.join("keep.bin"), vec![2u8; 4096]).unwrap();

        let entry = UninstallSnapshotEntry {
            key_name: "demo1".to_string(),
            display_name: "DemoEditor 2.1".to_string(),
            publisher: "Acme".to_string(),
            install_location: r"C:\Programs\DemoEditor".to_string(),
        };
        let found = find_targeted_leftovers_in_roots(&entry, std::slice::from_ref(&tmp));
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].0, app_dir);
        assert_eq!(found[0].1, 4096);

        // Protected vendor must NEVER match
        let ms_entry = UninstallSnapshotEntry {
            key_name: "ms1".to_string(),
            display_name: "Microsoft".to_string(),
            publisher: "Microsoft".to_string(),
            install_location: String::new(),
        };
        let found_ms = find_targeted_leftovers_in_roots(&ms_entry, std::slice::from_ref(&tmp));
        assert!(found_ms.is_empty());

        let _ = fs::remove_dir_all(&tmp);
    }
}
