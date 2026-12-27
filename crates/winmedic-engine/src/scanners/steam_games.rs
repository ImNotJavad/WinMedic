use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::ffi::OsStr;
use std::fs;
use std::os::windows::ffi::OsStrExt;
use std::path::PathBuf;
use windows::core::PCWSTR;
use windows::Win32::UI::Shell::ShellExecuteW;
use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;
use winreg::enums::{HKEY_CURRENT_USER, KEY_READ};
use winreg::RegKey;

const REDISTRIBUTABLES_APP_ID: &str = "228980";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SteamGameItem {
    pub app_id: String,
    pub name: String,
    pub size_bytes: u64,
    pub install_path: String,
    pub last_played_epoch: Option<i64>,
    pub days_since_played: Option<u64>,
    pub never_played: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SteamGamesReport {
    pub steam_detected: bool,
    pub library_count: usize,
    pub unplayed_games: Vec<SteamGameItem>,
    pub total_reclaimable_bytes: u64,
}

pub fn find_steam_root() -> Option<PathBuf> {
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    if let Ok(key) = hkcu.open_subkey_with_flags(r"Software\Valve\Steam", KEY_READ) {
        if let Ok(raw) = key.get_value::<String, _>("SteamPath") {
            let p = PathBuf::from(raw.trim().replace('/', "\\"));
            if p.is_dir() {
                return Some(p);
            }
        }
    }
    let fallback = PathBuf::from(r"C:\Program Files (x86)\Steam");
    if fallback.is_dir() {
        return Some(fallback);
    }
    None
}

/// Parses `"path" "<dir>"` pairs from Steam's `libraryfolders.vdf` (handles both multi-line and inline VDF).
pub fn parse_library_folders_vdf(content: &str) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let lower = content.to_lowercase();
    let bytes = content.as_bytes();
    let mut search_from = 0usize;
    while let Some(rel) = lower[search_from..].find("\"path\"") {
        let after_key = search_from + rel + 6;
        search_from = after_key;
        let rest = content[after_key..].trim_start();
        let Some(quoted) = rest.strip_prefix('"') else {
            continue;
        };
        let mut val = String::new();
        let mut chars = quoted.chars();
        while let Some(c) = chars.next() {
            if c == '\\' {
                if let Some(next) = chars.next() {
                    val.push(next);
                }
            } else if c == '"' {
                break;
            } else {
                val.push(c);
            }
        }
        let p = PathBuf::from(val.trim());
        if !p.as_os_str().is_empty() {
            out.push(p);
        }
        if search_from >= bytes.len() {
            break;
        }
    }
    out
}

pub fn discover_steam_libraries() -> Vec<PathBuf> {
    let Some(root) = find_steam_root() else {
        return Vec::new();
    };
    let mut libs = vec![root.clone()];
    let vdf = root.join("steamapps").join("libraryfolders.vdf");
    if let Ok(text) = fs::read_to_string(&vdf) {
        libs.extend(parse_library_folders_vdf(&text));
    }
    let mut seen = HashSet::new();
    let mut unique = Vec::new();
    for p in libs {
        if !p.is_dir() {
            continue;
        }
        let norm = p
            .to_string_lossy()
            .trim_end_matches('\\')
            .to_lowercase();
        if seen.insert(norm) {
            unique.push(p);
        }
    }
    unique
}

/// Returns `<library>\steamapps\shadercache` across ALL Steam libraries (all drives!).
pub fn steam_shader_cache_dirs() -> Vec<PathBuf> {
    discover_steam_libraries()
        .into_iter()
        .map(|lib| lib.join("steamapps").join("shadercache"))
        .filter(|p| p.is_dir())
        .collect()
}

fn extract_acf_value(text: &str, key_lower: &str) -> Option<String> {
    for line in text.lines() {
        let t = line.trim();
        let Some(rest) = t.strip_prefix('"') else {
            continue;
        };
        let Some(k_end) = rest.find('"') else {
            continue;
        };
        let k = &rest[..k_end];
        if !k.eq_ignore_ascii_case(key_lower) {
            continue;
        }
        let after_k = rest[k_end + 1..].trim();
        let Some(v_start) = after_k.strip_prefix('"') else {
            continue;
        };
        let Some(v_end) = v_start.find('"') else {
            continue;
        };
        return Some(v_start[..v_end].to_string());
    }
    None
}

/// Scans Steam libraries for truly installed games (skipping ghost manifests whose `common\<dir>`
/// no longer exists) and deduplicates multi-drive copies by keeping the MOST RECENTLY played copy!
pub fn scan_steam_games_in_libraries(
    libraries: &[PathBuf],
    min_age_days: u64,
    min_bytes: u64,
    now_epoch: i64,
) -> Vec<SteamGameItem> {
    let mut by_app_id: HashMap<String, SteamGameItem> = HashMap::new();

    for lib in libraries {
        let steamapps = lib.join("steamapps");
        let Ok(rd) = fs::read_dir(&steamapps) else {
            continue;
        };
        for entry in rd.flatten() {
            let p = entry.path();
            let Some(fname) = p.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if !fname.starts_with("appmanifest_") || !fname.ends_with(".acf") {
                continue;
            }
            let Ok(text) = fs::read_to_string(&p) else {
                continue;
            };
            let Some(app_id) = extract_acf_value(&text, "appid") else {
                continue;
            };
            if app_id == REDISTRIBUTABLES_APP_ID || !app_id.chars().all(|c| c.is_ascii_digit()) {
                continue;
            }
            let Some(name) = extract_acf_value(&text, "name") else {
                continue;
            };
            let Some(installdir) = extract_acf_value(&text, "installdir") else {
                continue;
            };
            let install_path = steamapps.join("common").join(&installdir);
            if !install_path.is_dir() {
                // Skip ghost manifests left behind on secondary drives
                continue;
            }
            let size_bytes = extract_acf_value(&text, "SizeOnDisk")
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(0);
            let last_played_epoch = extract_acf_value(&text, "LastPlayed")
                .and_then(|s| s.parse::<i64>().ok())
                .filter(|&ts| ts > 0);
            let days_since_played = last_played_epoch.map(|lp| {
                now_epoch.saturating_sub(lp).max(0) as u64 / 86_400
            });
            let never_played = last_played_epoch.is_none();

            let candidate = SteamGameItem {
                app_id: app_id.clone(),
                name,
                size_bytes,
                install_path: install_path.to_string_lossy().to_string(),
                last_played_epoch,
                days_since_played,
                never_played,
            };

            // If the same app_id exists in two libraries, keep the one played most recently!
            let replace = match by_app_id.get(&app_id) {
                None => true,
                Some(existing) => {
                    candidate.last_played_epoch.unwrap_or(i64::MIN)
                        > existing.last_played_epoch.unwrap_or(i64::MIN)
                }
            };
            if replace {
                by_app_id.insert(app_id, candidate);
            }
        }
    }

    let mut filtered: Vec<SteamGameItem> = by_app_id
        .into_values()
        .filter(|g| {
            g.size_bytes >= min_bytes
                && (g.never_played
                    || g.days_since_played.map(|d| d >= min_age_days).unwrap_or(true))
        })
        .collect();
    filtered.sort_by_key(|g| std::cmp::Reverse(g.size_bytes));
    filtered
}

pub fn scan_unplayed_steam_games(min_age_days: u64, min_bytes: u64) -> SteamGamesReport {
    let libs = discover_steam_libraries();
    if libs.is_empty() {
        return SteamGamesReport {
            steam_detected: false,
            library_count: 0,
            unplayed_games: Vec::new(),
            total_reclaimable_bytes: 0,
        };
    }
    let now_epoch = Utc::now().timestamp();
    let games = scan_steam_games_in_libraries(&libs, min_age_days, min_bytes, now_epoch);
    let total_reclaimable_bytes = games.iter().map(|g| g.size_bytes).sum();
    SteamGamesReport {
        steam_detected: true,
        library_count: libs.len(),
        unplayed_games: games,
        total_reclaimable_bytes,
    }
}

/// Hands off uninstallation safely to Steam itself via the official `steam://uninstall/<appid>` URI.
pub fn launch_steam_uninstall(app_id: &str) -> Result<(), String> {
    let trimmed = app_id.trim();
    if trimmed.is_empty() || !trimmed.chars().all(|c| c.is_ascii_digit()) {
        return Err(format!("Invalid Steam AppID: '{trimmed}'"));
    }
    let uri = format!("steam://uninstall/{trimmed}");
    let verb: Vec<u16> = OsStr::new("open")
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let target: Vec<u16> = OsStr::new(&uri)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let res = unsafe {
        ShellExecuteW(
            None,
            PCWSTR(verb.as_ptr()),
            PCWSTR(target.as_ptr()),
            PCWSTR::null(),
            PCWSTR::null(),
            SW_SHOWNORMAL,
        )
    };
    if (res.0 as isize) > 32 {
        Ok(())
    } else {
        Err(format!("Failed opening Steam uninstall dialog for AppID {trimmed}."))
    }
}

pub fn format_last_played_date(epoch: i64) -> String {
    DateTime::<Utc>::from_timestamp(epoch, 0)
        .map(|dt| dt.format("%Y-%m-%d").to_string())
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    #[test]
    fn test_steam_vdf_parser_and_multi_library_dedup() {
        let vdf = r#"
        "libraryfolders"
        {
            "0" { "path" "C:\\Program Files (x86)\\Steam" }
            "1" { "path" "D:\\SteamLibrary" }
        }
        "#;
        let libs = parse_library_folders_vdf(vdf);
        assert_eq!(libs.len(), 2);
        assert_eq!(libs[1], PathBuf::from(r"D:\SteamLibrary"));

        let tmp = std::env::temp_dir().join(format!("winmedic_steam_{}", Uuid::new_v4()));
        let lib1 = tmp.join("lib1");
        let lib2 = tmp.join("lib2");
        fs::create_dir_all(lib1.join(r"steamapps\common\OldGame")).unwrap();
        fs::create_dir_all(lib1.join(r"steamapps\common\ActiveGame")).unwrap();
        fs::create_dir_all(lib2.join(r"steamapps\common\ActiveGame")).unwrap();
        fs::create_dir_all(lib2.join(r"steamapps\common\NeverPlayed")).unwrap();

        let now = 1_700_000_000i64;
        let old_ts = now - (90 * 86_400);
        let recent_ts = now - (5 * 86_400);

        // Old game (90 days ago, 5 GB) -> SHOULD appear
        fs::write(
            lib1.join(r"steamapps\appmanifest_1001.acf"),
            format!("\"AppState\" {{\n\"appid\" \"1001\"\n\"name\" \"Old RPG\"\n\"installdir\" \"OldGame\"\n\"SizeOnDisk\" \"5368709120\"\n\"LastPlayed\" \"{old_ts}\"\n}}"),
        ).unwrap();

        // Active game has stale copy in lib1 (90d ago) AND fresh copy in lib2 (5d ago) -> MUST NOT appear!
        fs::write(
            lib1.join(r"steamapps\appmanifest_2002.acf"),
            format!("\"AppState\" {{\n\"appid\" \"2002\"\n\"name\" \"Active FPS\"\n\"installdir\" \"ActiveGame\"\n\"SizeOnDisk\" \"10737418240\"\n\"LastPlayed\" \"{old_ts}\"\n}}"),
        ).unwrap();
        fs::write(
            lib2.join(r"steamapps\appmanifest_2002.acf"),
            format!("\"AppState\" {{\n\"appid\" \"2002\"\n\"name\" \"Active FPS\"\n\"installdir\" \"ActiveGame\"\n\"SizeOnDisk\" \"10737418240\"\n\"LastPlayed\" \"{recent_ts}\"\n}}"),
        ).unwrap();

        // Ghost manifest with missing install dir -> MUST be skipped
        fs::write(
            lib1.join(r"steamapps\appmanifest_3003.acf"),
            format!("\"AppState\" {{\n\"appid\" \"3003\"\n\"name\" \"Ghost\"\n\"installdir\" \"MissingDir\"\n\"SizeOnDisk\" \"8589934592\"\n\"LastPlayed\" \"{old_ts}\"\n}}"),
        ).unwrap();

        // Never-played game (no LastPlayed key, 2 GB) -> SHOULD appear
        fs::write(
            lib2.join(r"steamapps\appmanifest_4004.acf"),
            "\"AppState\" {\n\"appid\" \"4004\"\n\"name\" \"Backlog Sim\"\n\"installdir\" \"NeverPlayed\"\n\"SizeOnDisk\" \"2147483648\"\n}",
        ).unwrap();

        let games = scan_steam_games_in_libraries(&[lib1, lib2], 60, 1 << 30, now);
        assert_eq!(games.len(), 2);
        assert_eq!(games[0].app_id, "1001");
        assert_eq!(games[1].app_id, "4004");
        assert!(games[1].never_played);

        assert!(launch_steam_uninstall("abc;calc").is_err());

        let _ = fs::remove_dir_all(&tmp);
    }
}
