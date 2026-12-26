use crate::safety::process_control::{snapshot_process_tree, ProcNode};
use crate::safety::verdict::SafetyVerdict;
use crate::utils::fs_utils::{
    get_drive_space, is_reparse_point, query_locking_processes_rm, scan_directory_safe,
    strip_extended_path_prefix,
};
use rayon::prelude::*;
use rusqlite::Connection;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::Instant;
use walkdir::WalkDir;

fn pids_from_tree(procs: &[String], tree: &HashMap<u32, ProcNode>) -> Vec<u32> {
    if procs.is_empty() {
        return Vec::new();
    }
    let targets: HashSet<String> = procs.iter().map(|s| s.to_lowercase()).collect();
    let mut pids: Vec<u32> = tree
        .values()
        .filter(|n| targets.contains(&n.exe_name.to_lowercase()))
        .map(|n| n.pid)
        .collect();
    pids.sort_unstable();
    pids.dedup();
    pids
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppCacheGroup {
    pub id: String,
    pub app_name: String,
    pub brand_key: String,
    pub total_bytes: u64,
    pub file_count: usize,
    pub paths: Vec<String>,
    #[serde(default)]
    pub path_sizes: Vec<(String, u64)>,
    pub verdict: SafetyVerdict,
    pub knowledge_id: Option<String>,
    pub category: String, // "browser" | "app" | "system_temp" | "shader"
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SqliteCompactionCandidate {
    pub id: String,
    pub app_name: String,
    pub db_path: String,
    pub file_size_bytes: u64,
    pub reclaimable_bytes: u64,
    pub freelist_pages: u32,
    pub page_size: u32,
    pub verdict: SafetyVerdict,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppCachesScanReport {
    pub groups: Vec<AppCacheGroup>,
    pub sqlite_candidates: Vec<SqliteCompactionCandidate>,
    pub total_reclaimable_bytes: u64,
    pub duration_ms: u64,
}

struct GroupSpec {
    id: &'static str,
    app_name: &'static str,
    brand_key: &'static str,
    knowledge_id: Option<&'static str>,
    category: &'static str,
    owning_procs: &'static [&'static str],
    caution_reason: Option<(&'static str, &'static str)>,
    paths: Vec<PathBuf>,
}

fn collect_opera_cache_dirs(opera_root: &Path) -> Vec<PathBuf> {
    let mut out = collect_chromium_cache_dirs(opera_root);
    // Classic Opera Stable & Opera GX store Cache directly under `Opera Stable\` (no `Default\` subfolder)
    if opera_root.exists() && opera_root.is_dir() && !is_reparse_point(opera_root) {
        for sub in [
            r"Cache\Cache_Data",
            "Cache",
            r"Code Cache\js",
            r"Code Cache\wasm",
            "GPUCache",
            r"Service Worker\CacheStorage",
        ] {
            let cand = opera_root.join(sub);
            if cand.exists() && cand.is_dir() && !is_reparse_point(&cand) {
                if sub == "Cache" && opera_root.join(r"Cache\Cache_Data").exists() {
                    continue;
                }
                if !out.iter().any(|p| p.to_string_lossy().eq_ignore_ascii_case(&cand.to_string_lossy())) {
                    out.push(cand);
                }
            }
        }
    }
    out
}

fn collect_chromium_cache_dirs(user_data_root: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    if !user_data_root.exists() {
        return out;
    }
    if let Ok(rd) = fs::read_dir(user_data_root) {
        for ent in rd.flatten() {
            let name = ent.file_name().to_string_lossy().to_string();
            if name == "Default" || name.starts_with("Profile ") || name == "System Profile" {
                let prof = ent.path();
                for sub in [
                    r"Cache\Cache_Data",
                    "Cache",
                    r"Code Cache\js",
                    r"Code Cache\wasm",
                    "GPUCache",
                    r"Service Worker\CacheStorage",
                ] {
                    let cand = prof.join(sub);
                    if cand.exists() && cand.is_dir() && !is_reparse_point(&cand) {
                        if sub == "Cache" && prof.join(r"Cache\Cache_Data").exists() {
                            continue;
                        }
                        out.push(cand);
                    }
                }
            }
        }
    }
    for extra in ["GrShaderCache", "ShaderCache", "GraphiteDawnCache"] {
        let cand = user_data_root.join(extra);
        if cand.exists() && cand.is_dir() && !is_reparse_point(&cand) {
            out.push(cand);
        }
    }
    out
}

/// Discovers embedded Chromium cache directories (`Cache`, `Code Cache`, `GPUCache`) inside an app
/// folder ONLY when verified by Chromium's sibling structure (`Code Cache` / `GPUCache` / `Cache\Cache_Data`),
/// guaranteeing we NEVER accidentally match an ordinary user data directory named `cache`.
pub fn find_chromium_caches_under(root: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    if !root.is_dir() || is_reparse_point(root) {
        return found;
    }
    let mut it = walkdir::WalkDir::new(root)
        .max_depth(6)
        .follow_links(false)
        .into_iter();
    while let Some(entry_res) = it.next() {
        let Ok(entry) = entry_res else {
            continue;
        };
        if !entry.file_type().is_dir() {
            continue;
        }
        let p = entry.path();
        if entry.depth() > 0 && is_reparse_point(p) {
            it.skip_current_dir();
            continue;
        }
        let Some(name) = p.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !matches!(name, "Cache" | "Code Cache" | "GPUCache") {
            continue;
        }
        let Some(parent) = p.parent() else {
            continue;
        };
        let is_chromium_layout = parent.join("Code Cache").is_dir()
            || parent.join("GPUCache").is_dir()
            || parent.join("Cache").join("Cache_Data").is_dir();
        if is_chromium_layout {
            found.push(p.to_path_buf());
            it.skip_current_dir();
        }
    }
    found
}

fn collect_electron_cache_dirs(app_root: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    if !app_root.exists() {
        return out;
    }
    for sub in ["Cache", "Code Cache", "GPUCache", "DawnCache", "Crashpad", "logs"] {
        let cand = app_root.join(sub);
        if cand.exists() && cand.is_dir() && !is_reparse_point(&cand) {
            out.push(cand);
        }
    }
    let parts = app_root.join("Partitions");
    if parts.exists() && parts.is_dir() {
        if let Ok(rd) = fs::read_dir(&parts) {
            for ent in rd.flatten() {
                for sub in ["Cache", "Code Cache", "GPUCache"] {
                    let cand = ent.path().join(sub);
                    if cand.exists() && cand.is_dir() && !is_reparse_point(&cand) {
                        out.push(cand);
                    }
                }
            }
        }
    }
    out
}

/// Reads the 100-byte SQLite header directly without opening or locking the database.
/// Returns `(page_size, freelist_pages)` if valid SQLite3 file.
pub fn inspect_sqlite_header(path: &Path) -> Option<(u32, u32)> {
    let mut f = File::open(path).ok()?;
    let mut hdr = [0u8; 100];
    f.read_exact(&mut hdr).ok()?;
    if &hdr[0..16] != b"SQLite format 3\0" {
        return None;
    }
    let raw_ps = u16::from_be_bytes([hdr[16], hdr[17]]);
    let page_size = if raw_ps == 1 { 65536u32 } else { raw_ps as u32 };
    if page_size < 512 {
        return None;
    }
    let freelist_pages = u32::from_be_bytes([hdr[36], hdr[37], hdr[38], hdr[39]]);
    Some((page_size, freelist_pages))
}

fn infer_app_from_db_path(path: &Path) -> (String, Vec<String>) {
    let low = path.to_string_lossy().to_lowercase();
    if low.contains("\\google\\chrome\\") {
        ("Google Chrome".to_string(), vec!["chrome.exe".to_string()])
    } else if low.contains("\\microsoft\\edge\\") {
        ("Microsoft Edge".to_string(), vec!["msedge.exe".to_string()])
    } else if low.contains("\\brave-browser\\") {
        ("Brave".to_string(), vec!["brave.exe".to_string()])
    } else if low.contains("\\mozilla\\firefox\\") {
        ("Firefox".to_string(), vec!["firefox.exe".to_string()])
    } else if low.contains("\\code\\") {
        ("VS Code".to_string(), vec!["code.exe".to_string()])
    } else if low.contains("\\cursor\\") {
        ("Cursor".to_string(), vec!["cursor.exe".to_string()])
    } else if low.contains("\\discord\\") {
        ("Discord".to_string(), vec!["discord.exe".to_string()])
    } else if low.contains("\\opera software\\") {
        ("Opera".to_string(), vec!["opera.exe".to_string()])
    } else if low.contains("\\vivaldi\\") {
        ("Vivaldi".to_string(), vec!["vivaldi.exe".to_string()])
    } else if low.contains("\\arc\\") {
        ("Arc".to_string(), vec!["arc.exe".to_string()])
    } else if low.contains("\\slack\\") {
        ("Slack".to_string(), vec!["slack.exe".to_string()])
    } else if low.contains("\\teams\\") {
        (
            "Microsoft Teams".to_string(),
            vec!["teams.exe".to_string(), "ms-teams.exe".to_string()],
        )
    } else if low.contains("\\windsurf\\") {
        ("Windsurf".to_string(), vec!["windsurf.exe".to_string()])
    } else if low.contains("\\spotify\\") {
        ("Spotify".to_string(), vec!["spotify.exe".to_string()])
    } else {
        let parent = path
            .parent()
            .and_then(|p| p.file_name())
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| "SQLite Database".to_string());
        (parent, vec![])
    }
}

/// Scans well-known app data roots for large SQLite databases (>= 20 MB) with significant
/// reclaimable freelist waste (>= 5 MB). Zero locks acquired during scan!
pub fn scan_sqlite_compaction_candidates(
    roots: &[PathBuf],
    min_db_bytes: u64,
    min_reclaimable_bytes: u64,
) -> Vec<SqliteCompactionCandidate> {
    let mut candidates = Vec::new();
    let proc_tree = snapshot_process_tree();

    for root in roots {
        if !root.exists() || is_reparse_point(root) {
            continue;
        }
        let mut it = WalkDir::new(root)
            .max_depth(4)
            .follow_links(false)
            .into_iter();
        while let Some(ent_res) = it.next() {
            let Ok(ent) = ent_res else { continue };
            let p = ent.path();
            if ent.depth() > 0 && ent.file_type().is_dir() && is_reparse_point(p) {
                it.skip_current_dir();
                continue;
            }
            if !ent.file_type().is_file() {
                continue;
            }
            let Ok(meta) = ent.metadata() else { continue };
            let file_size = meta.len();
            if file_size < min_db_bytes {
                continue;
            }
            let Some((page_size, freelist_pages)) = inspect_sqlite_header(p) else {
                continue;
            };
            let reclaimable = (freelist_pages as u64).saturating_mul(page_size as u64);
            if reclaimable < min_reclaimable_bytes {
                continue;
            }
            let (app_name, procs) = infer_app_from_db_path(p);
            let running = pids_from_tree(&procs, &proc_tree);
            let verdict = if !running.is_empty() {
                SafetyVerdict::QuitFirst {
                    app_name: app_name.clone(),
                    process_names: procs,
                    pids: running,
                }
            } else {
                SafetyVerdict::Safe
            };
            let p_str = p.to_string_lossy().to_string();
            candidates.push(SqliteCompactionCandidate {
                id: format!("sqlite_{}", candidates.len()),
                app_name,
                db_path: p_str,
                file_size_bytes: file_size,
                reclaimable_bytes: reclaimable,
                freelist_pages,
                page_size,
                verdict,
            });
        }
    }

    candidates.sort_by_key(|a| std::cmp::Reverse(a.reclaimable_bytes));
    candidates.truncate(25);
    candidates
}

fn extract_drive_root(path: &Path) -> Option<String> {
    let clean = strip_extended_path_prefix(path);
    let s = clean.to_string_lossy();
    let bytes = s.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        Some(format!("{}:\\", (bytes[0] as char).to_ascii_uppercase()))
    } else {
        None
    }
}

/// Safely compacts a SQLite database via `VACUUM` after verifying:
/// 1. Not a protected Windows system path & no reparse points in ancestry
/// 2. Owner app is not running AND no open Restart Manager file lock exists
/// 3. Free space on the drive is verified (`total_bytes > 0`) and `>= 2.2x` the database file size
pub fn compact_sqlite_database(db_path: &Path) -> Result<(u64, u64), String> {
    let clean = strip_extended_path_prefix(db_path);
    if !clean.exists() || !clean.is_file() {
        return Err("Database file does not exist.".to_string());
    }
    if crate::safety::guard::is_system_protected_path(&clean) {
        return Err("Blocked: protected Windows system database cannot be compacted.".to_string());
    }
    if crate::safety::guard::has_reparse_point_in_ancestry(&clean) {
        return Err("Blocked symlink or junction in database path.".to_string());
    }
    let before = fs::metadata(&clean)
        .map_err(|e| format!("Failed reading database metadata: {e}"))?
        .len();
    if inspect_sqlite_header(&clean).is_none() {
        return Err("Target file is not a valid SQLite3 database.".to_string());
    }

    let drive_root = extract_drive_root(&clean)
        .ok_or_else(|| "Could not determine local drive root for safe SQLite VACUUM.".to_string())?;
    let (total_bytes, free_bytes) = get_drive_space(&drive_root);
    if total_bytes == 0 {
        return Err(format!(
            "Could not verify free disk space on '{drive_root}' before SQLite VACUUM."
        ));
    }
    let required_free = before.saturating_mul(22) / 10;
    if free_bytes < required_free {
        return Err(format!(
            "Not enough free disk space for safe SQLite VACUUM (need at least {:.1} MB free).",
            required_free as f64 / (1024.0 * 1024.0)
        ));
    }

    let (app_name, procs) = infer_app_from_db_path(&clean);
    let proc_tree = snapshot_process_tree();
    if !pids_from_tree(&procs, &proc_tree).is_empty() {
        return Err(format!(
            "{app_name} is currently running. Please quit it first before compacting its database."
        ));
    }
    let locks = query_locking_processes_rm(&clean);
    if !locks.is_empty() {
        let holder = locks[0].0.clone();
        return Err(format!(
            "Database is currently locked by {holder}. Please quit it first before compacting."
        ));
    }

    let conn = Connection::open(&clean)
        .map_err(|e| format!("Could not open database for VACUUM: {e}"))?;
    conn.busy_timeout(std::time::Duration::from_millis(500))
        .map_err(|e| format!("Failed setting busy timeout: {e}"))?;
    conn.execute_batch("VACUUM;")
        .map_err(|e| format!("SQLite VACUUM failed (database may be locked): {e}"))?;
    drop(conn);

    let after = fs::metadata(&clean).map(|m| m.len()).unwrap_or(before);
    Ok((before, before.saturating_sub(after)))
}

pub fn scan_app_caches() -> AppCachesScanReport {
    let start = Instant::now();
    let local = std::env::var("LOCALAPPDATA").map(PathBuf::from).unwrap_or_default();
    let roaming = std::env::var("APPDATA").map(PathBuf::from).unwrap_or_default();
    let temp = std::env::var("TEMP")
        .map(PathBuf::from)
        .unwrap_or_else(|_| local.join("Temp"));

    let mut specs: Vec<GroupSpec> = Vec::new();

    if !local.as_os_str().is_empty() {
        specs.push(GroupSpec {
            id: "cache_chrome",
            app_name: "Google Chrome",
            brand_key: "chrome",
            knowledge_id: Some("browser_chrome"),
            category: "browser",
            owning_procs: &["chrome.exe"],
            caution_reason: None,
            paths: collect_chromium_cache_dirs(&local.join(r"Google\Chrome\User Data")),
        });
        specs.push(GroupSpec {
            id: "cache_edge",
            app_name: "Microsoft Edge",
            brand_key: "edge",
            knowledge_id: Some("browser_edge"),
            category: "browser",
            owning_procs: &["msedge.exe"],
            caution_reason: None,
            paths: collect_chromium_cache_dirs(&local.join(r"Microsoft\Edge\User Data")),
        });
        specs.push(GroupSpec {
            id: "cache_brave",
            app_name: "Brave Browser",
            brand_key: "brave",
            knowledge_id: Some("browser_brave"),
            category: "browser",
            owning_procs: &["brave.exe"],
            caution_reason: None,
            paths: collect_chromium_cache_dirs(&local.join(r"BraveSoftware\Brave-Browser\User Data")),
        });
        let mut ff_dirs = Vec::new();
        let ff_root = local.join(r"Mozilla\Firefox\Profiles");
        if ff_root.exists() {
            if let Ok(rd) = fs::read_dir(&ff_root) {
                for ent in rd.flatten() {
                    let c = ent.path().join(r"cache2\entries");
                    if c.exists() && c.is_dir() {
                        ff_dirs.push(c);
                    }
                }
            }
        }
        specs.push(GroupSpec {
            id: "cache_firefox",
            app_name: "Mozilla Firefox",
            brand_key: "firefox",
            knowledge_id: Some("browser_firefox"),
            category: "browser",
            owning_procs: &["firefox.exe"],
            caution_reason: None,
            paths: ff_dirs,
        });
        let mut alt_browsers = collect_chromium_cache_dirs(&local.join(r"Vivaldi\User Data"));
        alt_browsers.extend(collect_opera_cache_dirs(&local.join(r"Opera Software\Opera Stable")));
        alt_browsers.extend(collect_opera_cache_dirs(&local.join(r"Opera Software\Opera GX Stable")));
        alt_browsers.extend(collect_chromium_cache_dirs(&local.join(r"Packages\TheBrowserCompany.Arc_ttt1ap7aakyb4\LocalCache\Local\Arc\User Data")));
        specs.push(GroupSpec {
            id: "cache_other_browsers",
            app_name: "Vivaldi / Opera / Arc",
            brand_key: "browser",
            knowledge_id: Some("browser_vivaldi_opera_arc_zen"),
            category: "browser",
            owning_procs: &["vivaldi.exe", "opera.exe", "arc.exe", "zen.exe"],
            caution_reason: None,
            paths: alt_browsers,
        });
        // Split Spotify transient cache (`Data`, Safe) from offline downloaded music (`Storage`, Caution!)
        specs.push(GroupSpec {
            id: "cache_spotify",
            app_name: "Spotify Cache",
            brand_key: "spotify",
            knowledge_id: Some("app_spotify"),
            category: "app",
            owning_procs: &["spotify.exe"],
            caution_reason: None,
            paths: vec![
                local.join(r"Spotify\Data"),
                local.join(r"Spotify\Browser\Cache"),
                local.join(r"Spotify\Browser\Code Cache"),
                local.join(r"Spotify\Browser\GPUCache"),
                local.join(r"Packages\SpotifyAB.SpotifyMusic_zpdnekdrzrea0\LocalCache\Spotify\Data"),
            ],
        });
        specs.push(GroupSpec {
            id: "cache_spotify_offline",
            app_name: "Spotify Offline Storage (Downloaded Music)",
            brand_key: "spotify",
            knowledge_id: Some("app_spotify"),
            category: "app",
            owning_procs: &["spotify.exe"],
            caution_reason: Some((
                "Contains Spotify offline downloaded playlists & audio cache — clearing requires re-downloading offline songs.",
                "شامل موسیقی‌ها و پلی‌لیست‌های دانلودشده آفلاین Spotify است — پاکسازی آن نیازمند دانلود مجدد خواهد بود.",
            )),
            paths: vec![local.join(r"Spotify\Storage")],
        });
        specs.push(GroupSpec {
            id: "cache_steam",
            app_name: "Steam Shader & Web Cache (All Libraries)",
            brand_key: "steam",
            knowledge_id: Some("app_steam"),
            category: "app",
            owning_procs: &["steam.exe"],
            caution_reason: None,
            paths: {
                let mut p = vec![local.join(r"Steam\htmlcache")];
                let mut libs = crate::scanners::steam_games::steam_shader_cache_dirs();
                if libs.is_empty() {
                    libs.push(PathBuf::from(r"C:\Program Files (x86)\Steam\steamapps\shadercache"));
                }
                p.extend(libs);
                p
            },
        });
        specs.push(GroupSpec {
            id: "cache_gpu_shaders",
            app_name: "DirectX & GPU Shader Cache (Contents)",
            brand_key: "gpu",
            knowledge_id: None,
            category: "shader",
            owning_procs: &[],
            caution_reason: None,
            paths: {
                let mut shader_paths = vec![
                    local.join("D3DSCache"),
                    local.join(r"Microsoft\DirectX Shader Cache"),
                    local.join(r"NVIDIA\DXCache"),
                    local.join(r"NVIDIA\GLCache"),
                    local.join(r"AMD\DxCache"),
                    local.join(r"AMD\DxcCache"),
                    local.join(r"AMD\GLCache"),
                    local.join(r"AMD\VkCache"),
                    local.join(r"UnrealEngine\Common\DerivedDataCache"),
                ];
                if let Ok(prof) = std::env::var("USERPROFILE") {
                    if !prof.trim().is_empty() {
                        let locallow = PathBuf::from(prof).join(r"AppData\LocalLow");
                        shader_paths.push(locallow.join(r"NVIDIA\PerDriverVersion\DXCache"));
                        shader_paths.push(locallow.join(r"Intel\ShaderCache"));
                    }
                }
                shader_paths
            },
        });
        specs.push(GroupSpec {
            id: "cache_epic_launcher",
            app_name: "Epic Games Launcher Cache",
            brand_key: "epic",
            knowledge_id: None,
            category: "app",
            owning_procs: &["EpicGamesLauncher.exe"],
            caution_reason: None,
            paths: vec![
                local.join(r"EpicGamesLauncher\Saved\webcache"),
                local.join(r"EpicGamesLauncher\Saved\webcache_4430"),
                local.join(r"EpicGamesLauncher\Saved\Logs"),
            ],
        });
        specs.push(GroupSpec {
            id: "cache_battlenet",
            app_name: "Battle.net Browser Cache",
            brand_key: "battlenet",
            knowledge_id: None,
            category: "app",
            owning_procs: &["Battle.net.exe"],
            caution_reason: None,
            paths: {
                let mut p = vec![local.join(r"Blizzard Entertainment\BrowserCache")];
                p.extend(find_chromium_caches_under(&local.join("Battle.net")));
                p
            },
        });
        specs.push(GroupSpec {
            id: "cache_ea_ubisoft",
            app_name: "EA & Ubisoft Launcher Cache",
            brand_key: "gaming",
            knowledge_id: None,
            category: "app",
            owning_procs: &["EADesktop.exe", "upc.exe"],
            caution_reason: None,
            paths: {
                let mut p = find_chromium_caches_under(&local.join(r"Electronic Arts\EA Desktop"));
                p.extend(find_chromium_caches_under(&local.join("Ubisoft Game Launcher")));
                p
            },
        });
        specs.push(GroupSpec {
            id: "cache_riot_gog",
            app_name: "Riot Client & GOG Galaxy Cache",
            brand_key: "gaming",
            knowledge_id: None,
            category: "app",
            owning_procs: &["RiotClientServices.exe", "GalaxyClient.exe"],
            caution_reason: None,
            paths: {
                let mut p = find_chromium_caches_under(&local.join(r"Riot Games\Riot Client"));
                p.extend(find_chromium_caches_under(&local.join(r"GOG.com\Galaxy")));
                p
            },
        });
        // New Microsoft Teams (MSIX WebView2) cache — settings & sign-in stay untouched
        specs.push(GroupSpec {
            id: "cache_teams_new",
            app_name: "Microsoft Teams (New MSIX WebView2)",
            brand_key: "slack",
            knowledge_id: Some("app_slack_teams"),
            category: "app",
            owning_procs: &["ms-teams.exe", "teams.exe"],
            caution_reason: None,
            paths: find_chromium_caches_under(
                &local.join(r"Packages\MSTeams_8wekyb3d8bbwe\LocalCache\Microsoft\MSTeams\EBWebView"),
            ),
        });
        // Note: `execute_cleanup_queue` detects `is_temp_root_dir` / `cache_user_temp` and cleans ONLY
        // unlocked children inside `%TEMP%` without ever deleting or recycling the `%TEMP%` root folder itself.
        specs.push(GroupSpec {
            id: "cache_user_temp",
            app_name: "User Temporary Files (%TEMP% Contents)",
            brand_key: "windows",
            knowledge_id: None,
            category: "system_temp",
            owning_procs: &[],
            caution_reason: None,
            paths: vec![temp],
        });
    }

    if !roaming.as_os_str().is_empty() {
        specs.push(GroupSpec {
            id: "cache_telegram",
            app_name: "Telegram Desktop",
            brand_key: "telegram",
            knowledge_id: Some("app_telegram"),
            category: "app",
            owning_procs: &["telegram.exe"],
            caution_reason: None,
            paths: vec![
                roaming.join(r"Telegram Desktop\tdata\user_data"),
                roaming.join(r"Telegram Desktop\tdata\user_data#2"),
            ],
        });
        specs.push(GroupSpec {
            id: "cache_discord",
            app_name: "Discord (Stable / PTB / Canary)",
            brand_key: "discord",
            knowledge_id: Some("app_discord"),
            category: "app",
            owning_procs: &["discord.exe", "discordptb.exe", "discordcanary.exe"],
            caution_reason: None,
            paths: {
                let mut p = collect_electron_cache_dirs(&roaming.join("discord"));
                p.extend(collect_electron_cache_dirs(&roaming.join("discordptb")));
                p.extend(collect_electron_cache_dirs(&roaming.join("discordcanary")));
                p
            },
        });
        let mut slack_teams = collect_electron_cache_dirs(&roaming.join("Slack"));
        slack_teams.extend(collect_electron_cache_dirs(&roaming.join(r"Microsoft\Teams")));
        specs.push(GroupSpec {
            id: "cache_slack_teams",
            app_name: "Slack & Microsoft Teams",
            brand_key: "slack",
            knowledge_id: Some("app_slack_teams"),
            category: "app",
            owning_procs: &["slack.exe", "teams.exe", "ms-teams.exe"],
            caution_reason: None,
            paths: slack_teams,
        });
        specs.push(GroupSpec {
            id: "cache_adobe",
            app_name: "Adobe Media & Camera Raw",
            brand_key: "adobe",
            knowledge_id: Some("app_adobe"),
            category: "app",
            owning_procs: &["afterfx.exe", "adobe premiere pro.exe", "photoshop.exe"],
            caution_reason: None,
            paths: vec![
                roaming.join(r"Adobe\Common\Media Cache Files"),
                roaming.join(r"Adobe\Common\Media Cache"),
                roaming.join(r"Adobe\Common\Peak Files"),
                local.join(r"Adobe\CameraRaw\Cache"),
                local.join(r"Adobe\CameraRaw\Cache2"),
            ],
        });
    }

    let proc_tree = snapshot_process_tree();
    let mut groups: Vec<AppCacheGroup> = specs
        .into_par_iter()
        .filter_map(|spec| {
            let mut total_bytes = 0u64;
            let mut file_count = 0usize;
            let mut valid_paths = Vec::new();
            let mut path_sizes = Vec::new();
            for p in spec.paths {
                if !p.exists() || !p.is_dir() || is_reparse_point(&p) {
                    continue;
                }
                let st = scan_directory_safe(&p, None, 1);
                if st.total_bytes > 0 || st.file_count > 0 {
                    total_bytes = total_bytes.saturating_add(st.total_bytes);
                    file_count += st.file_count;
                    let p_str = p.to_string_lossy().to_string();
                    path_sizes.push((p_str.clone(), st.total_bytes));
                    valid_paths.push(p_str);
                }
            }
            if valid_paths.is_empty() || total_bytes == 0 {
                return None;
            }
            let proc_vec: Vec<String> = spec.owning_procs.iter().map(|s| s.to_string()).collect();
            let running = pids_from_tree(&proc_vec, &proc_tree);
            let verdict = if !running.is_empty() {
                SafetyVerdict::QuitFirst {
                    app_name: spec.app_name.to_string(),
                    process_names: proc_vec,
                    pids: running,
                }
            } else if let Some((en, fa)) = spec.caution_reason {
                SafetyVerdict::CheckFirst {
                    reason_en: en.to_string(),
                    reason_fa: fa.to_string(),
                }
            } else {
                SafetyVerdict::Safe
            };
            Some(AppCacheGroup {
                id: spec.id.to_string(),
                app_name: spec.app_name.to_string(),
                brand_key: spec.brand_key.to_string(),
                total_bytes,
                file_count,
                paths: valid_paths,
                path_sizes,
                verdict,
                knowledge_id: spec.knowledge_id.map(str::to_string),
                category: spec.category.to_string(),
            })
        })
        .collect();

    groups.sort_by_key(|a| std::cmp::Reverse(a.total_bytes));

    let sqlite_roots: Vec<PathBuf> = [
        local.join(r"Google\Chrome\User Data"),
        local.join(r"Microsoft\Edge\User Data"),
        local.join(r"BraveSoftware\Brave-Browser\User Data"),
        roaming.join(r"Mozilla\Firefox\Profiles"),
        roaming.join(r"Code\User\globalStorage"),
        roaming.join(r"Cursor\User\globalStorage"),
    ]
    .into_iter()
    .filter(|p| p.exists())
    .collect();

    let sqlite_candidates =
        scan_sqlite_compaction_candidates(&sqlite_roots, 20 * 1024 * 1024, 5 * 1024 * 1024);

    let total_reclaimable_bytes = groups
        .iter()
        .map(|g| g.total_bytes)
        .sum::<u64>()
        .saturating_add(sqlite_candidates.iter().map(|c| c.reclaimable_bytes).sum());

    AppCachesScanReport {
        groups,
        sqlite_candidates,
        total_reclaimable_bytes,
        duration_ms: start.elapsed().as_millis() as u64,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    #[test]
    fn test_sqlite_header_inspection_and_vacuum_compaction() {
        let dir = std::env::temp_dir().join(format!("winmedic_sqlite_vac_{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("bloated.sqlite");

        {
            let conn = Connection::open(&db_path).unwrap();
            conn.execute_batch(
                "CREATE TABLE blob_data (id INTEGER PRIMARY KEY, payload BLOB);",
            )
            .unwrap();
            let chunk = vec![42u8; 8192];
            for _ in 0..80 {
                conn.execute("INSERT INTO blob_data (payload) VALUES (?1)", [&chunk])
                    .unwrap();
            }
            conn.execute("DELETE FROM blob_data;", []).unwrap();
        }

        let (ps, freelist) = inspect_sqlite_header(&db_path).unwrap();
        assert!(ps >= 512);
        assert!(freelist > 50);

        let cands = scan_sqlite_compaction_candidates(std::slice::from_ref(&dir), 100_000, 100_000);
        assert_eq!(cands.len(), 1);
        assert!(cands[0].reclaimable_bytes > 200_000);

        let (before, freed) = compact_sqlite_database(&db_path).unwrap();
        assert!(before > 500_000);
        assert!(freed > 400_000);

        // Extended path prefix (`\\?\`) must still extract local drive root properly
        let ext_path = PathBuf::from(format!(r"\\?\{}", db_path.display()));
        assert_eq!(extract_drive_root(&ext_path), extract_drive_root(&db_path));

        // Classic Opera Stable root-level cache layout must be discovered
        let opera = dir.join("Opera Stable");
        fs::create_dir_all(opera.join(r"Cache\Cache_Data")).unwrap();
        fs::create_dir_all(opera.join("GPUCache")).unwrap();
        let opera_dirs = collect_opera_cache_dirs(&opera);
        assert_eq!(opera_dirs.len(), 2);

        // ChromiumCachesUnder MUST find verified Chromium caches and IGNORE ordinary folders named `cache`
        let launcher_root = dir.join("MockLauncher");
        fs::create_dir_all(launcher_root.join(r"browser\Cache\Cache_Data")).unwrap();
        fs::create_dir_all(launcher_root.join(r"browser\GPUCache")).unwrap();
        fs::create_dir_all(launcher_root.join(r"user_saves\Cache")).unwrap(); // NOT Chromium!
        let found = find_chromium_caches_under(&launcher_root);
        assert!(found.iter().any(|p| p.ends_with(r"browser\Cache")));
        assert!(found.iter().any(|p| p.ends_with(r"browser\GPUCache")));
        assert!(
            !found.iter().any(|p| p.ends_with(r"user_saves\Cache")),
            "ordinary non-Chromium cache folder must never be matched"
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
