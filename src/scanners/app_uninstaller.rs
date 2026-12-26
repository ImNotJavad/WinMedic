use crate::safety::guard::{verify_before_delete, DeleteGateDecision};
use crate::safety::process_control::{find_running_pids, snapshot_process_tree, ProcNode};
use crate::safety::verdict::SafetyVerdict;
use crate::utils::backup::{backup_registry_key_with_view, RegistryView};
use crate::utils::fs_utils::{
    expand_env_vars, extract_executable_path, is_reparse_point, move_user_selected_to_recycle_bin,
    scan_directory_safe,
};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};
use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ};
use winreg::RegKey;

/// Top-level vendor, OS, and shared subsystem directories in AppData/ProgramData that
/// must NEVER be auto-matched as a single app's `Safe` related path.
const PROTECTED_VENDOR_DIRS: &[&str] = &[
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
    "elevateddiagnostics",
    "comms",
    "connecteddevicesplatform",
    "squirreltemp",
    "programs",
    "windows defender",
    "windows nt",
    "windowspowershell",
    "powershell",
    "dotnet",
    "msbuild",
    "realtek",
    "publishers",
    "virtualstore",
    "shellicons",
    "diagnostics",
    "onedrive",
    "winmedic",
    "wincleener",
    "pip",
    "npm",
    "npm-cache",
    "nuget",
    "yarn",
    "pnpm",
    "ssh",
    "gnupg",
];

fn system_program_data_dir() -> PathBuf {
    if let Ok(pd) = std::env::var("ProgramData") {
        let trimmed = pd.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    let sys_drive = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".to_string());
    PathBuf::from(format!("{}\\ProgramData", sys_drive.trim().trim_end_matches('\\')))
}

pub fn is_protected_vendor_dir(name: &str) -> bool {
    let raw = name.trim().to_lowercase();
    if raw.is_empty() || raw.starts_with('.') {
        return true;
    }
    let tok = norm_token(&raw);
    if tok.is_empty() {
        return true;
    }
    PROTECTED_VENDOR_DIRS
        .iter()
        .any(|p| raw == *p || tok == norm_token(p))
}

fn matches_publisher_token(token: &str, publisher: &str) -> bool {
    if token.is_empty() || publisher.trim().is_empty() {
        return false;
    }
    let pub_full = norm_token(publisher);
    if pub_full == token {
        return true;
    }
    publisher
        .split_whitespace()
        .map(norm_token)
        .any(|w| w.len() >= 3 && w == token)
}

fn index_top_dirs(root: &Path) -> HashMap<String, PathBuf> {
    let mut m = HashMap::new();
    if let Ok(rd) = std::fs::read_dir(root) {
        for ent in rd.flatten() {
            let p = ent.path();
            if p.is_dir() && !is_reparse_point(&p) {
                let raw_name = ent.file_name().to_string_lossy().to_string();
                if is_protected_vendor_dir(&raw_name) {
                    continue;
                }
                let k = norm_token(&raw_name);
                if k.len() >= 4 && !is_protected_vendor_dir(&k) {
                    m.insert(k, p);
                }
            }
        }
    }
    m
}

fn match_related_app_dirs(
    display_name: &str,
    publisher: &str,
    local_dirs: &HashMap<String, PathBuf>,
    roaming_dirs: &HashMap<String, PathBuf>,
    progdata_dirs: &HashMap<String, PathBuf>,
    existing_paths: &[AppRelatedPath],
) -> Vec<AppRelatedPath> {
    let name_tok = norm_token(display_name);
    let first_word_tok = display_name
        .split_whitespace()
        .next()
        .map(norm_token)
        .unwrap_or_default();
    let allow_first_word = first_word_tok.len() >= 5
        && first_word_tok != name_tok
        && !is_protected_vendor_dir(&first_word_tok)
        && !matches_publisher_token(&first_word_tok, publisher);

    let mut out = Vec::new();
    for (kind, map) in [
        ("appdata_local", local_dirs),
        ("appdata_roaming", roaming_dirs),
        ("programdata", progdata_dirs),
    ] {
        let (matched, exact_match) = if let Some(dir_p) = map.get(&name_tok) {
            (Some(dir_p), true)
        } else if allow_first_word {
            (map.get(&first_word_tok), false)
        } else {
            (None, false)
        };

        if let Some(dir_p) = matched {
            let fname = dir_p
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_default();
            if is_protected_vendor_dir(&fname) {
                continue;
            }
            let p_str = dir_p.to_string_lossy().to_string();
            let dup = existing_paths
                .iter()
                .chain(out.iter())
                .any(|r| r.path.eq_ignore_ascii_case(&p_str));
            if dup {
                continue;
            }
            let sz = scan_directory_safe(dir_p, Some(3), 1).total_bytes;
            if sz > 0 {
                let verdict = if exact_match {
                    SafetyVerdict::Safe
                } else {
                    SafetyVerdict::CheckFirst {
                        reason_en: format!(
                            "Matched by app prefix '{}' — review before removing.",
                            first_word_tok
                        ),
                        reason_fa: format!(
                            "تطبیق بر اساس پیشوند «{}» — پیش از حذف بررسی شود.",
                            first_word_tok
                        ),
                    }
                };
                out.push(AppRelatedPath {
                    path: p_str,
                    kind: kind.to_string(),
                    size_bytes: sz,
                    shared_with: vec![],
                    verdict,
                });
            }
        }
    }
    out
}

fn collect_app_exe_names(install_dir: &Path) -> Vec<String> {
    let mut out = Vec::new();
    if let Ok(rd) = std::fs::read_dir(install_dir) {
        for ent in rd.flatten().take(40) {
            let ep = ent.path();
            if ep
                .extension()
                .map(|e| e.eq_ignore_ascii_case("exe"))
                .unwrap_or(false)
            {
                let fname = ent.file_name().to_string_lossy().to_string();
                let low = fname.to_lowercase();
                if !low.contains("unins") && !low.contains("setup") {
                    out.push(fname);
                }
            }
        }
    }
    out
}

fn find_pids_in_tree(proc_names: &[String], tree: &HashMap<u32, ProcNode>) -> Vec<u32> {
    if proc_names.is_empty() {
        return Vec::new();
    }
    let targets: HashSet<String> = proc_names
        .iter()
        .map(|s| s.trim().to_lowercase())
        .filter(|s| !s.is_empty())
        .collect();
    let mut pids: Vec<u32> = tree
        .values()
        .filter(|n| targets.contains(&n.exe_name.to_lowercase()))
        .map(|n| n.pid)
        .collect();
    pids.sort_unstable();
    pids.dedup();
    pids
}

/// Splits Windows command arguments cleanly respecting double quotes (without invoking `cmd.exe`).
fn split_win_args(input: &str) -> Vec<String> {
    let mut args = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    let mut chars = input.chars().peekable();

    while let Some(ch) = chars.next() {
        match ch {
            '"' => {
                in_quotes = !in_quotes;
            }
            c if c.is_whitespace() && !in_quotes => {
                if !cur.is_empty() {
                    args.push(std::mem::take(&mut cur));
                }
            }
            '\\' if matches!(chars.peek(), Some('"')) => {
                cur.push('"');
                let _ = chars.next();
            }
            _ => cur.push(ch),
        }
    }
    if !cur.is_empty() {
        args.push(cur);
    }
    args
}

/// Parses a Windows `UninstallString` / `QuietUninstallString` into `(program, args)`
/// for direct `Command::new` execution without `cmd.exe /C` shell injection or quote-stripping bugs.
pub fn parse_uninstall_command(raw: &str) -> Option<(String, Vec<String>)> {
    let expanded = expand_env_vars(raw.trim());
    let s = expanded.trim();
    if s.is_empty() {
        return None;
    }

    // 1. Quoted executable: `"C:\Program Files\App\unins000.exe" /SILENT "arg with space"`
    let (mut program, rest) = if let Some(after_open) = s.strip_prefix('"') {
        let end = after_open.find('"')?;
        let exe = after_open[..end].trim().to_string();
        let rem = after_open[end + 1..].trim();
        (exe, rem)
    } else if Path::new(s).is_file() {
        // Entire string is a single file path (even with spaces)
        (s.to_string(), "")
    } else if let Some(exe) = extract_executable_path(s) {
        if s.len() >= exe.len()
            && s.is_char_boundary(exe.len())
            && s[..exe.len()].eq_ignore_ascii_case(&exe)
        {
            let rem = s[exe.len()..].trim();
            (exe, rem)
        } else {
            let mut parts = s.splitn(2, char::is_whitespace);
            let first = parts.next()?.trim().to_string();
            let rem = parts.next().unwrap_or("").trim();
            (first, rem)
        }
    } else {
        let mut parts = s.splitn(2, char::is_whitespace);
        let first = parts.next()?.trim().to_string();
        let rem = parts.next().unwrap_or("").trim();
        (first, rem)
    };

    if program.is_empty() {
        return None;
    }

    let mut args = split_win_args(rest);

    // Direct `.msi` path without `msiexec.exe` wrapper
    if program.to_lowercase().ends_with(".msi") {
        let msi_path = program;
        program = "msiexec.exe".to_string();
        let mut msi_args = vec!["/x".to_string(), msi_path];
        msi_args.append(&mut args);
        return Some((program, msi_args));
    }

    Some((program, args))
}

fn registry_key_still_exists(full_key: &str) -> bool {
    let Some((hive_str, subkey)) = full_key.split_once('\\') else {
        return false;
    };
    let hive = match hive_str {
        "HKCU" => RegKey::predef(HKEY_CURRENT_USER),
        "HKLM" => RegKey::predef(HKEY_LOCAL_MACHINE),
        _ => return false,
    };
    hive.open_subkey_with_flags(subkey, KEY_READ).is_ok()
}

/// Spawns an uninstaller directly (zero `cmd.exe /C`) and waits for both the root process
/// AND any bootstrapper child/descendant processes (NSIS, InnoSetup, InstallShield) to exit.
fn run_uninstaller_and_wait_tree(
    program: &str,
    args: &[String],
    timeout: Duration,
) -> Result<i32, String> {
    let mut child = Command::new(program)
        .args(args)
        .spawn()
        .map_err(|e| format!("Failed to launch uninstaller '{program}': {e}"))?;

    let root_pid = child.id();
    let mut tracked_pids: HashSet<u32> = HashSet::new();
    tracked_pids.insert(root_pid);

    let start = Instant::now();
    let mut root_exit: Option<i32> = None;
    let mut post_exit_ticks: u8 = 0;

    loop {
        if root_exit.is_none() {
            match child.try_wait() {
                Ok(Some(st)) => {
                    root_exit = Some(st.code().unwrap_or(-1));
                }
                Ok(None) => {}
                Err(e) => {
                    return Err(format!("Failed waiting for uninstaller '{program}': {e}"));
                }
            }
        }

        // Snapshot process tree to capture bootstrapper children/grandchildren spawned by the uninstaller
        let tree = snapshot_process_tree();
        loop {
            let mut added = false;
            for node in tree.values() {
                if tracked_pids.contains(&node.parent_pid) && tracked_pids.insert(node.pid) {
                    added = true;
                }
            }
            if !added {
                break;
            }
        }

        let any_alive = tracked_pids.iter().any(|pid| tree.contains_key(pid));
        if let Some(code) = root_exit {
            if !any_alive {
                post_exit_ticks += 1;
                // Brief grace period (3 ticks = ~450ms) to catch detached bootstrapper child handoff
                if post_exit_ticks >= 3 {
                    return Ok(code);
                }
            } else {
                post_exit_ticks = 0;
            }
        }

        if start.elapsed() >= timeout {
            return Err(format!(
                "Uninstaller '{program}' timed out after {} seconds. Leftover folders were left untouched for safety.",
                timeout.as_secs()
            ));
        }

        std::thread::sleep(Duration::from_millis(150));
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppRelatedPath {
    pub path: String,
    pub kind: String, // "install" | "appdata_local" | "appdata_roaming" | "programdata"
    pub size_bytes: u64,
    pub shared_with: Vec<String>,
    pub verdict: SafetyVerdict,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InstalledAppRecord {
    pub id: String,
    pub name: String,
    pub publisher: String,
    pub version: String,
    pub suite_name: Option<String>,
    pub install_location: Option<String>,
    pub uninstall_string: Option<String>,
    pub quiet_uninstall_string: Option<String>,
    pub install_size_bytes: u64,
    pub total_footprint_bytes: u64,
    pub related_paths: Vec<AppRelatedPath>,
    pub registry_keys: Vec<String>,
    pub is_running: bool,
    pub running_pids: Vec<u32>,
    pub source: String,
}

fn detect_suite_name(name: &str, publisher: &str) -> Option<String> {
    let low_pub = publisher.to_lowercase();
    let low_name = name.to_lowercase();
    if low_pub.contains("adobe") || low_name.starts_with("adobe ") {
        Some("Adobe Creative Suite".to_string())
    } else if low_pub.contains("jetbrains") {
        Some("JetBrains Toolbox Suite".to_string())
    } else if low_pub.contains("microsoft") && (low_name.contains("office") || low_name.contains("365")) {
        Some("Microsoft 365 / Office".to_string())
    } else if low_pub.contains("autodesk") {
        Some("Autodesk Suite".to_string())
    } else if low_pub.contains("nvidia") {
        Some("NVIDIA Suite".to_string())
    } else {
        None
    }
}

fn norm_token(s: &str) -> String {
    s.trim()
        .to_lowercase()
        .chars()
        .filter(|c| c.is_alphanumeric())
        .collect()
}

/// Core shared-file protection guard (Purge `SharedFileGuard`):
/// If a folder (like `ProgramData\Adobe` or `AppData\Local\JetBrains`) is matched by 2+ installed apps,
/// it is marked `Protected` with `shared_with` listing the sibling apps so uninstalling one NEVER breaks another!
pub fn apply_shared_path_protection(apps: &mut [InstalledAppRecord]) {
    let mut owners_by_path: HashMap<String, Vec<String>> = HashMap::new();
    for app in apps.iter() {
        for rp in &app.related_paths {
            let key = rp.path.trim_end_matches('\\').to_lowercase();
            owners_by_path
                .entry(key)
                .or_default()
                .push(app.name.clone());
        }
    }

    for app in apps.iter_mut() {
        for rp in &mut app.related_paths {
            let key = rp.path.trim_end_matches('\\').to_lowercase();
            if let Some(owners) = owners_by_path.get(&key) {
                let others: Vec<String> = owners
                    .iter()
                    .filter(|o| *o != &app.name)
                    .cloned()
                    .collect();
                if !others.is_empty() {
                    rp.shared_with = others.clone();
                    rp.verdict = SafetyVerdict::Protected {
                        reason_en: format!(
                            "Shared with {} — protected so uninstalling {} will not break other apps.",
                            others.join(", "),
                            app.name
                        ),
                        reason_fa: format!(
                            "مشترک با {} — محافظت‌شده تا حذف {} به سایر برنامه‌ها آسیب نزند.",
                            others.join("، "),
                            app.name
                        ),
                    };
                }
            }
        }
        // Recompute safe/total footprint
        app.total_footprint_bytes = app
            .related_paths
            .iter()
            .filter(|r| r.shared_with.is_empty())
            .map(|r| r.size_bytes)
            .sum::<u64>()
            .max(app.install_size_bytes);
    }
}

pub fn scan_installed_apps() -> Vec<InstalledAppRecord> {
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let local = std::env::var("LOCALAPPDATA").map(PathBuf::from).unwrap_or_default();
    let roaming = std::env::var("APPDATA").map(PathBuf::from).unwrap_or_default();
    let programdata = system_program_data_dir();

    // Pre-index top-level non-protected folder names in AppData/ProgramData for fast O(1) matching
    let local_dirs = index_top_dirs(&local);
    let roaming_dirs = index_top_dirs(&roaming);
    let progdata_dirs = index_top_dirs(&programdata);

    // Take ONE process-tree snapshot for the entire scan instead of refreshing per app
    let proc_tree = snapshot_process_tree();

    let roots = [
        ("HKCU", false, &hkcu, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
        ("HKLM", false, &hklm, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
        ("HKLM", true, &hklm, r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"),
    ];

    let mut apps = Vec::new();
    // Preserve dual 32/64-bit and HKCU+HKLM installations instead of silently dropping them
    let mut seen_entries: HashSet<(String, &str, bool)> = HashSet::new();

    for (hive_str, is_wow64, hive, sub_root) in roots {
        let Ok(base) = hive.open_subkey_with_flags(sub_root, KEY_READ) else {
            continue;
        };
        for key_name in base.enum_keys().flatten() {
            let Ok(k) = base.open_subkey_with_flags(&key_name, KEY_READ) else {
                continue;
            };
            let sys_comp: u32 = k.get_value("SystemComponent").unwrap_or(0);
            if sys_comp == 1 {
                continue;
            }
            let Ok(display_name) = k.get_value::<String, _>("DisplayName") else {
                continue;
            };
            let display_name = display_name.trim().to_string();
            if display_name.is_empty() || display_name.starts_with("KB") {
                continue;
            }
            if !seen_entries.insert((display_name.to_lowercase(), hive_str, is_wow64)) {
                continue;
            }

            let publisher = k
                .get_value::<String, _>("Publisher")
                .unwrap_or_default()
                .trim()
                .to_string();
            let version = k
                .get_value::<String, _>("DisplayVersion")
                .unwrap_or_default()
                .trim()
                .to_string();
            let uninstall_string = k
                .get_value::<String, _>("UninstallString")
                .ok()
                .filter(|s| !s.trim().is_empty());
            let quiet_uninstall_string = k
                .get_value::<String, _>("QuietUninstallString")
                .ok()
                .filter(|s| !s.trim().is_empty());
            let est_kb: u32 = k.get_value("EstimatedSize").unwrap_or(0);
            let mut install_size_bytes = (est_kb as u64).saturating_mul(1024);

            let install_location = k
                .get_value::<String, _>("InstallLocation")
                .ok()
                .map(|s| expand_env_vars(s.trim().trim_matches('"')))
                .filter(|s| !s.is_empty() && Path::new(s).exists())
                .or_else(|| {
                    uninstall_string
                        .as_deref()
                        .or(quiet_uninstall_string.as_deref())
                        .and_then(extract_executable_path)
                        .and_then(|exe| {
                            let p = PathBuf::from(exe);
                            let par = p.parent()?;
                            let low = par.to_string_lossy().to_lowercase();
                            if !low.ends_with("\\system32")
                                && !low.ends_with("\\syswow64")
                                && !low.ends_with("\\windows")
                                && par.exists()
                            {
                                Some(par.to_string_lossy().to_string())
                            } else {
                                None
                            }
                        })
                });

            let mut related_paths = Vec::new();
            let mut proc_candidates = Vec::new();

            if let Some(ref loc) = install_location {
                let lp = Path::new(loc);
                if install_size_bytes == 0 && lp.is_dir() {
                    install_size_bytes = scan_directory_safe(lp, Some(3), 1).total_bytes;
                }
                proc_candidates = collect_app_exe_names(lp);
                related_paths.push(AppRelatedPath {
                    path: loc.clone(),
                    kind: "install".to_string(),
                    size_bytes: install_size_bytes,
                    shared_with: vec![],
                    verdict: SafetyVerdict::CheckFirst {
                        reason_en: "Application installation directory.".to_string(),
                        reason_fa: "پوشه نصب اصلی برنامه.".to_string(),
                    },
                });
            }

            let matched_dirs = match_related_app_dirs(
                &display_name,
                &publisher,
                &local_dirs,
                &roaming_dirs,
                &progdata_dirs,
                &related_paths,
            );
            related_paths.extend(matched_dirs);

            let running_pids = find_pids_in_tree(&proc_candidates, &proc_tree);
            let is_running = !running_pids.is_empty();
            let suite_name = detect_suite_name(&display_name, &publisher);
            let full_reg_key = format!("{hive_str}\\{sub_root}\\{key_name}");

            apps.push(InstalledAppRecord {
                id: format!("app_{}", apps.len()),
                name: display_name,
                publisher,
                version,
                suite_name,
                install_location,
                uninstall_string,
                quiet_uninstall_string,
                install_size_bytes,
                total_footprint_bytes: install_size_bytes,
                related_paths,
                registry_keys: vec![full_reg_key],
                is_running,
                running_pids,
                source: "registry".to_string(),
            });
        }
    }

    apply_shared_path_protection(&mut apps);
    apps.sort_by_key(|a| std::cmp::Reverse(a.total_footprint_bytes));
    apps
}

/// Executes an application's native Windows uninstaller (after backing up its Uninstall registry key)
/// and optionally moves verified unshared leftover folders to the Recycle Bin.
pub fn uninstall_app_and_leftovers(
    app: &InstalledAppRecord,
    leftover_paths_to_trash: &[String],
) -> Result<(String, String), String> {
    uninstall_app_and_leftovers_with_options(app, leftover_paths_to_trash, false)
}

/// Executes an application's native Windows uninstaller with optional preference for `quiet_uninstall_string`,
/// live running-state verification, mandatory `.reg` backup propagation, direct process spawning (no `cmd /C`),
/// full descendant-tree waiting, and post-uninstall verification before trashing leftovers.
pub fn uninstall_app_and_leftovers_with_options(
    app: &InstalledAppRecord,
    leftover_paths_to_trash: &[String],
    prefer_quiet: bool,
) -> Result<(String, String), String> {
    // 1. Live running-status re-verification (never trust stale scan-time `app.is_running`!)
    let mut live_running = false;
    if let Some(ref loc) = app.install_location {
        let exes = collect_app_exe_names(Path::new(loc));
        if !find_running_pids(&exes).is_empty() {
            live_running = true;
        }
    }
    if !live_running && !app.running_pids.is_empty() {
        let tree = snapshot_process_tree();
        if app.running_pids.iter().any(|pid| tree.contains_key(pid)) {
            live_running = true;
        }
    }
    if !live_running && app.install_location.is_none() && app.running_pids.is_empty() && app.is_running
    {
        live_running = true;
    }
    if live_running {
        return Err(format!(
            "{} is currently running. Please quit it first before uninstalling.",
            app.name
        ));
    }

    // 2. Require a valid uninstaller command — NEVER skip uninstall and silently trash AppData!
    let primary_cmd = if prefer_quiet {
        app.quiet_uninstall_string
            .as_deref()
            .or(app.uninstall_string.as_deref())
    } else {
        app.uninstall_string
            .as_deref()
            .or(app.quiet_uninstall_string.as_deref())
    };
    let fallback_cmd = if prefer_quiet {
        app.uninstall_string.as_deref()
    } else {
        app.quiet_uninstall_string.as_deref()
    };

    let Some(raw_cmd) = primary_cmd else {
        return Err(format!(
            "No native uninstaller command is registered for {}. Leftover folders were left untouched for safety.",
            app.name
        ));
    };
    let (program, args) = parse_uninstall_command(raw_cmd)
        .or_else(|| fallback_cmd.and_then(parse_uninstall_command))
        .ok_or_else(|| {
            format!(
                "Could not safely parse uninstaller command for {}. Leftover folders were left untouched.",
                app.name
            )
        })?;

    // 3. Export mandatory .reg safety backup of its Uninstall registry key(s) first and propagate failures
    for full_key in &app.registry_keys {
        if let Some((hive, subkey)) = full_key.split_once('\\') {
            if registry_key_still_exists(full_key) {
                let view = if subkey.to_lowercase().contains("wow6432node") {
                    RegistryView::Reg64
                } else {
                    RegistryView::Auto
                };
                backup_registry_key_with_view(
                    hive,
                    subkey,
                    1,
                    &format!("Pre-uninstall backup for {}", app.name),
                    &format!("بکاپ رجیستری پیش از حذف {}", app.name),
                    view,
                )
                .map_err(|e| {
                    format!(
                        "Aborted uninstall of {} for safety: failed to create .reg backup ({e})",
                        app.name
                    )
                })?;
            }
        }
    }

    // 4. Launch native uninstaller directly (zero cmd.exe /C) and wait for root + descendant tree
    let exit_code = run_uninstaller_and_wait_tree(&program, &args, Duration::from_secs(180))?;
    // Allow 0 (OK), 3010 (ERROR_SUCCESS_REBOOT_REQUIRED), 1641 (ERROR_SUCCESS_REBOOT_INITIATED)
    if !matches!(exit_code, 0 | 3010 | 1641) {
        return Err(format!(
            "Uninstaller for {} exited with code {} (cancelled or failed). Leftover folders were left untouched for safety.",
            app.name, exit_code
        ));
    }

    // 5. Post-uninstall verification: if Uninstall key AND install dir executables still remain,
    // the GUI uninstaller was likely cancelled despite returning 0 — do NOT wipe AppData!
    if !leftover_paths_to_trash.is_empty() && !app.registry_keys.is_empty() {
        let all_keys_remain = app.registry_keys.iter().all(|k| registry_key_still_exists(k));
        let install_still_active = app
            .install_location
            .as_deref()
            .map(|loc| {
                let lp = Path::new(loc);
                lp.is_dir() && !collect_app_exe_names(lp).is_empty()
            })
            .unwrap_or(false);
        let still_installed = if app.install_location.is_some() {
            all_keys_remain && install_still_active
        } else {
            all_keys_remain
        };
        if still_installed {
            return Err(format!(
                "{} still appears installed after its uninstaller closed (it may have been cancelled). Leftover folders were left untouched for safety.",
                app.name
            ));
        }
    }

    // 6. Move selected unshared non-protected leftover folders safely to Recycle Bin via TOCTOU gate
    let mut trashed = 0usize;
    for p in leftover_paths_to_trash {
        let target = Path::new(p);
        let fname = target
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_default();
        if is_protected_vendor_dir(&fname) {
            continue;
        }
        let is_shared = app
            .related_paths
            .iter()
            .any(|r| r.path.eq_ignore_ascii_case(p) && !r.shared_with.is_empty());
        if is_shared {
            continue;
        }
        if matches!(verify_before_delete(target, true, true), DeleteGateDecision::Allow)
            && move_user_selected_to_recycle_bin(target).is_ok()
        {
            trashed += 1;
        }
    }

    Ok((
        format!("Uninstalled {} and moved {trashed} leftover folder(s) to Recycle Bin.", app.name),
        format!("برنامه {} حذف شد و {trashed} پوشه باقی‌مانده به سطل بازیافت منتقل شد.", app.name),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_shared_file_protection_guards_common_vendor_folders() {
        let mut apps = vec![
            InstalledAppRecord {
                id: "1".into(),
                name: "Adobe Photoshop".into(),
                publisher: "Adobe".into(),
                version: "2026".into(),
                suite_name: Some("Adobe Creative Suite".into()),
                install_location: None,
                uninstall_string: None,
                quiet_uninstall_string: None,
                install_size_bytes: 1000,
                total_footprint_bytes: 1000,
                related_paths: vec![
                    AppRelatedPath {
                        path: r"C:\ProgramData\Adobe".into(),
                        kind: "programdata".into(),
                        size_bytes: 500,
                        shared_with: vec![],
                        verdict: SafetyVerdict::Safe,
                    },
                    AppRelatedPath {
                        path: r"C:\Users\me\AppData\Local\PhotoshopOnly".into(),
                        kind: "appdata_local".into(),
                        size_bytes: 200,
                        shared_with: vec![],
                        verdict: SafetyVerdict::Safe,
                    },
                ],
                registry_keys: vec![],
                is_running: false,
                running_pids: vec![],
                source: "registry".into(),
            },
            InstalledAppRecord {
                id: "2".into(),
                name: "Adobe Premiere".into(),
                publisher: "Adobe".into(),
                version: "2026".into(),
                suite_name: Some("Adobe Creative Suite".into()),
                install_location: None,
                uninstall_string: None,
                quiet_uninstall_string: None,
                install_size_bytes: 1000,
                total_footprint_bytes: 1000,
                related_paths: vec![AppRelatedPath {
                    path: r"C:\ProgramData\Adobe".into(),
                    kind: "programdata".into(),
                    size_bytes: 500,
                    shared_with: vec![],
                    verdict: SafetyVerdict::Safe,
                }],
                registry_keys: vec![],
                is_running: false,
                running_pids: vec![],
                source: "registry".into(),
            },
        ];

        apply_shared_path_protection(&mut apps);
        let shared = &apps[0].related_paths[0];
        assert!(matches!(shared.verdict, SafetyVerdict::Protected { .. }));
        assert_eq!(shared.shared_with, vec!["Adobe Premiere"]);

        let unique = &apps[0].related_paths[1];
        assert!(matches!(unique.verdict, SafetyVerdict::Safe));
        assert!(unique.shared_with.is_empty());
    }

    #[test]
    fn test_protected_vendor_dirs_never_matched_as_safe_related_paths() {
        use std::fs;
        use uuid::Uuid;

        let base = std::env::temp_dir().join(format!("winmedic_uninst_vendor_{}", Uuid::new_v4()));
        let local = base.join("Local");
        let roaming = base.join("Roaming");
        let progdata = base.join("ProgramData");

        for dir in [
            local.join("Microsoft"),
            local.join("Google"),
            local.join("NVIDIA"),
            local.join("Packages"),
            local.join("USOShared"),
            local.join("CrossDevice"),
            local.join("Python"),
            local.join("AcmeVendor"),
            local.join("SoloTool"),
            roaming.join("Microsoft"),
            roaming.join("Adobe"),
            progdata.join("Microsoft"),
            progdata.join("Riot Games"),
            progdata.join("Package Cache"),
        ] {
            fs::create_dir_all(&dir).unwrap();
            fs::write(dir.join("data.bin"), b"payload").unwrap();
        }

        let local_idx = index_top_dirs(&local);
        let roaming_idx = index_top_dirs(&roaming);
        let pd_idx = index_top_dirs(&progdata);

        // Protected vendor & OS dirs MUST NOT be indexed at all
        for forbidden in [
            "microsoft",
            "google",
            "nvidia",
            "packages",
            "usoshared",
            "crossdevice",
            "python",
            "adobe",
            "riotgames",
            "packagecache",
        ] {
            assert!(!local_idx.contains_key(forbidden), "Local indexed {forbidden}");
            assert!(!roaming_idx.contains_key(forbidden), "Roaming indexed {forbidden}");
            assert!(!pd_idx.contains_key(forbidden), "ProgramData indexed {forbidden}");
        }

        // Single apps starting with Microsoft/Google/Python/etc. MUST get zero related vendor dirs
        for (name, pub_name) in [
            ("Microsoft Edge WebView2 Runtime", "Microsoft Corporation"),
            ("Google Chrome", "Google LLC"),
            ("Python 3.12.4 Core Interpreter", "Python Software Foundation"),
            ("NVIDIA PhysX System Software", "NVIDIA Corporation"),
            ("Windows App Runtime", "Microsoft"),
            ("Riot Vanguard", "Riot Games"),
        ] {
            let matched = match_related_app_dirs(name, pub_name, &local_idx, &roaming_idx, &pd_idx, &[]);
            assert!(
                matched.is_empty(),
                "Expected no protected vendor dirs for '{name}', got: {matched:?}"
            );
        }

        // Non-allowlisted vendor name matching publisher must NOT be auto-matched as Safe via first_word_tok
        let vendor_matched = match_related_app_dirs(
            "AcmeVendor Photo Studio",
            "AcmeVendor Inc.",
            &local_idx,
            &roaming_idx,
            &pd_idx,
            &[],
        );
        assert!(vendor_matched.is_empty());

        // Exact app-specific folder DOES match as Safe
        let solo_matched = match_related_app_dirs(
            "SoloTool",
            "Independent Dev",
            &local_idx,
            &roaming_idx,
            &pd_idx,
            &[],
        );
        assert_eq!(solo_matched.len(), 1);
        assert!(matches!(solo_matched[0].verdict, SafetyVerdict::Safe));

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_parse_uninstall_command_variants() {
        let (prog, args) = parse_uninstall_command(
            r#""C:\Program Files\Acme & Co\unins000.exe" /VERYSILENT "/LOG=C:\Temp\a b.log""#,
        )
        .unwrap();
        assert_eq!(prog, r"C:\Program Files\Acme & Co\unins000.exe");
        assert_eq!(args, vec!["/VERYSILENT", r"/LOG=C:\Temp\a b.log"]);

        let (prog2, args2) =
            parse_uninstall_command(r"MsiExec.exe /X{12345678-1234-1234-1234-1234567890AB} /qn")
                .unwrap();
        assert_eq!(prog2, "MsiExec.exe");
        assert_eq!(args2, vec!["/X{12345678-1234-1234-1234-1234567890AB}", "/qn"]);

        let (prog3, args3) =
            parse_uninstall_command(r"C:\Program Files\My App\uninstall.exe --silent").unwrap();
        assert_eq!(prog3, r"C:\Program Files\My App\uninstall.exe");
        assert_eq!(args3, vec!["--silent"]);

        let (prog4, args4) = parse_uninstall_command(r"C:\Setup\pkg.msi /qn").unwrap();
        assert_eq!(prog4, "msiexec.exe");
        assert_eq!(args4, vec!["/x", r"C:\Setup\pkg.msi", "/qn"]);

        assert!(parse_uninstall_command("   ").is_none());
    }

    #[test]
    fn test_uninstall_without_command_errors_and_preserves_leftover_folder() {
        use std::fs;
        use uuid::Uuid;

        let dir = std::env::temp_dir().join(format!("winmedic_no_cmd_{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("settings.json"), b"{}").unwrap();

        let rec = InstalledAppRecord {
            id: "test_no_cmd".into(),
            name: "NoCmdApp".into(),
            publisher: "Dev".into(),
            version: "1.0".into(),
            suite_name: None,
            install_location: None,
            uninstall_string: None,
            quiet_uninstall_string: None,
            install_size_bytes: 0,
            total_footprint_bytes: 0,
            related_paths: vec![],
            registry_keys: vec![],
            is_running: false,
            running_pids: vec![],
            source: "registry".into(),
        };

        let err = uninstall_app_and_leftovers(&rec, &[dir.to_string_lossy().to_string()])
            .expect_err("must refuse when no uninstaller command exists");
        assert!(err.contains("No native uninstaller command"));
        assert!(dir.join("settings.json").exists());

        let _ = fs::remove_dir_all(&dir);
    }
}
