use crate::models::{
    AffectedItem, DiagnosticIssue, FixActionKind, FixItemResult, IssueCategory, LeftoverConfidence,
    RiskLevel, ScanProfileEntry, Severity,
};
use crate::utils::cmd_utils::{run_silent, run_silent_with_timeout};
use crate::utils::debug_log::DebugHub;
use crate::utils::fs_utils::{
    clean_path_safe, expand_env_vars, extract_executable_path, is_on_mounted_fixed_drive,
    is_reparse_point, move_to_recycle_bin, scan_directory_safe,
};
use chrono::{DateTime, SecondsFormat, Utc};
use std::collections::HashSet;
use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime};
use sysinfo::System;
use walkdir::WalkDir;
use windows::core::{Interface, PCWSTR};
use windows::Win32::Storage::FileSystem::{GetDriveTypeW, GetLogicalDrives};
use windows::Win32::System::Com::{
    CoCreateInstance, CoInitializeEx, CoUninitialize, IPersistFile, CLSCTX_INPROC_SERVER,
    COINIT_APARTMENTTHREADED, STGM_READ,
};
use windows::Win32::UI::Shell::{
    IShellLinkW, SHEmptyRecycleBinW, SHQueryRecycleBinW, ShellLink, SHERB_NOCONFIRMATION,
    SHERB_NOPROGRESSUI, SHERB_NOSOUND, SHQUERYRBINFO, SLGP_RAWPATH,
};
use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ};
use winreg::RegKey;

fn to_wide(s: &OsStr) -> Vec<u16> {
    s.encode_wide().chain(std::iter::once(0)).collect()
}

fn query_recycle_bin(root: Option<&str>) -> (u64, u64) {
    unsafe {
        let mut info = SHQUERYRBINFO {
            cbSize: std::mem::size_of::<SHQUERYRBINFO>() as u32,
            i64Size: 0,
            i64NumItems: 0,
        };
        let res = match root {
            Some(r) => {
                let wide = to_wide(OsStr::new(r));
                SHQueryRecycleBinW(PCWSTR(wide.as_ptr()), &mut info)
            }
            None => SHQueryRecycleBinW(PCWSTR::null(), &mut info),
        };
        if res.is_ok() {
            (info.i64Size.max(0) as u64, info.i64NumItems.max(0) as u64)
        } else {
            (0, 0)
        }
    }
}

fn list_fixed_drives() -> Vec<String> {
    let mask = unsafe { GetLogicalDrives() };
    let mut drives = Vec::new();
    for i in 0..26 {
        if (mask & (1 << i)) != 0 {
            let letter = (b'A' + i as u8) as char;
            let root = format!("{letter}:\\");
            let wide = to_wide(OsStr::new(&root));
            let dt = unsafe { GetDriveTypeW(PCWSTR(wide.as_ptr())) };
            if dt == 3 {
                // DRIVE_FIXED
                drives.push(root);
            }
        }
    }
    drives
}

/// Resolves a Windows `.lnk` shortcut target path natively via COM `IShellLinkW`.
fn resolve_lnk_target(lnk_path: &Path) -> Option<String> {
    unsafe {
        let link: IShellLinkW = CoCreateInstance(&ShellLink, None, CLSCTX_INPROC_SERVER).ok()?;
        let persist: IPersistFile = link.cast().ok()?;
        let wide_path = to_wide(lnk_path.as_os_str());
        persist.Load(PCWSTR(wide_path.as_ptr()), STGM_READ).ok()?;

        let mut buf = [0u16; 1024];
        link.GetPath(&mut buf, std::ptr::null_mut(), SLGP_RAWPATH.0 as u32)
            .ok()?;

        let nul_pos = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        if nul_pos == 0 {
            return None;
        }
        let raw = String::from_utf16_lossy(&buf[..nul_pos]);
        let expanded = expand_env_vars(raw.trim());
        if expanded.is_empty() {
            None
        } else {
            Some(expanded)
        }
    }
}

struct ComUninit(bool);

impl Drop for ComUninit {
    fn drop(&mut self) {
        if self.0 {
            unsafe {
                CoUninitialize();
            }
        }
    }
}

fn find_broken_shortcuts(roots: &[PathBuf], max_depth: usize) -> Vec<(String, String)> {
    let mut broken = Vec::new();
    let co_hr = unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED) };
    let _com_guard = ComUninit(co_hr.is_ok());

    for root in roots {
        if !root.exists() || is_reparse_point(root) {
            continue;
        }
        for entry in WalkDir::new(root)
            .max_depth(max_depth)
            .follow_links(false)
            .into_iter()
            .flatten()
        {
            if !entry.file_type().is_file() {
                continue;
            }
            let p = entry.path();
            let is_lnk = p
                .extension()
                .map(|e| e.eq_ignore_ascii_case("lnk"))
                .unwrap_or(false);
            if !is_lnk {
                continue;
            }
            let Some(target) = resolve_lnk_target(p) else {
                continue;
            };
            // Only flag shortcuts pointing to a mounted local fixed drive (skip URLs, UWP shells, network shares, unplugged USBs)
            if !is_on_mounted_fixed_drive(&target) {
                continue;
            }
            if !Path::new(&target).exists() {
                broken.push((p.to_string_lossy().to_string(), target));
            }
        }
    }

    broken
}

fn find_empty_stale_appdata_dirs() -> Vec<String> {
    let mut dirs = Vec::new();
    let local = std::env::var("LOCALAPPDATA").unwrap_or_default();
    if local.is_empty() {
        return dirs;
    }

    // Known safe temp/leftover staging folders
    let staging = [
        PathBuf::from(&local).join("SquirrelTemp"),
        PathBuf::from(&local).join("ElevatedDiagnostics"),
    ];
    for s in staging {
        if s.exists() && s.is_dir() && !is_reparse_point(&s) {
            let st = scan_directory_safe(&s, Some(3), 5);
            if st.file_count > 0 {
                dirs.push(s.to_string_lossy().to_string());
            }
        }
    }

    // Also detect truly empty, stale (> 14 days old), non-system top-level directories inside %LOCALAPPDATA%
    let cutoff = SystemTime::now()
        .checked_sub(Duration::from_secs(14 * 24 * 3600))
        .unwrap_or(SystemTime::UNIX_EPOCH);

    let protected_names = [
        "microsoft",
        "windows",
        "packages",
        "programs",
        "temp",
        "publishers",
        "comms",
        "connecteddevicesplatform",
        "winmedic",
        "wincleener",
        "google",
        "mozilla",
        "nvidia",
        "amd",
        "intel",
    ];

    if let Ok(rd) = std::fs::read_dir(&local) {
        for ent in rd.flatten() {
            let p = ent.path();
            if !p.is_dir() || is_reparse_point(&p) {
                continue;
            }
            let name = ent.file_name().to_string_lossy().to_lowercase();
            if protected_names.iter().any(|k| name.contains(k)) {
                continue;
            }
            if let Ok(meta) = ent.metadata() {
                if let Ok(modified) = meta.modified() {
                    if modified > cutoff {
                        continue;
                    }
                }
            }
            // Only flag if completely empty (0 files & 0 subdirectories)
            if let Ok(mut inner) = std::fs::read_dir(&p) {
                if inner.next().is_none() {
                    dirs.push(p.to_string_lossy().to_string());
                }
            }
        }
    }

    dirs
}

fn record_deleted_profile(step: &str, start: Instant, items_found: usize) {
    let thread_name = std::thread::current()
        .name()
        .unwrap_or("deleted_leftovers")
        .to_string();
    DebugHub::global().record_profile(ScanProfileEntry {
        scanner: "deleted_leftovers".to_string(),
        step: step.to_string(),
        duration_ms: start.elapsed().as_millis() as u64,
        items_found,
        thread_name,
        timestamp: Utc::now().to_rfc3339(),
    });
}

/// Computes the newest `mtime` across nested files/directories (`depth <= max_depth`)
/// because NTFS only updates a directory's own `mtime` on direct-child add/remove.
pub fn compute_nested_mtime(dir: &Path, max_depth: usize) -> Option<SystemTime> {
    if !dir.exists() || is_reparse_point(dir) {
        return None;
    }
    let mut newest: Option<SystemTime> = dir.metadata().ok().and_then(|m| m.modified().ok());
    let mut sampled = 0usize;
    let mut it = WalkDir::new(dir)
        .max_depth(max_depth)
        .follow_links(false)
        .into_iter();
    while let Some(entry_res) = it.next() {
        let Ok(entry) = entry_res else {
            continue;
        };
        let p = entry.path();
        if entry.depth() > 0 && entry.file_type().is_dir() && is_reparse_point(p) {
            it.skip_current_dir();
            continue;
        }
        if let Ok(meta) = entry.metadata() {
            if let Ok(m) = meta.modified() {
                if newest.map(|cur| m > cur).unwrap_or(true) {
                    newest = Some(m);
                }
            }
        }
        sampled += 1;
        if sampled >= 500 {
            break;
        }
    }
    newest
}

fn system_time_to_rfc3339_z(st: SystemTime) -> String {
    let dt: DateTime<Utc> = st.into();
    dt.to_rfc3339_opts(SecondsFormat::Secs, true)
}

const PROTECTED_LEFTOVER_ALLOWLIST: &[&str] = &[
    "microsoft",
    "windows",
    "windows defender",
    "windowsapps",
    "packages",
    "programs",
    "common files",
    "internet explorer",
    "windows nt",
    "windowspowershell",
    "powershell",
    "reference assemblies",
    "msbuild",
    "dotnet",
    "wincleener",
    "google",
    "mozilla",
    "nvidia",
    "amd",
    "intel",
    "realtek",
    "temp",
    "crashdumps",
    "publishers",
    "comms",
    "connecteddevicesplatform",
    "package cache",
    "modifiablewindowsapps",
    "uninstall information",
    "squirreltemp",
    "elevateddiagnostics",
    "d3dscache",
    "pip",
    "nuget",
    "npm",
    "npm-cache",
    "yarn",
    "pnpm",
    "virtualstore",
    "fontconfig",
    "mesa_shader_cache",
    "diagnostics",
];

fn is_protected_folder_name(name: &str) -> bool {
    let low = name.trim().to_lowercase();
    if low.is_empty() || low.starts_with('.') {
        return true;
    }
    PROTECTED_LEFTOVER_ALLOWLIST
        .iter()
        .any(|p| low == *p || low.starts_with(&format!("{p} ")))
}

#[derive(Debug, Default)]
pub struct ActiveSoftwareInventory {
    pub normalized_names: HashSet<String>,
    pub active_paths_lower: Vec<String>,
}

impl ActiveSoftwareInventory {
    fn add_name(&mut self, raw: &str) {
        let trimmed = raw.trim();
        if trimmed.len() >= 3 {
            let low = trimmed.to_lowercase();
            if low.contains("visual studio code") || low.contains("vscode") {
                self.normalized_names.insert("code".to_string());
            }
            self.normalized_names.insert(low);
            // Also index first word if meaningful (>= 3 chars) to reduce false positives on e.g. Git, VLC, OBS
            if let Some(first) = trimmed.split_whitespace().next() {
                let cleaned = first
                    .trim_matches(|c: char| !c.is_alphanumeric())
                    .to_lowercase();
                if cleaned.len() >= 3 {
                    self.normalized_names.insert(cleaned);
                }
            }
        }
    }

    fn add_path(&mut self, raw: &str) {
        let clean = expand_env_vars(raw.trim().trim_matches('"'))
            .replace('/', "\\")
            .trim_end_matches('\\')
            .to_lowercase();
        if clean.len() >= 4 {
            self.active_paths_lower.push(clean);
        }
    }

    fn matches_folder(&self, folder_path: &Path, folder_name: &str) -> bool {
        let low_path = folder_path
            .to_string_lossy()
            .replace('/', "\\")
            .trim_end_matches('\\')
            .to_lowercase();
        let low_name = folder_name.trim().to_lowercase();

        if self.normalized_names.contains(&low_name) {
            return true;
        }
        // Check if any installed display name/publisher contains the folder name (>= 4 chars) or vice-versa
        if low_name.len() >= 4 {
            for known in &self.normalized_names {
                if known.len() >= 4 && (known.contains(&low_name) || low_name.contains(known)) {
                    return true;
                }
            }
        }

        // Check if any active path (InstallLocation, UninstallString, Service ImagePath, .lnk target, running exe, scheduled task) resides inside this folder or IS this folder
        let prefix = format!("{low_path}\\");
        self.active_paths_lower
            .iter()
            .any(|p| *p == low_path || p.starts_with(&prefix))
    }
}

fn collect_shortcut_targets_for_inventory(roots: &[PathBuf]) -> Vec<String> {
    let mut targets = Vec::new();
    let co_hr = unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED) };
    let _com_guard = ComUninit(co_hr.is_ok());
    for root in roots {
        if !root.exists() || is_reparse_point(root) {
            continue;
        }
        for entry in WalkDir::new(root)
            .max_depth(4)
            .follow_links(false)
            .into_iter()
            .flatten()
        {
            if !entry.file_type().is_file() {
                continue;
            }
            let p = entry.path();
            if p.extension().map(|e| e.eq_ignore_ascii_case("lnk")).unwrap_or(false) {
                if let Some(t) = resolve_lnk_target(p) {
                    targets.push(t);
                }
            }
        }
    }
    targets
}

fn collect_task_exec_paths_for_inventory() -> Vec<String> {
    let mut out = Vec::new();
    if let Ok(res) = run_silent_with_timeout("schtasks.exe", &["/Query", "/XML"], 3000) {
        if res.success {
            let mut rest = res.stdout.as_str();
            while let Some(idx) = rest.find("<Command>") {
                let after = &rest[idx + 9..];
                let Some(end) = after.find("</Command>") else {
                    break;
                };
                let cmd = after[..end].trim();
                if let Some(exe) = extract_executable_path(cmd) {
                    out.push(exe);
                } else if !cmd.is_empty() {
                    out.push(expand_env_vars(cmd));
                }
                rest = &after[end + 10..];
            }
        }
    }
    out
}

fn collect_active_software_inventory() -> ActiveSoftwareInventory {
    let mut inv = ActiveSoftwareInventory::default();

    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);

    // 1. Uninstall keys
    let uninstall_roots = [
        (&hkcu, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
        (&hklm, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
        (&hklm, r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"),
    ];
    for (hive, path) in uninstall_roots {
        if let Ok(base) = hive.open_subkey_with_flags(path, KEY_READ) {
            for sub in base.enum_keys().flatten() {
                inv.add_name(&sub);
                if let Ok(k) = base.open_subkey_with_flags(&sub, KEY_READ) {
                    if let Ok(dn) = k.get_value::<String, _>("DisplayName") {
                        inv.add_name(&dn);
                    }
                    if let Ok(pub_name) = k.get_value::<String, _>("Publisher") {
                        inv.add_name(&pub_name);
                    }
                    if let Ok(loc) = k.get_value::<String, _>("InstallLocation") {
                        inv.add_path(&loc);
                    }
                    if let Ok(uninst) = k.get_value::<String, _>("UninstallString") {
                        if let Some(exe) = extract_executable_path(&uninst) {
                            inv.add_path(&exe);
                        }
                    }
                    if let Ok(icon) = k.get_value::<String, _>("DisplayIcon") {
                        if let Some(exe) = extract_executable_path(&icon) {
                            inv.add_path(&exe);
                        }
                    }
                }
            }
        }
    }

    // 2. Windows Services ImagePath + service names
    if let Ok(svcs) = hklm.open_subkey_with_flags(r"SYSTEM\CurrentControlSet\Services", KEY_READ) {
        for sub in svcs.enum_keys().flatten() {
            inv.add_name(&sub);
            if let Ok(k) = svcs.open_subkey_with_flags(&sub, KEY_READ) {
                if let Ok(img) = k.get_value::<String, _>("ImagePath") {
                    if let Some(exe) = extract_executable_path(&img) {
                        inv.add_path(&exe);
                    }
                }
            }
        }
    }

    // 3. App Paths & Run keys
    for (hive, path) in [
        (&hkcu, r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths"),
        (&hklm, r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths"),
    ] {
        if let Ok(base) = hive.open_subkey_with_flags(path, KEY_READ) {
            for sub in base.enum_keys().flatten() {
                if let Ok(k) = base.open_subkey_with_flags(&sub, KEY_READ) {
                    if let Ok(val) = k.get_value::<String, _>("") {
                        if let Some(exe) = extract_executable_path(&val) {
                            inv.add_path(&exe);
                        }
                    }
                    if let Ok(dir_val) = k.get_value::<String, _>("Path") {
                        inv.add_path(&dir_val);
                    }
                }
            }
        }
    }
    for (hive, path) in [
        (&hkcu, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run"),
        (&hklm, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run"),
        (&hklm, r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run"),
    ] {
        if let Ok(k) = hive.open_subkey_with_flags(path, KEY_READ) {
            for (_, val) in k.enum_values().flatten() {
                if let Some(exe) = extract_executable_path(&val.to_string()) {
                    inv.add_path(&exe);
                }
            }
        }
    }

    // 4. Running processes
    let mut sys = System::new();
    sys.refresh_processes(sysinfo::ProcessesToUpdate::All, true);
    for proc_info in sys.processes().values() {
        if let Some(exe) = proc_info.exe() {
            inv.add_path(&exe.to_string_lossy());
        }
    }

    // 5. Desktop & Start Menu .lnk targets
    let user_profile = std::env::var("USERPROFILE").unwrap_or_default();
    let appdata = std::env::var("APPDATA").unwrap_or_default();
    let mut shortcut_roots = vec![
        PathBuf::from(r"C:\Users\Public\Desktop"),
        PathBuf::from(r"C:\ProgramData\Microsoft\Windows\Start Menu\Programs"),
    ];
    if !user_profile.is_empty() {
        shortcut_roots.push(PathBuf::from(&user_profile).join("Desktop"));
    }
    if !appdata.is_empty() {
        shortcut_roots.push(PathBuf::from(&appdata).join(r"Microsoft\Windows\Start Menu\Programs"));
    }
    for target in collect_shortcut_targets_for_inventory(&shortcut_roots) {
        inv.add_path(&target);
    }

    // 6. Scheduled task executables
    for target in collect_task_exec_paths_for_inventory() {
        inv.add_path(&target);
    }

    // 7. PATH environment entries (catches portable CLI tools like Git, Node, Python, Cargo, etc.)
    if let Ok(path_var) = std::env::var("PATH") {
        for seg in path_var.split(';') {
            let s = seg.trim();
            if !s.is_empty() {
                inv.add_path(s);
            }
        }
    }

    inv
}

fn dir_has_active_app_executable(dir: &Path) -> bool {
    let mut visited = 0usize;
    let mut it = WalkDir::new(dir).max_depth(4).follow_links(false).into_iter();
    while let Some(entry_res) = it.next() {
        let Ok(entry) = entry_res else {
            continue;
        };
        let p = entry.path();
        if entry.depth() > 0 && entry.file_type().is_dir() && is_reparse_point(p) {
            it.skip_current_dir();
            continue;
        }
        visited += 1;
        if visited > 500 {
            break;
        }
        if !entry.file_type().is_file() {
            continue;
        }
        let is_exe = p
            .extension()
            .map(|e| e.eq_ignore_ascii_case("exe"))
            .unwrap_or(false);
        if !is_exe {
            continue;
        }
        let stem = p
            .file_stem()
            .map(|s| s.to_string_lossy().to_lowercase())
            .unwrap_or_default();
        if stem.is_empty()
            || stem.starts_with("unins")
            || stem.contains("uninstall")
            || stem.starts_with("setup")
            || matches!(
                stem.as_str(),
                "update" | "updater" | "squirrel" | "crashreporter" | "crashpad_handler" | "createdump"
            )
        {
            continue;
        }
        return true;
    }
    false
}

fn dir_contains_only_remnants(dir: &Path) -> bool {
    let mut has_any = false;
    for entry in WalkDir::new(dir)
        .max_depth(3)
        .follow_links(false)
        .into_iter()
        .flatten()
    {
        if !entry.file_type().is_file() {
            continue;
        }
        has_any = true;
        let name = entry.file_name().to_string_lossy().to_lowercase();
        let remnant = name.ends_with(".log")
            || name.ends_with(".txt")
            || name.ends_with(".tmp")
            || name.ends_with(".dmp")
            || name.ends_with(".dat")
            || name.contains("unins");
        if !remnant {
            return false;
        }
    }
    has_any
}

pub fn score_leftover_confidence(
    last_modified: Option<SystemTime>,
    only_remnants: bool,
    is_ambiguous_generic: bool,
) -> LeftoverConfidence {
    if is_ambiguous_generic {
        return LeftoverConfidence::Low;
    }
    let now = SystemTime::now();
    let age_days = last_modified
        .and_then(|m| now.duration_since(m).ok())
        .map(|d| d.as_secs() / 86400)
        .unwrap_or(0);

    if age_days > 30 || only_remnants {
        LeftoverConfidence::High
    } else if age_days >= 7 {
        LeftoverConfidence::Medium
    } else {
        LeftoverConfidence::Low
    }
}

#[derive(Debug, Clone)]
pub struct OrphanedLeftoverCandidate {
    pub path: String,
    pub label: String,
    pub size_bytes: u64,
    pub last_modified: Option<String>,
    pub confidence: LeftoverConfidence,
    pub requires_admin: bool,
    pub detail: String,
}

pub fn scan_orphaned_candidates_in_roots(
    roots: &[(PathBuf, bool)], // (root_dir, requires_admin)
    inventory: &ActiveSoftwareInventory,
) -> Vec<OrphanedLeftoverCandidate> {
    let mut candidates = Vec::new();
    let mut dirs_to_check: Vec<(PathBuf, bool, bool)> = Vec::new();

    for (root, req_admin) in roots {
        if !root.exists() || !root.is_dir() || is_reparse_point(root) {
            continue;
        }
        let root_low = root
            .to_string_lossy()
            .replace('/', "\\")
            .trim_end_matches('\\')
            .to_lowercase();
        let root_is_prog_files =
            root_low.ends_with("\\program files") || root_low.ends_with("\\program files (x86)");
        let Ok(rd) = std::fs::read_dir(root) else {
            continue;
        };
        for ent in rd.flatten() {
            let p = ent.path();
            if !p.is_dir() || is_reparse_point(&p) {
                continue;
            }
            let name = ent.file_name().to_string_lossy().to_string();
            // Protect `%LOCALAPPDATA%\Programs` as a container and scan its child app subdirs individually!
            if name.eq_ignore_ascii_case("Programs") {
                if let Ok(sub_rd) = std::fs::read_dir(&p) {
                    for sub_ent in sub_rd.flatten() {
                        let sp = sub_ent.path();
                        if sp.is_dir() && !is_reparse_point(&sp) {
                            dirs_to_check.push((sp, *req_admin, true));
                        }
                    }
                }
                continue;
            }
            dirs_to_check.push((p, *req_admin, root_is_prog_files));
        }
    }

    for (dir_path, req_admin, is_install_root) in dirs_to_check {
        let folder_name = dir_path
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_default();
        if is_protected_folder_name(&folder_name) {
            continue;
        }
        if inventory.matches_folder(&dir_path, &folder_name) {
            continue;
        }
        if is_install_root && dir_has_active_app_executable(&dir_path) {
            continue;
        }

        let stats = scan_directory_safe(&dir_path, Some(5), 3);
        // Truly empty AppData folders are handled by `deleted_leftover_folders`, so skip 0-byte/0-file folders here unless in Program Files/ProgramData
        if stats.file_count == 0 && !req_admin {
            continue;
        }
        if stats.total_bytes == 0 && stats.file_count == 0 {
            continue;
        }

        let nested_mtime = compute_nested_mtime(&dir_path, 3);
        let only_remnants = dir_contains_only_remnants(&dir_path);
        let ambiguous = folder_name.len() <= 3;
        let confidence = score_leftover_confidence(nested_mtime, only_remnants, ambiguous);
        let mtime_iso = nested_mtime.map(system_time_to_rfc3339_z);

        let conf_label = match confidence {
            LeftoverConfidence::High => "High",
            LeftoverConfidence::Medium => "Medium",
            LeftoverConfidence::Low => "Low",
        };
        let detail = format!(
            "Confidence: {conf_label} | {} file(s) | No active Uninstall entry, service, process, or shortcut match",
            stats.file_count
        );

        candidates.push(OrphanedLeftoverCandidate {
            path: dir_path.to_string_lossy().to_string(),
            label: folder_name,
            size_bytes: stats.total_bytes,
            last_modified: mtime_iso,
            confidence,
            requires_admin: req_admin,
            detail,
        });
    }

    candidates.sort_by(|a, b| b.size_bytes.cmp(&a.size_bytes));
    candidates.truncate(40);
    candidates
}

fn scan_orphaned_app_leftovers() -> Option<DiagnosticIssue> {
    let t = Instant::now();
    let appdata = std::env::var("APPDATA").unwrap_or_default();
    let local = std::env::var("LOCALAPPDATA").unwrap_or_default();

    let mut roots: Vec<(PathBuf, bool)> = vec![
        (PathBuf::from(r"C:\Program Files"), true),
        (PathBuf::from(r"C:\Program Files (x86)"), true),
        (PathBuf::from(r"C:\ProgramData"), true),
    ];
    if !appdata.is_empty() {
        roots.push((PathBuf::from(&appdata), false));
    }
    if !local.is_empty() {
        roots.push((PathBuf::from(&local), false));
    }

    let inventory = collect_active_software_inventory();
    let candidates = scan_orphaned_candidates_in_roots(&roots, &inventory);
    record_deleted_profile("orphaned_app_leftovers", t, candidates.len());

    if candidates.is_empty() {
        return None;
    }

    let requires_admin = candidates.iter().any(|c| c.requires_admin);
    let total_bytes: u64 = candidates.iter().map(|c| c.size_bytes).sum();
    let paths: Vec<String> = candidates.iter().map(|c| c.path.clone()).collect();
    let affected: Vec<AffectedItem> = candidates
        .iter()
        .enumerate()
        .map(|(i, c)| AffectedItem {
            id: format!("orphan_{i}"),
            label: c.label.clone(),
            path_or_key: c.path.clone(),
            detail: c.detail.clone(),
            size_bytes: Some(c.size_bytes),
            selectable: c.confidence != LeftoverConfidence::Low,
            registry_target: None,
            confidence: Some(c.confidence.clone()),
            last_modified: c.last_modified.clone(),
            can_open_explorer: true,
            locking_processes: vec![],
            scheduled_reboot: false,
        })
        .collect();

    Some(DiagnosticIssue {
        id: "deleted_orphaned_app_leftovers".to_string(),
        category: IssueCategory::DeletedLeftovers,
        severity: Severity::Info,
        risk_level: RiskLevel::Moderate,
        requires_admin,
        auto_fixable: true,
        title_en: format!("Orphaned App Leftovers Found ({} folders)", paths.len()),
        title_fa: format!("پوشه‌های باقی‌مانده از برنامه‌های حذف‌شده ({} پوشه)", paths.len()),
        summary_en: "Folders in Program Files, ProgramData, or AppData with no matching installed application, service, shortcut, or running process.".to_string(),
        summary_fa: "پوشه‌هایی در Program Files، ProgramData یا AppData که با هیچ برنامه نصب‌شده، سرویس، میانبر یا پردازه فعالی مطابقت ندارند.".to_string(),
        explanation_en: "When apps are uninstalled or removed manually, leftover data directories often remain behind. Selected items are moved safely to the Windows Recycle Bin (100% recoverable). Low-confidence items are unchecked by default.".to_string(),
        explanation_fa: "پس از حذف برنامه‌ها اغلب پوشه‌های داده یا تنظیمات آن‌ها باقی می‌ماند. موارد انتخاب‌شده به‌صورت ایمن به سطل بازیافت ویندوز (Recycle Bin) منتقل می‌شوند و کاملاً قابل بازیابی هستند.".to_string(),
        fix_preview_en: "Move selected orphaned app leftover folders to the Windows Recycle Bin (Safe Trash).".to_string(),
        fix_preview_fa: "انتقال ایمن پوشه‌های باقی‌مانده انتخاب‌شده به سطل بازیافت ویندوز (Safe Trash).".to_string(),
        command_preview: Some("IFileOperation -> Move orphaned leftovers to Recycle Bin".to_string()),
        reclaimable_bytes: total_bytes,
        item_count: paths.len(),
        affected_items: affected,
        fix_action: FixActionKind::MoveToRecycleBin { paths },
        status: "detected".to_string(),
        ignore_signature: None,
    })
}

fn scan_driver_extraction_leftovers() -> Option<DiagnosticIssue> {
    let t = Instant::now();
    let candidates = [
        r"C:\NVIDIA",
        r"C:\AMD",
        r"C:\Intel",
        r"C:\SWSetup",
        r"C:\Drivers",
    ];
    let mut found: Vec<(String, u64, usize, Option<String>)> = Vec::new();
    for c in candidates {
        let p = Path::new(c);
        if !p.exists() || !p.is_dir() || is_reparse_point(p) {
            continue;
        }
        let st = scan_directory_safe(p, None, 5);
        if st.file_count == 0 && st.total_bytes == 0 {
            continue;
        }
        let mtime = compute_nested_mtime(p, 3).map(system_time_to_rfc3339_z);
        found.push((c.to_string(), st.total_bytes, st.file_count, mtime));
    }

    record_deleted_profile("driver_extraction_leftovers", t, found.len());
    if found.is_empty() {
        return None;
    }

    let total_bytes: u64 = found.iter().map(|(_, sz, _, _)| *sz).sum();
    let paths: Vec<String> = found.iter().map(|(p, _, _, _)| p.clone()).collect();
    let affected = found
        .iter()
        .enumerate()
        .map(|(i, (p, sz, cnt, mtime))| AffectedItem {
            id: format!("drv_{i}"),
            label: Path::new(p)
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_else(|| p.clone()),
            path_or_key: p.clone(),
            detail: format!("Driver installer extraction folder ({cnt} files)"),
            size_bytes: Some(*sz),
            selectable: true,
            registry_target: None,
            confidence: Some(LeftoverConfidence::High),
            last_modified: mtime.clone(),
            can_open_explorer: true,
            locking_processes: vec![],
            scheduled_reboot: false,
        })
        .collect();

    Some(DiagnosticIssue {
        id: "deleted_driver_extraction_leftovers".to_string(),
        category: IssueCategory::DeletedLeftovers,
        severity: Severity::Warning,
        risk_level: RiskLevel::Moderate,
        requires_admin: true,
        auto_fixable: true,
        title_en: format!("Driver Installer Extraction Leftovers on C:\\ ({} folders)", paths.len()),
        title_fa: format!("پوشه‌های باقی‌مانده از استخراج نصاب درایورها در ریشه C:\\ ({} پوشه)", paths.len()),
        summary_en: "Extracted GPU/OEM driver setup folders (e.g., C:\\NVIDIA, C:\\AMD, C:\\Intel, C:\\SWSetup, C:\\Drivers) remain after installation.".to_string(),
        summary_fa: "پوشه‌های استخراج‌شده نصاب درایورها (مانند C:\\NVIDIA، C:\\AMD، C:\\Intel، C:\\SWSetup، C:\\Drivers) پس از نصب روی درایو C باقی مانده‌اند.".to_string(),
        explanation_en: "Driver installers unpack temporary setup packages to the root of C:\\ before installing into Windows DriverStore. Once drivers are installed, these extraction folders are no longer needed and can be safely moved to the Recycle Bin.".to_string(),
        explanation_fa: "نصاب‌های درایور قبل از نصب فایل‌های موقت خود را در ریشه درایو C استخراج می‌کنند. پس از نصب درایور نیازی به این پوشه‌ها نیست و انتقال آن‌ها به Recycle Bin کاملاً قابل بازگشت است.".to_string(),
        fix_preview_en: "Move selected driver extraction folders to the Windows Recycle Bin (Safe Trash).".to_string(),
        fix_preview_fa: "انتقال پوشه‌های استخراج درایور انتخاب‌شده به سطل بازیافت ویندوز.".to_string(),
        command_preview: Some("IFileOperation -> Move C:\\ driver extraction folders to Recycle Bin".to_string()),
        reclaimable_bytes: total_bytes,
        item_count: paths.len(),
        affected_items: affected,
        fix_action: FixActionKind::MoveToRecycleBin { paths },
        status: "detected".to_string(),
        ignore_signature: None,
    })
}

pub fn scan_deleted_and_leftovers() -> Vec<DiagnosticIssue> {
    let appdata = std::env::var("APPDATA").unwrap_or_default();
    let user_profile = std::env::var("USERPROFILE").unwrap_or_default();

    let (
        iss_rb,
        iss_shortcuts,
        iss_recent,
        iss_upgrade,
        iss_leftover,
        iss_drivers,
        iss_orphaned,
    ) = std::thread::scope(|s| {
        let h_rb = std::thread::Builder::new()
            .name("del-recyclebin".to_string())
            .spawn_scoped(s, || {
                let t = Instant::now();
                let (rb_bytes, rb_items) = query_recycle_bin(None);
                let res = if rb_items > 0 || rb_bytes > 0 {
                    let mut drive_items = Vec::new();
                    for drv in list_fixed_drives() {
                        let (sz, cnt) = query_recycle_bin(Some(&drv));
                        if cnt > 0 || sz > 0 {
                            drive_items.push(AffectedItem {
                                id: format!("rb_{}", drv.chars().next().unwrap_or('C')),
                                label: format!("Drive {drv} Recycle Bin ({cnt} items)"),
                                path_or_key: format!("{drv}$Recycle.Bin"),
                                detail: format!("{cnt} deleted item(s) waiting in Recycle Bin"),
                                size_bytes: Some(sz),
                                selectable: false,
                                registry_target: None,
                                confidence: None,
                                last_modified: None,
                                can_open_explorer: false,
                                locking_processes: vec![],
                                scheduled_reboot: false,
                            });
                        }
                    }

                    Some(DiagnosticIssue {
                        id: "deleted_recycle_bin".to_string(),
                        category: IssueCategory::DeletedLeftovers,
                        severity: if rb_bytes > 1024 * 1024 * 1024 {
                            Severity::Warning
                        } else {
                            Severity::Info
                        },
                        risk_level: RiskLevel::Moderate,
                        requires_admin: false,
                        auto_fixable: true,
                        title_en: format!("Windows Recycle Bin ({rb_items} deleted items)"),
                        title_fa: format!("سطل بازیافت ویندوز — فایل‌های حذف‌شده ({rb_items} مورد)"),
                        summary_en: format!(
                            "{rb_items} deleted files/folders are still occupying disk space in the Recycle Bin."
                        ),
                        summary_fa: format!(
                            "تعداد {rb_items} فایل و پوشه حذف‌شده هنوز فضای دیسک را در Recycle Bin اشغال کرده‌اند."
                        ),
                        explanation_en: "Files moved to the Recycle Bin still consume full disk space until permanently emptied. Make sure you do not need to restore any deleted file before emptying.".to_string(),
                        explanation_fa: "فایل‌هایی که به سطل بازیافت منتقل می‌شوند تا زمان تخلیه کامل، همچنان فضای دیسک را اشغال می‌کنند. قبل از تخلیه مطمئن شوید نیازی به بازیابی آن‌ها ندارید.".to_string(),
                        fix_preview_en: "Permanently empty the Windows Recycle Bin across all drives via native Windows Shell API.".to_string(),
                        fix_preview_fa: "تخلیه دائمی سطل بازیافت ویندوز در تمام درایوها از طریق API رسمی ویندوز.".to_string(),
                        command_preview: Some("SHEmptyRecycleBinW (All Drives)".to_string()),
                        reclaimable_bytes: rb_bytes,
                        item_count: rb_items as usize,
                        affected_items: drive_items,
                        fix_action: FixActionKind::EmptyRecycleBin,
                        status: "detected".to_string(),
                        ignore_signature: None,
                    })
                } else {
                    None
                };
                record_deleted_profile("recycle_bin", t, res.as_ref().map(|i| i.item_count).unwrap_or(0));
                res
            })
            .ok();

        let h_sc = std::thread::Builder::new()
            .name("del-shortcuts".to_string())
            .spawn_scoped(s, || {
                let t = Instant::now();
                let mut shortcut_roots = vec![
                    PathBuf::from(r"C:\Users\Public\Desktop"),
                    PathBuf::from(r"C:\ProgramData\Microsoft\Windows\Start Menu\Programs"),
                ];
                if !user_profile.is_empty() {
                    shortcut_roots.push(PathBuf::from(&user_profile).join("Desktop"));
                }
                if !appdata.is_empty() {
                    shortcut_roots.push(PathBuf::from(&appdata).join(r"Microsoft\Windows\Start Menu\Programs"));
                }

                let broken_shortcuts = find_broken_shortcuts(&shortcut_roots, 4);
                let res = if !broken_shortcuts.is_empty() {
                    let needs_admin = broken_shortcuts.iter().any(|(p, _)| {
                        let l = p.to_lowercase();
                        l.starts_with(r"c:\programdata") || l.starts_with(r"c:\users\public")
                    });
                    let paths: Vec<String> = broken_shortcuts.iter().map(|(p, _)| p.clone()).collect();
                    let affected = broken_shortcuts
                        .iter()
                        .enumerate()
                        .map(|(i, (lnk, target))| AffectedItem {
                            id: format!("lnk_{i}"),
                            label: Path::new(lnk)
                                .file_name()
                                .map(|n| n.to_string_lossy().to_string())
                                .unwrap_or_else(|| lnk.clone()),
                            path_or_key: lnk.clone(),
                            detail: format!("Deleted target: {target}"),
                            size_bytes: std::fs::metadata(lnk).ok().map(|m| m.len()),
                            selectable: true,
                            registry_target: None,
                            confidence: None,
                            last_modified: None,
                            can_open_explorer: true,
                            locking_processes: vec![],
                            scheduled_reboot: false,
                        })
                        .collect();

                    Some(DiagnosticIssue {
                        id: "deleted_broken_shortcuts".to_string(),
                        category: IssueCategory::DeletedLeftovers,
                        severity: Severity::Warning,
                        risk_level: RiskLevel::Safe,
                        requires_admin: needs_admin,
                        auto_fixable: true,
                        title_en: format!("Broken Desktop & Start Menu Shortcuts ({} found)", paths.len()),
                        title_fa: format!("میانبرهای خراب دسکتاپ و منوی استارت ({} مورد)", paths.len()),
                        summary_en: "Shortcuts (.lnk) whose target program or file was already deleted.".to_string(),
                        summary_fa: "میانبرهایی (Shortcut) که فایل یا برنامه اصلی آن‌ها از سیستم حذف شده و دیگر کار نمی‌کنند.".to_string(),
                        explanation_en: "Only shortcuts pointing to missing files on currently mounted local drives are flagged (external USB drives and network shares are skipped to avoid false positives).".to_string(),
                        explanation_fa: "فقط میانبرهایی که به فایل‌های پاک‌شده روی درایوهای داخلی اشاره می‌کنند علامت‌گذاری شده‌اند (درایوهای اکسترنال و شبکه مستثنی هستند).".to_string(),
                        fix_preview_en: "Remove selected broken .lnk shortcut files.".to_string(),
                        fix_preview_fa: "حذف فایل‌های میانبر (.lnk) خراب انتخاب‌شده.".to_string(),
                        command_preview: Some("Remove broken Desktop / Start Menu *.lnk files".to_string()),
                        reclaimable_bytes: paths
                            .iter()
                            .filter_map(|p| std::fs::metadata(p).ok().map(|m| m.len()))
                            .sum(),
                        item_count: paths.len(),
                        affected_items: affected,
                        fix_action: FixActionKind::RemoveBrokenShortcuts { paths },
                        status: "detected".to_string(),
                        ignore_signature: None,
                    })
                } else {
                    None
                };
                record_deleted_profile("broken_shortcuts", t, res.as_ref().map(|i| i.item_count).unwrap_or(0));
                res
            })
            .ok();

        let h_rec = std::thread::Builder::new()
            .name("del-recent".to_string())
            .spawn_scoped(s, || {
                let t = Instant::now();
                let res = if !appdata.is_empty() {
                    let recent_dir = PathBuf::from(&appdata).join(r"Microsoft\Windows\Recent");
                    let dead_recent = find_broken_shortcuts(&[recent_dir], 2);
                    if !dead_recent.is_empty() {
                        let paths: Vec<String> = dead_recent.iter().map(|(p, _)| p.clone()).collect();
                        let affected = dead_recent
                            .iter()
                            .take(40)
                            .enumerate()
                            .map(|(i, (lnk, target))| AffectedItem {
                                id: format!("recent_{i}"),
                                label: Path::new(lnk)
                                    .file_name()
                                    .map(|n| n.to_string_lossy().to_string())
                                    .unwrap_or_else(|| lnk.clone()),
                                path_or_key: lnk.clone(),
                                detail: format!("Deleted file: {target}"),
                                size_bytes: std::fs::metadata(lnk).ok().map(|m| m.len()),
                                selectable: true,
                                registry_target: None,
                                confidence: None,
                                last_modified: None,
                                can_open_explorer: false,
                                locking_processes: vec![],
                                scheduled_reboot: false,
                            })
                            .collect();

                        Some(DiagnosticIssue {
                            id: "deleted_recent_links".to_string(),
                            category: IssueCategory::DeletedLeftovers,
                            severity: Severity::Info,
                            risk_level: RiskLevel::Safe,
                            requires_admin: false,
                            auto_fixable: true,
                            title_en: format!("Dead Recent File Links ({} found)", paths.len()),
                            title_fa: format!("لینک‌های باقی‌مانده از فایل‌های حذف‌شده در Recent ({} مورد)", paths.len()),
                            summary_en: "Windows Quick Access / Recent folder still holds broken links to files you deleted.".to_string(),
                            summary_fa: "بخش Recent ویندوز هنوز لینک فایل‌هایی را نگه داشته که قبلاً آن‌ها را پاک کرده‌اید.".to_string(),
                            explanation_en: "Removing dead .lnk pointers inside %APPDATA%\\Microsoft\\Windows\\Recent keeps Quick Access clean and removes stale traces of deleted files.".to_string(),
                            explanation_fa: "پاکسازی لینک‌های مرده در پوشه Recent باعث تمیزی بخش Quick Access و حذف ردپای فایل‌های پاک‌شده می‌شود.".to_string(),
                            fix_preview_en: "Delete dead Recent .lnk files pointing to already-deleted files.".to_string(),
                            fix_preview_fa: "حذف لینک‌های خراب در پوشه Recent ویندوز.".to_string(),
                            command_preview: Some(r"Remove dead *.lnk in %APPDATA%\Microsoft\Windows\Recent".to_string()),
                            reclaimable_bytes: paths
                                .iter()
                                .filter_map(|p| std::fs::metadata(p).ok().map(|m| m.len()))
                                .sum(),
                            item_count: paths.len(),
                            affected_items: affected,
                            fix_action: FixActionKind::RemoveBrokenShortcuts { paths },
                            status: "detected".to_string(),
                            ignore_signature: None,
                        })
                    } else {
                        None
                    }
                } else {
                    None
                };
                record_deleted_profile("recent_links", t, res.as_ref().map(|i| i.item_count).unwrap_or(0));
                res
            })
            .ok();

        let h_upg = std::thread::Builder::new()
            .name("del-upgrade".to_string())
            .spawn_scoped(s, || {
                let t = Instant::now();
                let upgrade_candidates = [
                    r"C:\Windows.old",
                    r"C:\$WINDOWS.~BT",
                    r"C:\$WINDOWS.~WS",
                ];
                let mut found_upgrade = Vec::new();
                let mut upgrade_bytes = 0u64;
                let mut upgrade_files = 0usize;
                for cand in upgrade_candidates {
                    let p = Path::new(cand);
                    if p.exists() && p.is_dir() {
                        let st = scan_directory_safe(p, Some(4), 5);
                        upgrade_bytes = upgrade_bytes.saturating_add(st.total_bytes);
                        upgrade_files += st.file_count.max(1);
                        found_upgrade.push(AffectedItem {
                            id: format!("upg_{}", found_upgrade.len()),
                            label: cand.to_string(),
                            path_or_key: cand.to_string(),
                            detail: format!("Previous Windows upgrade/installation folder ({} files sampled)", st.file_count),
                            size_bytes: Some(st.total_bytes),
                            selectable: false,
                            registry_target: None,
                            confidence: None,
                            last_modified: None,
                            can_open_explorer: true,
                            locking_processes: vec![],
                            scheduled_reboot: false,
                        });
                    }
                }
                let res = if !found_upgrade.is_empty() {
                    Some(DiagnosticIssue {
                        id: "deleted_windows_upgrade_remnants".to_string(),
                        category: IssueCategory::DeletedLeftovers,
                        severity: Severity::Warning,
                        risk_level: RiskLevel::Moderate,
                        requires_admin: true,
                        auto_fixable: true,
                        title_en: "Old Windows Upgrade Folders Found (Windows.old / $WINDOWS.~BT)".to_string(),
                        title_fa: "پوشه‌های باقی‌مانده از آپگرید قبلی ویندوز (Windows.old) یافت شد".to_string(),
                        summary_en: "Previous Windows installation folders can occupy multiple gigabytes on drive C:.".to_string(),
                        summary_fa: "پوشه‌های نسخه قبلی ویندوز می‌توانند چندین گیگابایت از درایو C را اشغال کنند.".to_string(),
                        explanation_en: "For maximum safety and proper NTFS permission handling, Windows Disk Cleanup (cleanmgr) is the recommended official tool to remove Previous Windows Installations.".to_string(),
                        explanation_fa: "برای حفظ ایمنی کامل و مدیریت صحیح مجوزهای سیستمی NTFS، استفاده از ابزار رسمی Disk Cleanup ویندوز (cleanmgr) امن‌ترین روش پاکسازی Windows.old است.".to_string(),
                        fix_preview_en: "Launch Windows Disk Cleanup (cleanmgr /d C) so you can safely select 'Previous Windows installation(s)'.".to_string(),
                        fix_preview_fa: "باز کردن ابزار رسمی Disk Cleanup ویندوز برای حذف ایمن نسخه قبلی ویندوز.".to_string(),
                        command_preview: Some("cleanmgr.exe /d C".to_string()),
                        reclaimable_bytes: upgrade_bytes,
                        item_count: upgrade_files,
                        affected_items: found_upgrade,
                        fix_action: FixActionKind::LaunchDiskCleanup,
                        status: "detected".to_string(),
                        ignore_signature: None,
                    })
                } else {
                    None
                };
                record_deleted_profile("windows_upgrade_remnants", t, res.as_ref().map(|i| i.item_count).unwrap_or(0));
                res
            })
            .ok();

        let h_left = std::thread::Builder::new()
            .name("del-appdata-empty".to_string())
            .spawn_scoped(s, || {
                let t = Instant::now();
                let leftover_dirs = find_empty_stale_appdata_dirs();
                let res = if !leftover_dirs.is_empty() {
                    let mut total_sz = 0u64;
                    let affected: Vec<AffectedItem> = leftover_dirs
                        .iter()
                        .enumerate()
                        .map(|(i, dir)| {
                            let st = scan_directory_safe(Path::new(dir), Some(3), 2);
                            total_sz = total_sz.saturating_add(st.total_bytes);
                            AffectedItem {
                                id: format!("leftover_{i}"),
                                label: Path::new(dir)
                                    .file_name()
                                    .map(|n| n.to_string_lossy().to_string())
                                    .unwrap_or_else(|| dir.clone()),
                                path_or_key: dir.clone(),
                                detail: if st.file_count == 0 {
                                    "Empty leftover folder (> 14 days untouched)".to_string()
                                } else {
                                    format!("Installer staging leftover ({} files)", st.file_count)
                                },
                                size_bytes: Some(st.total_bytes),
                                selectable: false,
                                registry_target: None,
                                confidence: None,
                                last_modified: None,
                                can_open_explorer: true,
                                locking_processes: vec![],
                                scheduled_reboot: false,
                            }
                        })
                        .collect();

                    Some(DiagnosticIssue {
                        id: "deleted_leftover_folders".to_string(),
                        category: IssueCategory::DeletedLeftovers,
                        severity: Severity::Info,
                        risk_level: RiskLevel::Safe,
                        requires_admin: false,
                        auto_fixable: true,
                        title_en: format!("Orphaned Empty & Staging AppData Folders ({} found)", leftover_dirs.len()),
                        title_fa: format!("پوشه‌های خالی و باقی‌مانده از برنامه‌های حذف‌شده ({} پوشه)", leftover_dirs.len()),
                        summary_en: "Empty untouched vendor directories and installer staging folders left behind in AppData.".to_string(),
                        summary_fa: "پوشه‌های کاملاً خالی یا موقت نصاب‌ها که پس از حذف برنامه‌ها در AppData باقی مانده‌اند.".to_string(),
                        explanation_en: "Only completely empty folders untouched for 14+ days and known installer temp folders (SquirrelTemp, ElevatedDiagnostics) are flagged.".to_string(),
                        explanation_fa: "تنها پوشه‌های کاملاً خالی که بیش از ۱۴ روز بدون تغییر بوده‌اند و پوشه‌های موقت نصاب‌ها (مانند SquirrelTemp) شناسایی شده‌اند.".to_string(),
                        fix_preview_en: "Remove these empty leftover and staging directories.".to_string(),
                        fix_preview_fa: "حذف این پوشه‌های خالی و باقی‌مانده.".to_string(),
                        command_preview: Some("Remove empty/staging AppData leftover folders".to_string()),
                        reclaimable_bytes: total_sz,
                        item_count: leftover_dirs.len(),
                        affected_items: affected,
                        fix_action: FixActionKind::CleanPaths {
                            target_id: "deleted_leftover_folders".to_string(),
                            paths: leftover_dirs,
                            clean_contents_only: false,
                        },
                        status: "detected".to_string(),
                        ignore_signature: None,
                    })
                } else {
                    None
                };
                record_deleted_profile("empty_staging_appdata", t, res.as_ref().map(|i| i.item_count).unwrap_or(0));
                res
            })
            .ok();

        let h_drv = std::thread::Builder::new()
            .name("del-drivers".to_string())
            .spawn_scoped(s, scan_driver_extraction_leftovers)
            .ok();

        let h_orph = std::thread::Builder::new()
            .name("del-orphans".to_string())
            .spawn_scoped(s, scan_orphaned_app_leftovers)
            .ok();

        (
            h_rb.and_then(|h| h.join().ok()).flatten(),
            h_sc.and_then(|h| h.join().ok()).flatten(),
            h_rec.and_then(|h| h.join().ok()).flatten(),
            h_upg.and_then(|h| h.join().ok()).flatten(),
            h_left.and_then(|h| h.join().ok()).flatten(),
            h_drv.and_then(|h| h.join().ok()).flatten(),
            h_orph.and_then(|h| h.join().ok()).flatten(),
        )
    });

    [
        iss_rb,
        iss_shortcuts,
        iss_recent,
        iss_upgrade,
        iss_leftover,
        iss_drivers,
        iss_orphaned,
    ]
    .into_iter()
    .flatten()
    .collect()
}

pub fn fix_empty_recycle_bin(issue: &DiagnosticIssue) -> FixItemResult {
    let (before_bytes, before_items) = query_recycle_bin(None);
    let flags = SHERB_NOCONFIRMATION | SHERB_NOPROGRESSUI | SHERB_NOSOUND;
    let res = unsafe { SHEmptyRecycleBinW(None, PCWSTR::null(), flags) };
    let ok = res.is_ok();
    let (after_bytes, _) = query_recycle_bin(None);
    let freed = before_bytes.saturating_sub(after_bytes);

    FixItemResult {
        issue_id: issue.id.clone(),
        title_en: issue.title_en.clone(),
        title_fa: issue.title_fa.clone(),
        success: ok,
        partial: false,
        message_en: if ok {
            format!("Recycle Bin emptied ({before_items} items permanently removed).")
        } else {
            format!("Failed to empty Recycle Bin: {res:?}")
        },
        message_fa: if ok {
            format!("سطل بازیافت با موفقیت تخلیه شد ({before_items} مورد به‌طور کامل حذف شد).")
        } else {
            format!("خطا در تخلیه سطل بازیافت: {res:?}")
        },
        freed_bytes: freed,
        items_fixed: if ok { before_items as usize } else { 0 },
        items_skipped: 0,
        backup_ids: vec![],
        raw_output: None,
    }
}

pub fn fix_remove_shortcuts(
    issue: &DiagnosticIssue,
    paths: &[String],
    selected_ids: Option<&[String]>,
) -> FixItemResult {
    let selected_paths: Vec<String> = match selected_ids {
        Some(ids) => {
            let set: HashSet<&str> = ids.iter().map(|s| s.as_str()).collect();
            issue
                .affected_items
                .iter()
                .filter(|item| set.contains(item.id.as_str()))
                .map(|item| item.path_or_key.clone())
                .collect()
        }
        None => paths.to_vec(),
    };

    let mut freed = 0u64;
    let mut removed = 0usize;
    let mut skipped = 0usize;

    for p in selected_paths {
        let path = Path::new(&p);
        // Double-verify extension is .lnk before deleting!
        let is_lnk = path
            .extension()
            .map(|e| e.eq_ignore_ascii_case("lnk"))
            .unwrap_or(false);
        if !is_lnk {
            skipped += 1;
            continue;
        }
        let res = clean_path_safe(path, false);
        freed = freed.saturating_add(res.freed_bytes);
        removed += res.removed_count;
        skipped += res.skipped_count;
    }

    FixItemResult {
        issue_id: issue.id.clone(),
        title_en: issue.title_en.clone(),
        title_fa: issue.title_fa.clone(),
        success: removed > 0 || skipped == 0,
        partial: removed > 0 && skipped > 0,
        message_en: format!("Removed {removed} broken shortcut(s) ({skipped} skipped)."),
        message_fa: format!("تعداد {removed} میانبر خراب حذف شد ({skipped} مورد رد شد)."),
        freed_bytes: freed,
        items_fixed: removed,
        items_skipped: skipped,
        backup_ids: vec![],
        raw_output: None,
    }
}

pub fn fix_launch_disk_cleanup(issue: &DiagnosticIssue) -> FixItemResult {
    let res = run_silent("cmd.exe", &["/C", "start", "", "cleanmgr.exe", "/d", "C"]);
    let ok = res.is_ok();
    FixItemResult {
        issue_id: issue.id.clone(),
        title_en: issue.title_en.clone(),
        title_fa: issue.title_fa.clone(),
        success: ok,
        partial: false,
        message_en: if ok {
            "Launched Windows Disk Cleanup (cleanmgr) for Drive C:. Click 'Clean up system files' to safely remove Previous Windows Installations.".to_string()
        } else {
            "Could not launch cleanmgr.exe.".to_string()
        },
        message_fa: if ok {
            "ابزار رسمی Disk Cleanup ویندوز باز شد. گزینه Clean up system files را بزنید تا نسخه قبلی ویندوز به‌صورت ایمن حذف شود.".to_string()
        } else {
            "اجرای ابزار cleanmgr.exe ناموفق بود.".to_string()
        },
        freed_bytes: 0,
        items_fixed: if ok { 1 } else { 0 },
        items_skipped: 0,
        backup_ids: vec![],
        raw_output: None,
    }
}

pub fn fix_move_to_recycle_bin(
    issue: &DiagnosticIssue,
    paths: &[String],
    selected_ids: Option<&[String]>,
) -> FixItemResult {
    let selected_paths: Vec<String> = match selected_ids {
        Some(ids) => {
            let set: HashSet<&str> = ids.iter().map(|s| s.as_str()).collect();
            issue
                .affected_items
                .iter()
                .filter(|item| set.contains(item.id.as_str()))
                .map(|item| item.path_or_key.clone())
                .collect()
        }
        None => paths.to_vec(),
    };

    if selected_paths.is_empty() {
        return FixItemResult {
            issue_id: issue.id.clone(),
            title_en: issue.title_en.clone(),
            title_fa: issue.title_fa.clone(),
            success: true,
            partial: false,
            message_en: "No items were selected for Recycle Bin move.".to_string(),
            message_fa: "هیچ موردی برای انتقال به سطل بازیافت انتخاب نشده بود.".to_string(),
            freed_bytes: 0,
            items_fixed: 0,
            items_skipped: 0,
            backup_ids: vec![],
            raw_output: None,
        };
    }

    let mut moved = 0usize;
    let mut skipped = 0usize;
    let mut freed = 0u64;
    let mut errs = Vec::new();

    for p in selected_paths {
        let path = Path::new(&p);
        let sz = if path.is_file() {
            std::fs::metadata(path).map(|m| m.len()).unwrap_or(0)
        } else {
            scan_directory_safe(path, None, 0).total_bytes
        };
        match move_to_recycle_bin(path) {
            Ok(()) => {
                moved += 1;
                freed = freed.saturating_add(sz);
            }
            Err((code, msg)) => {
                skipped += 1;
                let code_lbl = code
                    .map(|c| format!("OS Error {c}"))
                    .unwrap_or_else(|| "Shell Error".to_string());
                errs.push(format!("{p}: {code_lbl}: {msg}"));
            }
        }
    }

    let ok = moved > 0 || skipped == 0;
    let partial = moved > 0 && skipped > 0;

    FixItemResult {
        issue_id: issue.id.clone(),
        title_en: issue.title_en.clone(),
        title_fa: issue.title_fa.clone(),
        success: ok,
        partial,
        message_en: if errs.is_empty() {
            format!("Safely moved {moved} item(s) to the Windows Recycle Bin.")
        } else {
            format!(
                "Moved {moved} item(s) to Recycle Bin, skipped {skipped} ({})",
                errs.join("; ")
            )
        },
        message_fa: if errs.is_empty() {
            format!("تعداد {moved} مورد با موفقیت به سطل بازیافت ویندوز منتقل شد.")
        } else {
            format!(
                "تعداد {moved} مورد به سطل بازیافت منتقل شد و {skipped} مورد رد شد (نیازمند دسترسی مدیر یا عدم استفاده).",
            )
        },
        freed_bytes: freed,
        items_fixed: moved,
        items_skipped: skipped,
        backup_ids: vec![],
        raw_output: if errs.is_empty() {
            None
        } else {
            Some(errs.join("\n"))
        },
    }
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
    fn test_orphaned_leftovers_filtering_and_programs_container() {
        let tmp = TestTempDir::new("winmedic_orphans");
        let root = tmp.0.clone();

        // Protected container `Programs` should NOT be flagged, only its orphaned child
        let programs_dir = root.join("Programs");
        let orphan_in_programs = programs_dir.join("GhostApp");
        let active_in_programs = programs_dir.join("ActiveApp");
        fs::create_dir_all(&orphan_in_programs).unwrap();
        fs::create_dir_all(&active_in_programs).unwrap();
        fs::write(orphan_in_programs.join("uninstall.log"), b"old log").unwrap();
        fs::write(active_in_programs.join("app.exe"), b"binary").unwrap();

        // Protected allowlist folder should NOT be flagged
        let ms_dir = root.join("Microsoft");
        fs::create_dir_all(&ms_dir).unwrap();
        fs::write(ms_dir.join("data.bin"), b"123").unwrap();

        let mut inv = ActiveSoftwareInventory::default();
        inv.add_name("ActiveApp");
        inv.add_path(&active_in_programs.join("app.exe").to_string_lossy());

        let cands = scan_orphaned_candidates_in_roots(&[(root, false)], &inv);
        assert_eq!(cands.len(), 1);
        assert_eq!(cands[0].label, "GhostApp");
        assert_eq!(cands[0].confidence, LeftoverConfidence::High);
        assert!(cands[0].last_modified.is_some());
    }

    #[test]
    fn test_score_leftover_confidence_buckets() {
        let now = SystemTime::now();
        let old = now - Duration::from_secs(45 * 86400);
        let mid = now - Duration::from_secs(12 * 86400);
        let recent = now - Duration::from_secs(2 * 86400);

        assert_eq!(
            score_leftover_confidence(Some(old), false, false),
            LeftoverConfidence::High
        );
        assert_eq!(
            score_leftover_confidence(Some(mid), false, false),
            LeftoverConfidence::Medium
        );
        assert_eq!(
            score_leftover_confidence(Some(recent), false, false),
            LeftoverConfidence::Low
        );
        assert_eq!(
            score_leftover_confidence(Some(recent), true, false),
            LeftoverConfidence::High
        );
        assert_eq!(
            score_leftover_confidence(Some(old), true, true),
            LeftoverConfidence::Low
        );
    }

    #[test]
    fn test_program_files_active_exe_not_flagged_while_uninstaller_remnant_is_flagged() {
        let tmp = TestTempDir::new("winmedic_pf_active");
        let pf_root = tmp.0.join("Program Files");
        let cursor_dir = pf_root.join("cursor");
        let old_dir = pf_root.join("RemovedTool");
        fs::create_dir_all(&cursor_dir).unwrap();
        fs::create_dir_all(&old_dir).unwrap();

        // Active app like C:\Program Files\cursor with main exe + uninstaller
        fs::write(cursor_dir.join("Cursor.exe"), b"MZ").unwrap();
        fs::write(cursor_dir.join("unins000.exe"), b"MZ").unwrap();
        fs::write(cursor_dir.join("unins000.dat"), b"dat").unwrap();

        // True leftover with only uninstaller + log
        fs::write(old_dir.join("unins000.exe"), b"MZ").unwrap();
        fs::write(old_dir.join("install.log"), b"log").unwrap();

        let inv = ActiveSoftwareInventory::default();
        let cands = scan_orphaned_candidates_in_roots(&[(pf_root, true)], &inv);
        assert_eq!(cands.len(), 1);
        assert_eq!(cands[0].label, "RemovedTool");
    }
}
