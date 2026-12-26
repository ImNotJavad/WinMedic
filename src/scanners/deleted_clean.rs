use crate::models::{
    AffectedItem, DiagnosticIssue, FixActionKind, FixItemResult, IssueCategory, LeftoverConfidence,
    RiskLevel, ScanProfileEntry, Severity,
};
use crate::safety::guard::{verify_before_delete, DeleteGateDecision};
use crate::safety::ledger::{append_ledger_batch, record_yearly_recap};
use crate::safety::process_control::snapshot_process_tree;
use crate::safety::verdict::{CleanupBatchRecord, TrashedItemRecord};
use crate::utils::cmd_utils::run_silent_with_timeout;
use crate::utils::debug_log::DebugHub;
use crate::utils::fs_utils::{
    clean_path_safe, expand_env_vars, extract_executable_path, is_on_mounted_fixed_drive,
    is_reparse_point, is_system_launcher, move_to_recycle_bin, move_user_selected_to_recycle_bin,
    scan_directory_safe, strip_extended_path_prefix,
};
use chrono::{DateTime, SecondsFormat, Utc};
use serde_json::Value;
use std::collections::HashSet;
use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime};
use uuid::Uuid;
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

fn system_drive_letter() -> char {
    std::env::var("SystemDrive")
        .ok()
        .and_then(|s| s.trim().chars().next())
        .filter(|c| c.is_ascii_alphabetic())
        .map(|c| c.to_ascii_uppercase())
        .unwrap_or('C')
}

fn system_drive_root() -> String {
    format!("{}:\\", system_drive_letter())
}

fn program_data_dir() -> PathBuf {
    std::env::var("ProgramData")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(format!("{}ProgramData", system_drive_root())))
}

fn public_dir() -> PathBuf {
    std::env::var("PUBLIC")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(format!("{}Users\\Public", system_drive_root())))
}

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
        "usoshared",
        "usoprivate",
        "crossdevice",
        "shellicons",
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

    // Also detect completely empty non-system Start Menu folders (common app uninstall remnant)
    if let Ok(appdata) = std::env::var("APPDATA") {
        let start_progs = PathBuf::from(&appdata).join(r"Microsoft\Windows\Start Menu\Programs");
        if start_progs.exists() && start_progs.is_dir() && !is_reparse_point(&start_progs) {
            if let Ok(rd) = std::fs::read_dir(&start_progs) {
                for ent in rd.flatten() {
                    let p = ent.path();
                    if !p.is_dir() || is_reparse_point(&p) {
                        continue;
                    }
                    let low = ent.file_name().to_string_lossy().to_lowercase();
                    if matches!(
                        low.as_str(),
                        "startup"
                            | "administrative tools"
                            | "system tools"
                            | "accessibility"
                            | "windows powershell"
                            | "maintenance"
                            | "windows accessories"
                    ) {
                        continue;
                    }
                    if let Ok(mut inner) = std::fs::read_dir(&p) {
                        if inner.next().is_none() {
                            dirs.push(p.to_string_lossy().to_string());
                        }
                    }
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
        if sampled >= 2500 {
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
    "winmedic",
    "wincleener",
    "google",
    "mozilla",
    "apple",
    "adobe",
    "oracle",
    "jetbrains",
    "python",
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
    "usoshared",
    "usoprivate",
    "crossdevice",
    "shellicons",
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
    "xdg.config",
    "cache",
    "config",
    "local",
    "roaming",
    "defender",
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

fn compact_alnum(s: &str) -> String {
    s.chars()
        .filter(|c| c.is_alphanumeric())
        .flat_map(|c| c.to_lowercase())
        .collect()
}

#[derive(Debug, Default)]
pub struct ActiveSoftwareInventory {
    pub normalized_names: HashSet<String>,
    pub active_paths_lower: Vec<String>,
    /// Folder/app identifiers with POSITIVE orphan evidence (e.g. broken Uninstall key,
    /// broken Run entry, or broken shortcut pointing to a missing path on a fixed drive).
    pub broken_orphan_evidence: HashSet<String>,
}

impl ActiveSoftwareInventory {
    pub fn add_name(&mut self, raw: &str) {
        let trimmed = raw.trim();
        if trimmed.len() >= 2 {
            let low = trimmed.to_lowercase();
            let stripped = low.strip_suffix(".exe").unwrap_or(&low).trim();
            if low.contains("visual studio code") || low.contains("vscode") {
                self.normalized_names.insert("code".to_string());
            }
            if low.contains("internet download manager") {
                self.normalized_names.insert("idm".to_string());
                self.normalized_names.insert("idman".to_string());
            }
            if low.contains("google cloud") {
                self.normalized_names.insert("gcloud".to_string());
            }
            self.normalized_names.insert(low.clone());
            if stripped.len() >= 2 {
                self.normalized_names.insert(stripped.to_string());
            }
            let compact = compact_alnum(stripped);
            if compact.len() >= 3 {
                self.normalized_names.insert(compact);
            }
            // Index first word if meaningful (>= 2 chars for known CLI tools like `uv`, `go`)
            if let Some(first) = stripped.split_whitespace().next() {
                let cleaned = first.trim_matches(|c: char| !c.is_alphanumeric());
                if cleaned.len() >= 2 {
                    self.normalized_names.insert(cleaned.to_string());
                }
            }
        }
    }

    pub fn add_path(&mut self, raw: &str) {
        let clean = expand_env_vars(raw.trim().trim_matches('"'))
            .replace('/', "\\")
            .trim_end_matches('\\')
            .to_lowercase();
        if clean.len() >= 4 {
            let p = Path::new(&clean);
            if let Some(stem) = p.file_stem().and_then(|s| s.to_str()) {
                if stem.len() >= 2 {
                    self.normalized_names.insert(stem.to_string());
                    let comp = compact_alnum(stem);
                    if comp.len() >= 3 {
                        self.normalized_names.insert(comp);
                    }
                }
            }
            if let Some(parent_name) = p.parent().and_then(|pr| pr.file_name()).and_then(|s| s.to_str()) {
                if parent_name.len() >= 3 && !is_protected_folder_name(parent_name) {
                    self.normalized_names.insert(parent_name.to_string());
                }
            }
            self.active_paths_lower.push(clean);
        }
    }

    pub fn add_orphan_evidence_path(&mut self, raw: &str) {
        let clean = expand_env_vars(raw.trim().trim_matches('"'))
            .replace('/', "\\")
            .trim_end_matches('\\')
            .to_lowercase();
        if clean.len() < 4 {
            return;
        }
        let p = Path::new(&clean);
        for comp in p.components() {
            let s = comp.as_os_str().to_string_lossy().to_lowercase();
            if s.len() >= 3 && !is_protected_folder_name(&s) && !s.ends_with(".exe") {
                self.broken_orphan_evidence.insert(s);
            }
        }
    }

    fn has_positive_orphan_evidence(&self, folder_name: &str) -> bool {
        let low = folder_name.trim().to_lowercase();
        if self.broken_orphan_evidence.contains(&low) {
            return true;
        }
        let comp = compact_alnum(&low);
        !comp.is_empty() && self.broken_orphan_evidence.contains(&comp)
    }

    pub fn matches_folder(&self, folder_path: &Path, folder_name: &str) -> bool {
        let low_path = strip_extended_path_prefix(folder_path)
            .to_string_lossy()
            .replace('/', "\\")
            .trim_end_matches('\\')
            .to_lowercase();
        let low_name = folder_name.trim().to_lowercase();
        let stripped_name = low_name.strip_suffix(".exe").unwrap_or(&low_name).trim();
        let compact_name = compact_alnum(stripped_name);

        if self.normalized_names.contains(&low_name)
            || self.normalized_names.contains(stripped_name)
            || (!compact_name.is_empty() && self.normalized_names.contains(&compact_name))
        {
            return true;
        }
        if let Some(first) = stripped_name.split_whitespace().next() {
            let clean_first = first.trim_matches(|c: char| !c.is_alphanumeric());
            if clean_first.len() >= 4 && self.normalized_names.contains(clean_first) {
                return true;
            }
        }
        // Check if any installed display name/publisher contains the folder name (>= 4 chars) or vice-versa
        if stripped_name.len() >= 4 {
            for known in &self.normalized_names {
                if known.len() >= 4
                    && (known.contains(stripped_name) || stripped_name.contains(known.as_str()))
                {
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
    let user_profile = std::env::var("USERPROFILE").unwrap_or_default();
    let local_appdata = std::env::var("LOCALAPPDATA").unwrap_or_default();
    let appdata = std::env::var("APPDATA").unwrap_or_default();
    let prog_data = program_data_dir();
    let sys_drv = system_drive_root();

    // 1. Uninstall keys (including QuietUninstallString, DisplayIcon, BundleCachePath + positive orphan evidence)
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
                    let dn = k.get_value::<String, _>("DisplayName").ok();
                    if let Some(ref d) = dn {
                        inv.add_name(d);
                    }
                    if let Ok(pub_name) = k.get_value::<String, _>("Publisher") {
                        inv.add_name(&pub_name);
                    }
                    if let Ok(loc) = k.get_value::<String, _>("InstallLocation") {
                        let expanded = expand_env_vars(loc.trim().trim_matches('"'));
                        if is_on_mounted_fixed_drive(&expanded) && !Path::new(&expanded).exists() {
                            inv.add_orphan_evidence_path(&expanded);
                            if let Some(ref d) = dn {
                                inv.broken_orphan_evidence.insert(d.trim().to_lowercase());
                            }
                        } else {
                            inv.add_path(&expanded);
                        }
                    }
                    for val_name in ["UninstallString", "QuietUninstallString", "DisplayIcon", "BundleCachePath"] {
                        if let Ok(raw) = k.get_value::<String, _>(val_name) {
                            if let Some(exe) = extract_executable_path(&raw) {
                                if val_name == "UninstallString"
                                    && is_on_mounted_fixed_drive(&exe)
                                    && !is_system_launcher(&exe)
                                    && !Path::new(&exe).exists()
                                {
                                    inv.add_orphan_evidence_path(&exe);
                                } else {
                                    inv.add_path(&exe);
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    // 2. MSI Installer\Products (catches per-machine & per-user MSI apps without Uninstall DisplayName)
    for (hive, path) in [
        (&hklm, r"SOFTWARE\Classes\Installer\Products"),
        (&hkcu, r"SOFTWARE\Microsoft\Installer\Products"),
    ] {
        if let Ok(base) = hive.open_subkey_with_flags(path, KEY_READ) {
            for sub in base.enum_keys().flatten() {
                if let Ok(k) = base.open_subkey_with_flags(&sub, KEY_READ) {
                    if let Ok(pn) = k.get_value::<String, _>("ProductName") {
                        inv.add_name(&pn);
                    }
                    if let Ok(icon) = k.get_value::<String, _>("ProductIcon") {
                        if let Some(exe) = extract_executable_path(&icon) {
                            inv.add_path(&exe);
                        }
                    }
                }
            }
        }
    }

    // 3. MSIX / Microsoft Store Apps (`AppModel\Repository\Packages`, `%LOCALAPPDATA%\Packages`, `WindowsApps`)
    for (hive, path) in [
        (&hkcu, r"Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\Repository\Packages"),
        (&hklm, r"SOFTWARE\Microsoft\Windows\CurrentVersion\AppModel\Repository\Packages"),
    ] {
        if let Ok(base) = hive.open_subkey_with_flags(path, KEY_READ) {
            for pkg_full in base.enum_keys().flatten() {
                if let Some(pkg_name) = pkg_full.split('_').next() {
                    inv.add_name(pkg_name);
                    if let Some(last_seg) = pkg_name.rsplit('.').next() {
                        inv.add_name(last_seg);
                    }
                }
                if let Ok(k) = base.open_subkey_with_flags(&pkg_full, KEY_READ) {
                    if let Ok(root) = k.get_value::<String, _>("PackageRootFolder") {
                        inv.add_path(&root);
                    }
                    if let Ok(dn) = k.get_value::<String, _>("DisplayName") {
                        if !dn.starts_with("@{") {
                            inv.add_name(&dn);
                        }
                    }
                }
            }
        }
    }
    if !local_appdata.is_empty() {
        let pkg_dir = PathBuf::from(&local_appdata).join("Packages");
        if let Ok(rd) = std::fs::read_dir(&pkg_dir) {
            for ent in rd.flatten() {
                let n = ent.file_name().to_string_lossy().to_string();
                if let Some(prefix) = n.split('_').next() {
                    inv.add_name(prefix);
                    if let Some(last_seg) = prefix.rsplit('.').next() {
                        inv.add_name(last_seg);
                    }
                }
            }
        }
    }
    let win_apps = PathBuf::from(format!("{sys_drv}Program Files\\WindowsApps"));
    if let Ok(rd) = std::fs::read_dir(&win_apps) {
        for ent in rd.flatten().take(300) {
            let n = ent.file_name().to_string_lossy().to_string();
            if let Some(prefix) = n.split('_').next() {
                inv.add_name(prefix);
                if let Some(last_seg) = prefix.rsplit('.').next() {
                    inv.add_name(last_seg);
                }
            }
        }
    }

    // 4. Steam, Epic Games, and GOG Libraries (prevents flagging game studios like Riot Games / IO Interactive)
    let mut steam_libs = vec![PathBuf::from(format!("{sys_drv}Program Files (x86)\\Steam"))];
    if let Ok(vdf) = std::fs::read_to_string(
        PathBuf::from(format!("{sys_drv}Program Files (x86)\\Steam\\steamapps\\libraryfolders.vdf")),
    ) {
        for line in vdf.lines() {
            if line.to_lowercase().contains("\"path\"") {
                let parts: Vec<&str> = line.split('"').collect();
                if parts.len() >= 4 {
                    steam_libs.push(PathBuf::from(parts[3].replace("\\\\", "\\")));
                }
            }
        }
    }
    for lib in steam_libs {
        let common = lib.join(r"steamapps\common");
        if let Ok(rd) = std::fs::read_dir(&common) {
            for ent in rd.flatten() {
                inv.add_name(&ent.file_name().to_string_lossy());
                inv.add_path(&ent.path().to_string_lossy());
            }
        }
    }
    let epic_manifests = prog_data.join(r"Epic\EpicGamesLauncher\Data\Manifests");
    if let Ok(rd) = std::fs::read_dir(&epic_manifests) {
        for ent in rd.flatten() {
            if let Ok(raw) = std::fs::read_to_string(ent.path()) {
                if let Ok(val) = serde_json::from_str::<Value>(&raw) {
                    if let Some(dn) = val.get("DisplayName").and_then(|v| v.as_str()) {
                        inv.add_name(dn);
                    }
                    if let Some(loc) = val.get("InstallLocation").and_then(|v| v.as_str()) {
                        inv.add_path(loc);
                    }
                }
            }
        }
    }
    if let Ok(gog) = hklm.open_subkey_with_flags(r"SOFTWARE\WOW6432Node\GOG.com\Games", KEY_READ) {
        for sub in gog.enum_keys().flatten() {
            if let Ok(k) = gog.open_subkey_with_flags(&sub, KEY_READ) {
                if let Ok(gn) = k.get_value::<String, _>("gameName") {
                    inv.add_name(&gn);
                }
                if let Ok(gp) = k.get_value::<String, _>("path") {
                    inv.add_path(&gp);
                }
            }
        }
    }
    for drv in list_fixed_drives() {
        for game_root in ["Riot Games", "Games", "Program Files\\Epic Games"] {
            let p = PathBuf::from(&drv).join(game_root);
            if p.exists() && p.is_dir() {
                inv.add_name(game_root);
                inv.add_path(&p.to_string_lossy());
                if let Ok(rd) = std::fs::read_dir(&p) {
                    for ent in rd.flatten().take(100) {
                        inv.add_name(&ent.file_name().to_string_lossy());
                    }
                }
            }
        }
    }

    // 5. Scoop, Chocolatey, Cargo, Go, uv, and PATH CLI tools
    if !user_profile.is_empty() {
        let up = PathBuf::from(&user_profile);
        let scoop_apps = std::env::var("SCOOP")
            .map(|s| PathBuf::from(s).join("apps"))
            .unwrap_or_else(|_| up.join(r"scoop\apps"));
        if let Ok(rd) = std::fs::read_dir(&scoop_apps) {
            for ent in rd.flatten() {
                inv.add_name(&ent.file_name().to_string_lossy());
            }
        }
        for cli_bin in [up.join(r".cargo\bin"), up.join(r"go\bin"), up.join(r".local\bin")] {
            if let Ok(rd) = std::fs::read_dir(&cli_bin) {
                for ent in rd.flatten().take(200) {
                    inv.add_path(&ent.path().to_string_lossy());
                }
            }
        }
    }
    let choco_lib = prog_data.join(r"chocolatey\lib");
    if let Ok(rd) = std::fs::read_dir(&choco_lib) {
        for ent in rd.flatten().take(200) {
            inv.add_name(&ent.file_name().to_string_lossy());
        }
    }

    // 6. Windows Services ImagePath + service names + DisplayName
    if let Ok(svcs) = hklm.open_subkey_with_flags(r"SYSTEM\CurrentControlSet\Services", KEY_READ) {
        for sub in svcs.enum_keys().flatten() {
            inv.add_name(&sub);
            if let Ok(k) = svcs.open_subkey_with_flags(&sub, KEY_READ) {
                if let Ok(dn) = k.get_value::<String, _>("DisplayName") {
                    if !dn.starts_with('@') {
                        inv.add_name(&dn);
                    }
                }
                if let Ok(img) = k.get_value::<String, _>("ImagePath") {
                    if let Some(exe) = extract_executable_path(&img) {
                        inv.add_path(&exe);
                    }
                }
            }
        }
    }

    // 7. App Paths, Run, RunOnce, and StartupApproved keys
    for (hive, path) in [
        (&hkcu, r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths"),
        (&hklm, r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths"),
    ] {
        if let Ok(base) = hive.open_subkey_with_flags(path, KEY_READ) {
            for sub in base.enum_keys().flatten() {
                inv.add_name(&sub);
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
        (&hkcu, r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce"),
        (&hklm, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run"),
        (&hklm, r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run"),
    ] {
        if let Ok(k) = hive.open_subkey_with_flags(path, KEY_READ) {
            for (vname, val) in k.enum_values().flatten() {
                inv.add_name(&vname);
                if let Some(exe) = extract_executable_path(&val.to_string()) {
                    if is_on_mounted_fixed_drive(&exe)
                        && !is_system_launcher(&exe)
                        && !Path::new(&exe).exists()
                    {
                        inv.add_orphan_evidence_path(&exe);
                    } else {
                        inv.add_path(&exe);
                    }
                }
            }
        }
    }
    for (hive, path) in [
        (&hkcu, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run"),
        (&hklm, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run"),
        (&hklm, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run32"),
        (&hkcu, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\StartupFolder"),
        (&hklm, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\StartupFolder"),
    ] {
        if let Ok(k) = hive.open_subkey_with_flags(path, KEY_READ) {
            for (vname, _) in k.enum_values().flatten() {
                inv.add_name(&vname);
            }
        }
    }

    // 8. Running processes (fast Win32 ToolHelp32 snapshot instead of full sysinfo::System::new())
    for node in snapshot_process_tree().values() {
        inv.add_name(&node.exe_name);
    }

    // 9. Desktop, Start Menu & Taskbar Pinned .lnk targets
    let mut shortcut_roots = vec![
        public_dir().join("Desktop"),
        prog_data.join(r"Microsoft\Windows\Start Menu\Programs"),
    ];
    if !user_profile.is_empty() {
        shortcut_roots.push(PathBuf::from(&user_profile).join("Desktop"));
    }
    if !appdata.is_empty() {
        shortcut_roots.push(PathBuf::from(&appdata).join(r"Microsoft\Windows\Start Menu\Programs"));
        shortcut_roots.push(
            PathBuf::from(&appdata)
                .join(r"Microsoft\Internet Explorer\Quick Launch\User Pinned\TaskBar"),
        );
    }
    for target in collect_shortcut_targets_for_inventory(&shortcut_roots) {
        if is_on_mounted_fixed_drive(&target) && !Path::new(&target).exists() {
            inv.add_orphan_evidence_path(&target);
        } else {
            inv.add_path(&target);
        }
    }

    // 10. Scheduled task executables
    for target in collect_task_exec_paths_for_inventory() {
        inv.add_path(&target);
    }

    // 11. PATH environment entries + installed CLI executables inside them (uv, go, gcloud, ollama, etc.)
    if let Ok(path_var) = std::env::var("PATH") {
        for seg in path_var.split(';') {
            let s = seg.trim();
            if s.is_empty() {
                continue;
            }
            inv.add_path(s);
            let dir = Path::new(s);
            if dir.is_dir() && !is_reparse_point(dir) {
                if let Ok(rd) = std::fs::read_dir(dir) {
                    for ent in rd.flatten().take(150) {
                        let p = ent.path();
                        let is_exec = p
                            .extension()
                            .map(|e| {
                                e.eq_ignore_ascii_case("exe")
                                    || e.eq_ignore_ascii_case("cmd")
                                    || e.eq_ignore_ascii_case("bat")
                            })
                            .unwrap_or(false);
                        if is_exec {
                            if let Some(stem) = p.file_stem().and_then(|st| st.to_str()) {
                                inv.add_name(stem);
                            }
                        }
                    }
                }
            }
        }
    }

    inv
}

fn dir_has_active_app_executable(dir: &Path) -> bool {
    let mut visited = 0usize;
    let mut it = WalkDir::new(dir).max_depth(5).follow_links(false).into_iter();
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
        if visited > 2000 {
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
                "update"
                    | "updater"
                    | "squirrel"
                    | "crashreporter"
                    | "crashpad_handler"
                    | "createdump"
            )
        {
            continue;
        }
        return true;
    }
    false
}

/// Returns true ONLY if every file in `dir` is a pure installer/log/temp stub (NEVER `.dat`, `.txt`,
/// `.db`, `.json`, `.cfg`, `.key`, `.sav`, licenses, or wallets!).
fn is_pure_remnant_filename(name_low: &str) -> bool {
    name_low.ends_with(".log")
        || name_low.ends_with(".tmp")
        || name_low.ends_with(".dmp")
        || name_low.ends_with(".bak")
        || (name_low.starts_with("unins") && (name_low.ends_with(".exe") || name_low.ends_with(".msg")))
        || name_low == "uninstall.log"
        || name_low == "install.log"
        || name_low == "setup.log"
}

fn dir_contains_only_remnants(dir: &Path) -> bool {
    let mut has_any = false;
    let mut visited = 0usize;
    for entry in WalkDir::new(dir)
        .max_depth(5)
        .follow_links(false)
        .into_iter()
        .flatten()
    {
        if !entry.file_type().is_file() {
            continue;
        }
        has_any = true;
        visited += 1;
        if visited > 1500 {
            return false;
        }
        let name = entry.file_name().to_string_lossy().to_lowercase();
        if !is_pure_remnant_filename(&name) {
            return false;
        }
    }
    has_any
}

/// Returns true if `dir` contains user data, configs, databases, keys, wallets, text files, or any
/// unknown non-remnant file. Folders returning `true` MUST be capped at `LeftoverConfidence::Low`!
pub fn dir_contains_user_data_or_unknown(dir: &Path) -> bool {
    let mut visited = 0usize;
    for entry in WalkDir::new(dir)
        .max_depth(5)
        .follow_links(false)
        .into_iter()
        .flatten()
    {
        if !entry.file_type().is_file() {
            continue;
        }
        visited += 1;
        if visited > 1500 {
            return true;
        }
        let name = entry.file_name().to_string_lossy().to_lowercase();
        if !is_pure_remnant_filename(&name) {
            return true;
        }
    }
    false
}

/// Strict Positive-Evidence Confidence Scoring:
/// - `High`: ONLY when positive orphan evidence exists OR the dir is strictly empty / pure remnant stub
///   AND contains NO user data or unknown files.
/// - Any folder containing `.dat`, `.db`, `.sqlite`, `.json`, `.sav`, `.cfg`, `.txt`, `.key`, `.pem`,
///   licenses, wallets, or unknown files is ALWAYS capped at `Low` (`selectable: false`).
pub fn score_leftover_confidence_with_evidence(
    last_modified: Option<SystemTime>,
    has_positive_orphan_evidence: bool,
    is_strictly_empty_or_stub: bool,
    contains_user_data_or_unknown: bool,
    is_ambiguous_generic: bool,
) -> LeftoverConfidence {
    if is_ambiguous_generic || contains_user_data_or_unknown {
        return LeftoverConfidence::Low;
    }
    if has_positive_orphan_evidence || is_strictly_empty_or_stub {
        return LeftoverConfidence::High;
    }
    let now = SystemTime::now();
    let age_days = last_modified
        .and_then(|m| now.duration_since(m).ok())
        .map(|d| d.as_secs() / 86400)
        .unwrap_or(0);
    if age_days >= 30 {
        LeftoverConfidence::Medium
    } else {
        LeftoverConfidence::Low
    }
}

pub fn score_leftover_confidence(
    last_modified: Option<SystemTime>,
    only_remnants: bool,
    is_ambiguous_generic: bool,
) -> LeftoverConfidence {
    score_leftover_confidence_with_evidence(
        last_modified,
        false,
        only_remnants,
        !only_remnants,
        is_ambiguous_generic,
    )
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

    for (dir_path, req_admin, _is_install_root) in dirs_to_check {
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
        // Check for active non-uninstaller executables across ALL roots (including %LOCALAPPDATA%
        // and %ProgramData% where Electron/Squirrel/portable apps install binaries!)
        if dir_has_active_app_executable(&dir_path) {
            continue;
        }

        let stats = scan_directory_safe(&dir_path, Some(5), 3);
        if stats.file_count == 0 && !req_admin {
            continue;
        }
        if stats.total_bytes == 0 && stats.file_count == 0 {
            continue;
        }

        let nested_mtime = compute_nested_mtime(&dir_path, 5);
        let only_remnants = dir_contains_only_remnants(&dir_path);
        let has_user_or_unknown = dir_contains_user_data_or_unknown(&dir_path);
        let has_pos_evidence = inventory.has_positive_orphan_evidence(&folder_name);
        let ambiguous = folder_name.len() <= 3;
        let confidence = score_leftover_confidence_with_evidence(
            nested_mtime,
            has_pos_evidence,
            only_remnants || stats.file_count == 0,
            has_user_or_unknown,
            ambiguous,
        );
        let mtime_iso = nested_mtime.map(system_time_to_rfc3339_z);

        let conf_label = match confidence {
            LeftoverConfidence::High => "High",
            LeftoverConfidence::Medium => "Medium",
            LeftoverConfidence::Low => "Low",
        };
        let detail = if has_user_or_unknown {
            format!(
                "Confidence: {conf_label} (unchecked by default — contains data/config files) | {} file(s)",
                stats.file_count
            )
        } else if has_pos_evidence {
            format!(
                "Confidence: {conf_label} (verified broken uninstall/shortcut trace) | {} file(s)",
                stats.file_count
            )
        } else {
            format!(
                "Confidence: {conf_label} | {} file(s) | Remnant/stub only, no active app match",
                stats.file_count
            )
        };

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

    candidates.sort_by_key(|a| std::cmp::Reverse(a.size_bytes));
    candidates.truncate(40);
    candidates
}

fn scan_orphaned_app_leftovers() -> Option<DiagnosticIssue> {
    let t = Instant::now();
    let appdata = std::env::var("APPDATA").unwrap_or_default();
    let local = std::env::var("LOCALAPPDATA").unwrap_or_default();
    let user_profile = std::env::var("USERPROFILE").unwrap_or_default();

    let mut roots: Vec<(PathBuf, bool)> = vec![(program_data_dir(), true)];
    // Scan Program Files / Program Files (x86) across ALL mounted fixed drives (not just C:!)
    for drv in list_fixed_drives() {
        let pf = PathBuf::from(&drv).join("Program Files");
        if pf.exists() && pf.is_dir() {
            roots.push((pf, true));
        }
        let pf86 = PathBuf::from(&drv).join("Program Files (x86)");
        if pf86.exists() && pf86.is_dir() {
            roots.push((pf86, true));
        }
    }
    if !appdata.is_empty() {
        roots.push((PathBuf::from(&appdata), false));
    }
    if !local.is_empty() {
        roots.push((PathBuf::from(&local), false));
    }
    if !user_profile.is_empty() {
        let locallow = PathBuf::from(&user_profile).join(r"AppData\LocalLow");
        if locallow.exists() && locallow.is_dir() {
            roots.push((locallow, false));
        }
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

fn classify_driver_extraction_folder(dir: &Path, nested_mtime: Option<SystemTime>) -> (LeftoverConfidence, String) {
    let mut has_installer_marker = false;
    let mut has_sdk_or_active_tool = false;
    if let Ok(rd) = std::fs::read_dir(dir) {
        for ent in rd.flatten().take(80) {
            let name = ent.file_name().to_string_lossy().to_lowercase();
            if matches!(
                name.as_str(),
                "setup.exe" | "displaydriver" | "display.driver" | "packages" | "drivers"
            ) || name.ends_with(".inf")
                || name.ends_with(".cab")
            {
                has_installer_marker = true;
            }
            if matches!(
                name.as_str(),
                "oneapi" | "cuda" | "rocm" | "include" | "lib" | "bin" | "logs" | "telemetry"
            ) {
                has_sdk_or_active_tool = true;
            }
        }
    }
    let age_days = nested_mtime
        .and_then(|m| SystemTime::now().duration_since(m).ok())
        .map(|d| d.as_secs() / 86400)
        .unwrap_or(0);

    if has_sdk_or_active_tool || age_days < 14 {
        (
            LeftoverConfidence::Low,
            "Contains active SDK/tool markers or modified recently — review in Explorer before removing.".to_string(),
        )
    } else if has_installer_marker && age_days >= 30 {
        (
            LeftoverConfidence::High,
            format!("Verified old driver installer extraction package ({age_days}d untouched)."),
        )
    } else {
        (
            LeftoverConfidence::Medium,
            format!("Driver extraction folder ({age_days}d untouched) — review contents before removing."),
        )
    }
}

fn scan_driver_extraction_leftovers() -> Option<DiagnosticIssue> {
    let t = Instant::now();
    let sys_drv = system_drive_root();
    let candidates = ["NVIDIA", "AMD", "Intel", "SWSetup", "Drivers"];
    let mut found: Vec<(String, u64, usize, Option<String>, LeftoverConfidence, String)> = Vec::new();
    for name in candidates {
        let p = PathBuf::from(&sys_drv).join(name);
        if !p.exists() || !p.is_dir() || is_reparse_point(&p) {
            continue;
        }
        let st = scan_directory_safe(&p, None, 5);
        if st.file_count == 0 && st.total_bytes == 0 {
            continue;
        }
        let nested_mtime = compute_nested_mtime(&p, 4);
        let (conf, note) = classify_driver_extraction_folder(&p, nested_mtime);
        let mtime = nested_mtime.map(system_time_to_rfc3339_z);
        found.push((
            p.to_string_lossy().to_string(),
            st.total_bytes,
            st.file_count,
            mtime,
            conf,
            note,
        ));
    }

    record_deleted_profile("driver_extraction_leftovers", t, found.len());
    if found.is_empty() {
        return None;
    }

    let total_bytes: u64 = found.iter().map(|(_, sz, _, _, _, _)| *sz).sum();
    let paths: Vec<String> = found.iter().map(|(p, _, _, _, _, _)| p.clone()).collect();
    let affected = found
        .iter()
        .enumerate()
        .map(|(i, (p, sz, cnt, mtime, conf, note))| AffectedItem {
            id: format!("drv_{i}"),
            label: Path::new(p)
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_else(|| p.clone()),
            path_or_key: p.clone(),
            detail: format!("{note} ({cnt} files)"),
            size_bytes: Some(*sz),
            selectable: *conf != LeftoverConfidence::Low,
            registry_target: None,
            confidence: Some(conf.clone()),
            last_modified: mtime.clone(),
            can_open_explorer: true,
            locking_processes: vec![],
            scheduled_reboot: false,
        })
        .collect();

    Some(DiagnosticIssue {
        id: "deleted_driver_extraction_leftovers".to_string(),
        category: IssueCategory::DeletedLeftovers,
        severity: Severity::Info,
        risk_level: RiskLevel::Moderate,
        requires_admin: true,
        auto_fixable: true,
        title_en: format!("Driver Installer Extraction Leftovers on {sys_drv} ({} folders)", paths.len()),
        title_fa: format!("پوشه‌های باقی‌مانده از استخراج نصاب درایورها در ریشه {sys_drv} ({} پوشه)", paths.len()),
        summary_en: format!("Extracted GPU/OEM driver setup folders (e.g., {sys_drv}NVIDIA, {sys_drv}AMD, {sys_drv}Intel, {sys_drv}SWSetup, {sys_drv}Drivers) remain on disk."),
        summary_fa: format!("پوشه‌های استخراج‌شده نصاب درایورها (مانند {sys_drv}NVIDIA، {sys_drv}AMD، {sys_drv}Intel) روی دیسک باقی مانده‌اند."),
        explanation_en: "Driver installers unpack temporary setup packages before installing into Windows DriverStore. Items containing active SDKs or recently modified files are marked Low confidence and unchecked by default.".to_string(),
        explanation_fa: "نصاب‌های درایور قبل از نصب فایل‌های موقت خود را استخراج می‌کنند. پوشه‌هایی که دارای SDK فعال یا تغییرات جدید هستند با اطمینان پایین و غیرانتخابی علامت‌گذاری می‌شوند.".to_string(),
        fix_preview_en: "Move selected driver extraction folders to the Windows Recycle Bin (Safe Trash).".to_string(),
        fix_preview_fa: "انتقال پوشه‌های استخراج درایور انتخاب‌شده به سطل بازیافت ویندوز.".to_string(),
        command_preview: Some("IFileOperation -> Move driver extraction folders to Recycle Bin".to_string()),
        reclaimable_bytes: total_bytes,
        item_count: paths.len(),
        affected_items: affected,
        fix_action: FixActionKind::MoveToRecycleBin { paths },
        status: "detected".to_string(),
        ignore_signature: None,
    })
}

/// Scans Electron updater pending installers (`%LOCALAPPDATA%\*-updater\pending\*.exe`) and old
/// superseded Squirrel packages (`%LOCALAPPDATA%\*\packages\*.nupkg`, preserving the newest `.nupkg` per app).
fn scan_updater_installer_leftovers() -> Option<DiagnosticIssue> {
    let t = Instant::now();
    let local = std::env::var("LOCALAPPDATA").unwrap_or_default();
    if local.is_empty() {
        return None;
    }
    let local_dir = PathBuf::from(&local);
    let Ok(rd) = std::fs::read_dir(&local_dir) else {
        return None;
    };

    let mut found: Vec<(String, String, u64, String)> = Vec::new();
    for ent in rd.flatten() {
        let p = ent.path();
        if !p.is_dir() || is_reparse_point(&p) {
            continue;
        }
        let fname = ent.file_name().to_string_lossy().to_string();
        let low = fname.to_lowercase();

        // 1. Electron updater pending installers (`*-updater\pending\*.exe`)
        if low.ends_with("-updater") {
            let pending = p.join("pending");
            if pending.exists() && pending.is_dir() && !is_reparse_point(&pending) {
                if let Ok(prd) = std::fs::read_dir(&pending) {
                    for pe in prd.flatten() {
                        let pp = pe.path();
                        let is_installer = pp
                            .extension()
                            .map(|e| e.eq_ignore_ascii_case("exe") || e.eq_ignore_ascii_case("msi"))
                            .unwrap_or(false);
                        if pp.is_file() && is_installer {
                            if let Ok(meta) = pe.metadata() {
                                if meta.len() >= 1024 * 1024 {
                                    found.push((
                                        pp.to_string_lossy().to_string(),
                                        format!("{fname} / {}", pe.file_name().to_string_lossy()),
                                        meta.len(),
                                        "Electron updater pending installer cache".to_string(),
                                    ));
                                }
                            }
                        }
                    }
                }
            }
        }

        // 2. Old Squirrel packages (`*\packages\*.nupkg`, always keeping newest `.nupkg`!)
        let pkgs_dir = p.join("packages");
        if pkgs_dir.exists() && pkgs_dir.is_dir() && !is_reparse_point(&pkgs_dir) {
            let mut nupkgs: Vec<(PathBuf, u64, SystemTime)> = Vec::new();
            if let Ok(prd) = std::fs::read_dir(&pkgs_dir) {
                for pe in prd.flatten() {
                    let pp = pe.path();
                    if pp.is_file()
                        && pp
                            .extension()
                            .map(|e| e.eq_ignore_ascii_case("nupkg"))
                            .unwrap_or(false)
                    {
                        if let Ok(meta) = pe.metadata() {
                            let mtime = meta.modified().unwrap_or(SystemTime::UNIX_EPOCH);
                            nupkgs.push((pp, meta.len(), mtime));
                        }
                    }
                }
            }
            if nupkgs.len() >= 2 {
                nupkgs.sort_by_key(|a| std::cmp::Reverse(a.2));
                // Keep newest (index 0), flag superseded older Squirrel packages
                for (old_p, sz, _) in nupkgs.into_iter().skip(1) {
                    found.push((
                        old_p.to_string_lossy().to_string(),
                        format!(
                            "{fname} / {}",
                            old_p
                                .file_name()
                                .map(|n| n.to_string_lossy().to_string())
                                .unwrap_or_default()
                        ),
                        sz,
                        "Superseded Squirrel update package (.nupkg)".to_string(),
                    ));
                }
            }
        }
    }

    record_deleted_profile("updater_installers", t, found.len());
    if found.is_empty() {
        return None;
    }

    found.sort_by_key(|a| std::cmp::Reverse(a.2));
    found.truncate(60);
    let total_bytes: u64 = found.iter().map(|a| a.2).sum();
    let paths: Vec<String> = found.iter().map(|a| a.0.clone()).collect();
    let affected: Vec<AffectedItem> = found
        .iter()
        .enumerate()
        .map(|(i, (p, lbl, sz, detail))| AffectedItem {
            id: format!("upd_{i}"),
            label: lbl.clone(),
            path_or_key: p.clone(),
            detail: detail.clone(),
            size_bytes: Some(*sz),
            selectable: true,
            registry_target: None,
            confidence: Some(LeftoverConfidence::High),
            last_modified: None,
            can_open_explorer: true,
            locking_processes: vec![],
            scheduled_reboot: false,
        })
        .collect();

    Some(DiagnosticIssue {
        id: "deleted_updater_installers".to_string(),
        category: IssueCategory::DeletedLeftovers,
        severity: Severity::Info,
        risk_level: RiskLevel::Safe,
        requires_admin: false,
        auto_fixable: true,
        title_en: format!("Leftover App Updater Installers & Old Squirrel Packages ({} files)", paths.len()),
        title_fa: format!("نصاب‌های باقی‌مانده آپدیتر برنامه‌ها و بسته‌های قدیمی Squirrel ({} فایل)", paths.len()),
        summary_en: "Electron auto-updaters and Squirrel apps leave large installer binaries behind in %LOCALAPPDATA% after updating.".to_string(),
        summary_fa: "آپدیترهای خودکار برنامه‌های Electron و Squirrel پس از بروزرسانی، فایل‌های نصاب حجیم را در %LOCALAPPDATA% جا می‌گذارند.".to_string(),
        explanation_en: "Newest Squirrel packages are preserved; only redundant pending installers and superseded `.nupkg` deltas are moved safely to the Recycle Bin.".to_string(),
        explanation_fa: "جدیدترین بسته هر برنامه حفظ می‌شود و تنها فایل‌های نصاب تکراری و نسخه‌های قدیمی به سطل بازیافت منتقل می‌شوند.".to_string(),
        fix_preview_en: "Move selected leftover updater installers to the Windows Recycle Bin.".to_string(),
        fix_preview_fa: "انتقال فایل‌های نصاب باقی‌مانده به سطل بازیافت ویندوز.".to_string(),
        command_preview: Some("IFileOperation -> Move updater installer leftovers to Recycle Bin".to_string()),
        reclaimable_bytes: total_bytes,
        item_count: paths.len(),
        affected_items: affected,
        fix_action: FixActionKind::MoveToRecycleBin { paths },
        status: "detected".to_string(),
        ignore_signature: None,
    })
}

/// Read-only safe detection of orphaned third-party Scheduled Tasks whose executable no longer exists
/// on a mounted fixed drive (advisory only — never auto-deletes Task Scheduler definitions).
fn scan_orphaned_scheduled_tasks() -> Option<DiagnosticIssue> {
    let t = Instant::now();
    let Ok(res) = run_silent_with_timeout("schtasks.exe", &["/Query", "/XML"], 4000) else {
        return None;
    };
    if !res.success {
        return None;
    }

    let mut orphaned: Vec<(String, String)> = Vec::new();
    let mut cursor = res.stdout.as_str();
    while let Some(start) = cursor.find("<Task ") {
        let after = &cursor[start..];
        let Some(end_rel) = after.find("</Task>") else {
            break;
        };
        let block = &after[..end_rel + 7];
        cursor = &after[end_rel + 7..];

        let extract = |tag: &str| -> Option<String> {
            let open = format!("<{tag}>");
            let close = format!("</{tag}>");
            let s = block.find(&open)? + open.len();
            let e = block[s..].find(&close)? + s;
            let v = block[s..e].trim();
            if v.is_empty() {
                None
            } else {
                Some(v.replace("&amp;", "&").replace("&quot;", "\""))
            }
        };

        let Some(uri) = extract("URI") else { continue };
        if uri.to_lowercase().starts_with(r"\microsoft\windows\") {
            continue;
        }
        let Some(cmd) = extract("Command") else { continue };
        if is_system_launcher(&cmd) {
            continue;
        }
        let Some(exe) = extract_executable_path(&cmd) else {
            continue;
        };
        if is_on_mounted_fixed_drive(&exe) && !Path::new(&exe).exists() {
            orphaned.push((uri, exe));
        }
    }

    record_deleted_profile("orphaned_scheduled_tasks", t, orphaned.len());
    if orphaned.is_empty() {
        return None;
    }

    orphaned.truncate(30);
    let items: Vec<AffectedItem> = orphaned
        .iter()
        .enumerate()
        .map(|(i, (uri, exe))| AffectedItem {
            id: format!("otask_{i}"),
            label: uri.clone(),
            path_or_key: uri.clone(),
            detail: format!("Missing executable: {exe}"),
            size_bytes: None,
            selectable: false,
            registry_target: None,
            confidence: Some(LeftoverConfidence::Medium),
            last_modified: None,
            can_open_explorer: false,
            locking_processes: vec![],
            scheduled_reboot: false,
        })
        .collect();

    Some(DiagnosticIssue {
        id: "deleted_orphaned_scheduled_tasks".to_string(),
        category: IssueCategory::DeletedLeftovers,
        severity: Severity::Info,
        risk_level: RiskLevel::Moderate,
        requires_admin: true,
        auto_fixable: false,
        title_en: format!("Orphaned Third-Party Scheduled Tasks ({} found — Read-Only)", items.len()),
        title_fa: format!("وظایف زمان‌بندی‌شده یتیم ({} مورد — فقط جهت بررسی)", items.len()),
        summary_en: "Scheduled tasks from removed third-party apps still point to deleted executables.".to_string(),
        summary_fa: "برخی تسک‌های Task Scheduler برنامه‌های حذف‌شده هنوز به فایل‌های پاک‌شده اشاره می‌کنند.".to_string(),
        explanation_en: "Listed read-only for safety. You can disable or review them in Startup Manager or Windows Task Scheduler (`taskschd.msc`).".to_string(),
        explanation_fa: "برای ایمنی فقط جهت مشاهده گزارش شده‌اند؛ می‌توانید از بخش Startup Manager یا Task Scheduler آن‌ها را غیرفعال کنید.".to_string(),
        fix_preview_en: "Review and disable in Startup Manager or Task Scheduler (`taskschd.msc`).".to_string(),
        fix_preview_fa: "در بخش Startup Manager یا Task Scheduler بررسی و غیرفعال کنید.".to_string(),
        command_preview: Some("taskschd.msc (read-only audit)".to_string()),
        reclaimable_bytes: 0,
        item_count: items.len(),
        affected_items: items,
        fix_action: FixActionKind::ManualGuidanceOnly,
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
        iss_updaters,
        iss_drivers,
        iss_orphaned,
        iss_tasks,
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
                let pd_dir = program_data_dir();
                let pub_dir = public_dir();
                let mut shortcut_roots = vec![
                    pub_dir.join("Desktop"),
                    pd_dir.join(r"Microsoft\Windows\Start Menu\Programs"),
                ];
                if !user_profile.is_empty() {
                    shortcut_roots.push(PathBuf::from(&user_profile).join("Desktop"));
                }
                if !appdata.is_empty() {
                    shortcut_roots.push(PathBuf::from(&appdata).join(r"Microsoft\Windows\Start Menu\Programs"));
                    // Also inspect broken Taskbar pinned shortcuts
                    shortcut_roots.push(
                        PathBuf::from(&appdata)
                            .join(r"Microsoft\Internet Explorer\Quick Launch\User Pinned\TaskBar"),
                    );
                }

                let broken_shortcuts = find_broken_shortcuts(&shortcut_roots, 4);
                let pd_low = pd_dir.to_string_lossy().to_lowercase();
                let pub_low = pub_dir.to_string_lossy().to_lowercase();
                let res = if !broken_shortcuts.is_empty() {
                    let needs_admin = broken_shortcuts.iter().any(|(p, _)| {
                        let l = p.to_lowercase();
                        l.starts_with(&pd_low) || l.starts_with(&pub_low)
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
                    let mut dead_recent = find_broken_shortcuts(&[recent_dir], 2);
                    // Keep affected_items and paths 1-to-1 matched (no hidden truncation mismatch!)
                    dead_recent.truncate(200);
                    if !dead_recent.is_empty() {
                        let paths: Vec<String> = dead_recent.iter().map(|(p, _)| p.clone()).collect();
                        let affected = dead_recent
                            .iter()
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
                let sys_drv = system_drive_root();
                let sys_letter = system_drive_letter();
                let upgrade_candidates = [
                    format!("{sys_drv}Windows.old"),
                    format!("{sys_drv}$WINDOWS.~BT"),
                    format!("{sys_drv}$WINDOWS.~WS"),
                ];
                let mut found_upgrade = Vec::new();
                let mut upgrade_bytes = 0u64;
                let mut upgrade_files = 0usize;
                for cand in &upgrade_candidates {
                    let p = Path::new(cand);
                    if p.exists() && p.is_dir() {
                        let st = scan_directory_safe(p, Some(4), 5);
                        upgrade_bytes = upgrade_bytes.saturating_add(st.total_bytes);
                        upgrade_files += st.file_count.max(1);
                        found_upgrade.push(AffectedItem {
                            id: format!("upg_{}", found_upgrade.len()),
                            label: cand.clone(),
                            path_or_key: cand.clone(),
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
                        summary_en: format!("Previous Windows installation folders can occupy multiple gigabytes on drive {sys_letter}:."),
                        summary_fa: format!("پوشه‌های نسخه قبلی ویندوز می‌توانند چندین گیگابایت از درایو {sys_letter} را اشغال کنند."),
                        explanation_en: "For maximum safety and proper NTFS permission handling, Windows Disk Cleanup (cleanmgr) is the recommended official tool to remove Previous Windows Installations.".to_string(),
                        explanation_fa: "برای حفظ ایمنی کامل و مدیریت صحیح مجوزهای سیستمی NTFS، استفاده از ابزار رسمی Disk Cleanup ویندوز (cleanmgr) امن‌ترین روش پاکسازی Windows.old است.".to_string(),
                        fix_preview_en: format!("Launch Windows Disk Cleanup (cleanmgr /d {sys_letter}) so you can safely select 'Previous Windows installation(s)'."),
                        fix_preview_fa: "باز کردن ابزار رسمی Disk Cleanup ویندوز برای حذف ایمن نسخه قبلی ویندوز.".to_string(),
                        command_preview: Some(format!("cleanmgr.exe /d {sys_letter}")),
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
                                selectable: true,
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

        let h_upd = std::thread::Builder::new()
            .name("del-updaters".to_string())
            .spawn_scoped(s, scan_updater_installer_leftovers)
            .ok();

        let h_drv = std::thread::Builder::new()
            .name("del-drivers".to_string())
            .spawn_scoped(s, scan_driver_extraction_leftovers)
            .ok();

        let h_orph = std::thread::Builder::new()
            .name("del-orphans".to_string())
            .spawn_scoped(s, scan_orphaned_app_leftovers)
            .ok();

        let h_tasks = std::thread::Builder::new()
            .name("del-tasks".to_string())
            .spawn_scoped(s, scan_orphaned_scheduled_tasks)
            .ok();

        (
            h_rb.and_then(|h| h.join().ok()).flatten(),
            h_sc.and_then(|h| h.join().ok()).flatten(),
            h_rec.and_then(|h| h.join().ok()).flatten(),
            h_upg.and_then(|h| h.join().ok()).flatten(),
            h_left.and_then(|h| h.join().ok()).flatten(),
            h_upd.and_then(|h| h.join().ok()).flatten(),
            h_drv.and_then(|h| h.join().ok()).flatten(),
            h_orph.and_then(|h| h.join().ok()).flatten(),
            h_tasks.and_then(|h| h.join().ok()).flatten(),
        )
    });

    [
        iss_rb,
        iss_shortcuts,
        iss_recent,
        iss_upgrade,
        iss_leftover,
        iss_updaters,
        iss_drivers,
        iss_orphaned,
        iss_tasks,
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
    let sys_letter = system_drive_letter().to_string();
    let ok = std::process::Command::new("cleanmgr.exe")
        .args(["/d", &sys_letter])
        .spawn()
        .is_ok();
    FixItemResult {
        issue_id: issue.id.clone(),
        title_en: issue.title_en.clone(),
        title_fa: issue.title_fa.clone(),
        success: ok,
        partial: false,
        message_en: if ok {
            format!("Launched Windows Disk Cleanup (cleanmgr) for Drive {sys_letter}:. Click 'Clean up system files' to safely remove Previous Windows Installations.")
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
    fix_move_to_recycle_bin_impl(issue, paths, selected_ids, true)
}

/// Resolves target paths for `MoveToRecycleBin`:
/// - When `selected_ids` is `None`: NEVER includes `Low`-confidence or `selectable == false` items.
/// - When `selected_ids` is `Some(ids)`: honors the user's explicit manual opt-in selection.
pub fn resolve_move_to_recycle_bin_targets(
    issue: &DiagnosticIssue,
    paths: &[String],
    selected_ids: Option<&[String]>,
) -> Vec<String> {
    match selected_ids {
        Some(ids) => {
            let set: HashSet<&str> = ids.iter().map(|s| s.as_str()).collect();
            issue
                .affected_items
                .iter()
                .filter(|item| set.contains(item.id.as_str()))
                .map(|item| item.path_or_key.clone())
                .collect()
        }
        None => {
            if !issue.affected_items.is_empty() {
                issue
                    .affected_items
                    .iter()
                    .filter(|item| {
                        item.selectable && item.confidence != Some(LeftoverConfidence::Low)
                    })
                    .map(|item| item.path_or_key.clone())
                    .collect()
            } else {
                paths.to_vec()
            }
        }
    }
}

fn fix_move_to_recycle_bin_impl(
    issue: &DiagnosticIssue,
    paths: &[String],
    selected_ids: Option<&[String]>,
    persist_global_logs: bool,
) -> FixItemResult {
    let explicit_opt_in = selected_ids.is_some();
    let selected_paths = resolve_move_to_recycle_bin_targets(issue, paths, selected_ids);

    if selected_paths.is_empty() {
        return FixItemResult {
            issue_id: issue.id.clone(),
            title_en: issue.title_en.clone(),
            title_fa: issue.title_fa.clone(),
            success: true,
            partial: false,
            message_en: "No safe/selected items were eligible for Recycle Bin move (Low-confidence items require explicit opt-in).".to_string(),
            message_fa: "مورد انتخابی واجد شرایطی برای انتقال به سطل بازیافت وجود نداشت (موارد با اطمینان پایین نیازمند انتخاب دستی هستند).".to_string(),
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
    let mut trashed_records: Vec<TrashedItemRecord> = Vec::new();

    for p in selected_paths {
        let path = Path::new(&p);
        // Route through full Delete-Time TOCTOU Safety Gate (system roots, reparse ancestry, ignore list, locks).
        // When user explicitly checked specific items (`Some(ids)`), allow user-selected paths while
        // keeping ALL system/profile/reparse/ignore/lock protections active.
        if let DeleteGateDecision::Block { reason_en, .. } =
            verify_before_delete(path, explicit_opt_in, true)
        {
            skipped += 1;
            errs.push(format!("{p}: {reason_en}"));
            continue;
        }
        let is_dir = path.is_dir();
        let sz = if path.is_file() {
            std::fs::metadata(path).map(|m| m.len()).unwrap_or(0)
        } else {
            scan_directory_safe(path, None, 0).total_bytes
        };
        let label = path
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| p.clone());
        let trash_res = if explicit_opt_in {
            move_user_selected_to_recycle_bin(path)
        } else {
            move_to_recycle_bin(path)
        };
        match trash_res {
            Ok(()) => {
                moved += 1;
                freed = freed.saturating_add(sz);
                trashed_records.push(TrashedItemRecord {
                    id: Uuid::new_v4().to_string(),
                    original_path: p.clone(),
                    label,
                    size_bytes: sz,
                    is_dir,
                    trashed_at: Utc::now().to_rfc3339(),
                    restored: false,
                });
                if persist_global_logs {
                    crate::index::store::invalidate_path_in_index(&p);
                }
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

    if persist_global_logs && !trashed_records.is_empty() {
        append_ledger_batch(CleanupBatchRecord {
            batch_id: Uuid::new_v4().to_string(),
            timestamp: Utc::now().to_rfc3339(),
            category: "deleted_leftovers".to_string(),
            total_bytes: freed,
            items: trashed_records,
            restored_count: 0,
        });
        record_yearly_recap("deleted_leftovers", freed, moved);
    }

    let ok = moved > 0 || skipped == 0;
    let partial = moved > 0 && skipped > 0;
    let first_err = errs.first().cloned().unwrap_or_default();

    FixItemResult {
        issue_id: issue.id.clone(),
        title_en: issue.title_en.clone(),
        title_fa: issue.title_fa.clone(),
        success: ok,
        partial,
        message_en: if errs.is_empty() {
            format!("Safely moved {moved} item(s) to the Windows Recycle Bin (recoverable via Put Back).")
        } else {
            format!(
                "Moved {moved} item(s) to Recycle Bin, skipped {skipped} ({})",
                errs.join("; ")
            )
        },
        message_fa: if errs.is_empty() {
            format!("تعداد {moved} مورد با موفقیت به سطل بازیافت ویندوز منتقل شد (قابل بازگردانی با Put Back).")
        } else {
            format!(
                "تعداد {moved} مورد به سطل بازیافت منتقل شد و {skipped} مورد رد شد ({first_err}).",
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
        let recent = now - Duration::from_secs(2 * 86400);

        // User data / unknown files MUST ALWAYS be capped at Low even when old
        assert_eq!(
            score_leftover_confidence_with_evidence(Some(old), true, false, true, false),
            LeftoverConfidence::Low
        );
        // Pure remnant / positive orphan evidence with zero user data => High
        assert_eq!(
            score_leftover_confidence_with_evidence(Some(recent), false, true, false, false),
            LeftoverConfidence::High
        );
        assert_eq!(
            score_leftover_confidence_with_evidence(Some(recent), true, false, false, false),
            LeftoverConfidence::High
        );
        // Old without positive orphan evidence and without remnant-only stub => Medium (not High!)
        assert_eq!(
            score_leftover_confidence_with_evidence(Some(old), false, false, false, false),
            LeftoverConfidence::Medium
        );
        // Ambiguous short name => always Low
        assert_eq!(
            score_leftover_confidence_with_evidence(Some(old), true, true, false, true),
            LeftoverConfidence::Low
        );
    }

    #[test]
    fn test_inventory_protects_os_folders_and_cli_tools_and_caps_user_data_to_low() {
        let tmp = TestTempDir::new("winmedic_inv_guard");
        let root = tmp.0.clone();

        // OS subsystem folders MUST be protected unconditionally
        for os_dir in ["USOShared", "USOPrivate", "CrossDevice", "ShellIcons"] {
            let d = root.join(os_dir);
            fs::create_dir_all(&d).unwrap();
            fs::write(d.join("state.log"), b"windows update state").unwrap();
        }

        // Active CLI tools / apps registered via inventory MUST be protected
        for tool_dir in ["ollama app.exe", "gcloud", "uv"] {
            let d = root.join(tool_dir);
            fs::create_dir_all(&d).unwrap();
            fs::write(d.join("cache.log"), b"active tool").unwrap();
        }

        // Unmatched folder containing `.dat` or `.txt` user data MUST be capped at Low (selectable=false)!
        let user_data_dir = root.join("UnknownNotesApp");
        fs::create_dir_all(&user_data_dir).unwrap();
        fs::write(user_data_dir.join("notes.txt"), b"important user text").unwrap();
        fs::write(user_data_dir.join("wallet.dat"), b"secret bytes").unwrap();

        // Pure remnant folder with only uninstall.log -> High confidence
        let pure_remnant = root.join("OldRemovedStub");
        fs::create_dir_all(&pure_remnant).unwrap();
        fs::write(pure_remnant.join("uninstall.log"), b"done").unwrap();

        let mut inv = ActiveSoftwareInventory::default();
        inv.add_name("Ollama");
        inv.add_name("Google Cloud SDK");
        inv.add_name("uv");

        let cands = scan_orphaned_candidates_in_roots(&[(root, false)], &inv);
        assert!(!cands.iter().any(|c| c.label == "USOShared"));
        assert!(!cands.iter().any(|c| c.label == "USOPrivate"));
        assert!(!cands.iter().any(|c| c.label == "CrossDevice"));
        assert!(!cands.iter().any(|c| c.label == "ShellIcons"));
        assert!(!cands.iter().any(|c| c.label == "ollama app.exe"));
        assert!(!cands.iter().any(|c| c.label == "gcloud"));
        assert!(!cands.iter().any(|c| c.label == "uv"));

        let notes_cand = cands
            .iter()
            .find(|c| c.label == "UnknownNotesApp")
            .expect("UnknownNotesApp should appear as Low confidence");
        assert_eq!(notes_cand.confidence, LeftoverConfidence::Low);

        let stub_cand = cands
            .iter()
            .find(|c| c.label == "OldRemovedStub")
            .expect("OldRemovedStub should appear as High confidence");
        assert_eq!(stub_cand.confidence, LeftoverConfidence::High);
    }

    #[test]
    fn test_fix_move_to_recycle_bin_none_never_touches_low_confidence_items() {
        let tmp = TestTempDir::new("winmedic_low_guard");
        let low_dir = tmp.0.join("PreciousLowConf");
        fs::create_dir_all(&low_dir).unwrap();
        fs::write(low_dir.join("data.txt"), b"keep me").unwrap();
        let low_str = low_dir.to_string_lossy().to_string();

        let issue = DiagnosticIssue {
            id: "deleted_orphaned_app_leftovers".to_string(),
            category: IssueCategory::DeletedLeftovers,
            severity: Severity::Info,
            risk_level: RiskLevel::Moderate,
            requires_admin: false,
            auto_fixable: true,
            title_en: "Orphans".to_string(),
            title_fa: "باقی‌مانده".to_string(),
            summary_en: String::new(),
            summary_fa: String::new(),
            explanation_en: String::new(),
            explanation_fa: String::new(),
            fix_preview_en: String::new(),
            fix_preview_fa: String::new(),
            command_preview: None,
            reclaimable_bytes: 7,
            item_count: 1,
            affected_items: vec![AffectedItem {
                id: "orphan_0".to_string(),
                label: "PreciousLowConf".to_string(),
                path_or_key: low_str.clone(),
                detail: String::new(),
                size_bytes: Some(7),
                selectable: false,
                registry_target: None,
                confidence: Some(LeftoverConfidence::Low),
                last_modified: None,
                can_open_explorer: true,
                locking_processes: vec![],
                scheduled_reboot: false,
            }],
            fix_action: FixActionKind::MoveToRecycleBin {
                paths: vec![low_str.clone()],
            },
            status: "detected".to_string(),
            ignore_signature: None,
        };

        let res = fix_move_to_recycle_bin_impl(&issue, std::slice::from_ref(&low_str), None, false);
        assert_eq!(res.items_fixed, 0);
        assert!(low_dir.exists(), "Low-confidence item MUST survive when selected_ids is None");

        // Explicit manual opt-in (`Some(["orphan_0"])`) MUST resolve the target and pass Delete Gate
        let opt_in = resolve_move_to_recycle_bin_targets(
            &issue,
            std::slice::from_ref(&low_str),
            Some(&["orphan_0".to_string()]),
        );
        assert_eq!(opt_in, vec![low_str]);
        assert!(matches!(
            verify_before_delete(&low_dir, true, true),
            DeleteGateDecision::Allow
        ));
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
