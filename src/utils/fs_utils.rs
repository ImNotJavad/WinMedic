use crate::models::SkippedItemRecord;
use crate::utils::debug_log::DebugHub;
use crate::utils::elevation::is_elevated;
use chrono::Utc;
use std::ffi::OsStr;
use std::fs;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use walkdir::WalkDir;
use windows::core::{PCWSTR, PWSTR};
use windows::Win32::Foundation::{ERROR_MORE_DATA, ERROR_SUCCESS};
use windows::Win32::Storage::FileSystem::{
    FindClose, FindFirstFileW, GetDiskFreeSpaceExW, GetDriveTypeW, GetFileAttributesW, MoveFileExW,
    FILE_ATTRIBUTE_REPARSE_POINT, INVALID_FILE_ATTRIBUTES, MOVEFILE_DELAY_UNTIL_REBOOT,
    WIN32_FIND_DATAW,
};
use windows::Win32::System::Com::{
    CoCreateInstance, CoInitializeEx, CoUninitialize, CLSCTX_ALL, COINIT_APARTMENTTHREADED,
};
use windows::Win32::System::Environment::ExpandEnvironmentStringsW;
use windows::Win32::System::RestartManager::{
    RmEndSession, RmGetList, RmRegisterResources, RmStartSession, CCH_RM_SESSION_KEY,
    RM_PROCESS_INFO,
};
use windows::Win32::UI::Shell::{
    FileOperation, IFileOperation, IShellItem, SHCreateItemFromParsingName, FILEOPERATION_FLAGS,
    FOFX_RECYCLEONDELETE, FOF_ALLOWUNDO, FOF_NOCONFIRMATION, FOF_NOERRORUI, FOF_SILENT,
};

const DRIVE_FIXED: u32 = 3;

fn to_wide(s: &OsStr) -> Vec<u16> {
    s.encode_wide().chain(std::iter::once(0)).collect()
}

/// Strips Windows extended-length path prefixes (`\\?\` or `\\?\UNC\`) before Shell/Explorer APIs.
pub fn strip_extended_path_prefix(path: &Path) -> PathBuf {
    let s = path.to_string_lossy();
    if let Some(rest) = s.strip_prefix(r"\\?\UNC\") {
        PathBuf::from(format!(r"\\{rest}"))
    } else if let Some(rest) = s.strip_prefix(r"\\?\") {
        PathBuf::from(rest)
    } else {
        path.to_path_buf()
    }
}

fn lexical_normalize(path: &Path) -> PathBuf {
    use std::path::Component;
    let mut prefix: Option<std::ffi::OsString> = None;
    let mut has_root = false;
    let mut parts: Vec<std::ffi::OsString> = Vec::new();

    for comp in path.components() {
        match comp {
            Component::Prefix(p) => {
                prefix = Some(p.as_os_str().to_os_string());
            }
            Component::RootDir => {
                has_root = true;
            }
            Component::CurDir => {}
            Component::ParentDir => {
                if let Some(last) = parts.last() {
                    if last != ".." {
                        parts.pop();
                    } else if !has_root {
                        parts.push(std::ffi::OsString::from(".."));
                    }
                } else if !has_root {
                    parts.push(std::ffi::OsString::from(".."));
                }
            }
            Component::Normal(seg) => {
                parts.push(seg.to_os_string());
            }
        }
    }

    let mut out = PathBuf::new();
    if let Some(p) = prefix {
        out.push(p);
    }
    if has_root {
        out.push(std::path::MAIN_SEPARATOR_STR);
    }
    for part in parts {
        out.push(part);
    }
    out
}

fn normalize_for_prefix_check(path: &Path) -> PathBuf {
    let clean = lexical_normalize(&strip_extended_path_prefix(path));
    if let Ok(canon) = fs::canonicalize(&clean) {
        return strip_extended_path_prefix(&canon);
    }
    // Walk up ancestors to canonicalize the deepest existing directory prefix.
    // Resolves Windows 8.3 short paths (e.g. `C:\Users\RUNNER~1\...` -> `C:\Users\runneradmin\...`)
    // even when multiple nested leaf segments do not exist on disk yet.
    let mut tail_parts: Vec<std::ffi::OsString> = Vec::new();
    let mut cur: &Path = &clean;
    while let Some(parent) = cur.parent() {
        if let Some(name) = cur.file_name() {
            tail_parts.push(name.to_os_string());
        }
        if let Ok(canon_parent) = fs::canonicalize(parent) {
            let mut resolved = strip_extended_path_prefix(&canon_parent);
            for part in tail_parts.into_iter().rev() {
                resolved.push(part);
            }
            return lexical_normalize(&resolved);
        }
        cur = parent;
    }
    clean
}

fn path_starts_with_ci(candidate: &Path, root: &Path) -> bool {
    let c_norm = normalize_for_prefix_check(candidate)
        .to_string_lossy()
        .replace('/', "\\")
        .trim_end_matches('\\')
        .to_lowercase();
    let r_norm = normalize_for_prefix_check(root)
        .to_string_lossy()
        .replace('/', "\\")
        .trim_end_matches('\\')
        .to_lowercase();
    if c_norm.is_empty() || r_norm.is_empty() {
        return false;
    }
    c_norm == r_norm || c_norm.starts_with(&format!("{r_norm}\\"))
}

/// Expands Windows environment variables like `%SystemRoot%` or `%LOCALAPPDATA%`.
pub fn expand_env_vars(input: &str) -> String {
    if !input.contains('%') {
        return input.to_string();
    }
    let wide = to_wide(OsStr::new(input));
    let mut buf = vec![0u16; 32768];
    let len = unsafe { ExpandEnvironmentStringsW(PCWSTR(wide.as_ptr()), Some(&mut buf)) };
    if len == 0 || (len as usize) > buf.len() {
        return input.to_string();
    }
    String::from_utf16_lossy(&buf[..(len as usize - 1)])
}

/// Returns true ONLY if the path begins with a local fixed drive letter (e.g., `C:\`) that is mounted.
/// Prevents false-positive flags on disconnected USB drives, optical drives, or offline network shares.
pub fn is_on_mounted_fixed_drive(path_str: &str) -> bool {
    let bytes = path_str.as_bytes();
    if bytes.len() < 3 || bytes[1] != b':' || (bytes[2] != b'\\' && bytes[2] != b'/') {
        return false;
    }
    if !bytes[0].is_ascii_alphabetic() {
        return false;
    }
    let drive_root = format!("{}:\\", (bytes[0] as char).to_ascii_uppercase());
    let wide = to_wide(OsStr::new(&drive_root));
    let drive_type = unsafe { GetDriveTypeW(PCWSTR(wide.as_ptr())) };
    drive_type == DRIVE_FIXED && Path::new(&drive_root).exists()
}

pub const IO_REPARSE_TAG_MOUNT_POINT: u32 = 0xA000_0003;
pub const IO_REPARSE_TAG_SYMLINK: u32 = 0xA000_000C;
pub const IO_REPARSE_TAG_LX_SYMLINK: u32 = 0xA000_001D;
pub const IO_REPARSE_TAG_CLOUD: u32 = 0x9000_001A;
pub const IO_REPARSE_TAG_ONEDRIVE: u32 = 0x8000_0021;

/// Returns true if a Win32 reparse tag belongs to Windows Cloud Files / OneDrive Files On-Demand
/// (`IO_REPARSE_TAG_CLOUD*` or `IO_REPARSE_TAG_ONEDRIVE`), which are NOT symlink/junction redirections.
pub fn is_cloud_reparse_tag(tag: u32) -> bool {
    (tag & !0x0000_F000) == IO_REPARSE_TAG_CLOUD || tag == IO_REPARSE_TAG_ONEDRIVE
}

/// Returns true if a Win32 reparse tag represents an unsafe redirection (symlink, NTFS directory
/// junction, mount point, or unknown non-cloud reparse tag).
pub fn is_unsafe_reparse_tag(tag: u32) -> bool {
    !is_cloud_reparse_tag(tag)
}

/// Queries the Win32 reparse tag (`WIN32_FIND_DATAW.dwReserved0`) if `path` has `FILE_ATTRIBUTE_REPARSE_POINT`.
pub fn query_reparse_tag(path: &Path) -> Option<u32> {
    let raw = strip_extended_path_prefix(path);
    let raw_str = raw.to_string_lossy();
    let trimmed = if raw_str.len() > 3 {
        raw_str.trim_end_matches(['\\', '/'])
    } else {
        raw_str.as_ref()
    };
    let wide = to_wide(OsStr::new(trimmed));
    let attrs = unsafe { GetFileAttributesW(PCWSTR(wide.as_ptr())) };
    if attrs == INVALID_FILE_ATTRIBUTES || (attrs & FILE_ATTRIBUTE_REPARSE_POINT.0) == 0 {
        return None;
    }
    let mut find_data = WIN32_FIND_DATAW::default();
    let handle = unsafe { FindFirstFileW(PCWSTR(wide.as_ptr()), &mut find_data) }.ok()?;
    let tag = find_data.dwReserved0;
    unsafe {
        let _ = FindClose(handle);
    }
    Some(tag)
}

/// Checks if a path is an unsafe symlink / directory junction / mount point reparse point.
/// Distinguishes OneDrive / Windows Cloud Files (`IO_REPARSE_TAG_CLOUD*`) so OneDrive-redirected
/// Desktop/Documents/Pictures folders are NOT falsely treated as unsafe symlinks.
pub fn is_reparse_point(path: &Path) -> bool {
    let raw = strip_extended_path_prefix(path);
    let raw_str = raw.to_string_lossy();
    let trimmed = if raw_str.len() > 3 {
        raw_str.trim_end_matches(['\\', '/'])
    } else {
        raw_str.as_ref()
    };
    let wide = to_wide(OsStr::new(trimmed));
    let attrs = unsafe { GetFileAttributesW(PCWSTR(wide.as_ptr())) };
    if attrs == INVALID_FILE_ATTRIBUTES {
        return false;
    }
    if (attrs & FILE_ATTRIBUTE_REPARSE_POINT.0) == 0 {
        return false;
    }
    let mut find_data = WIN32_FIND_DATAW::default();
    match unsafe { FindFirstFileW(PCWSTR(wide.as_ptr()), &mut find_data) } {
        Ok(handle) => {
            let tag = find_data.dwReserved0;
            unsafe {
                let _ = FindClose(handle);
            }
            is_unsafe_reparse_tag(tag)
        }
        // Fail-safe: if FILE_ATTRIBUTE_REPARSE_POINT is set but tag cannot be inspected, treat as unsafe
        Err(_) => true,
    }
}

/// Returns `(total_bytes, free_bytes)` for a given drive root like `"C:\\"`.
pub fn get_drive_space(drive_root: &str) -> (u64, u64) {
    let wide = to_wide(OsStr::new(drive_root));
    let mut free_for_caller: u64 = 0;
    let mut total_bytes: u64 = 0;
    let mut total_free: u64 = 0;
    let ok = unsafe {
        GetDiskFreeSpaceExW(
            PCWSTR(wide.as_ptr()),
            Some(&mut free_for_caller),
            Some(&mut total_bytes),
            Some(&mut total_free),
        )
    };
    if ok.is_ok() {
        (total_bytes, total_free)
    } else {
        (0, 0)
    }
}

/// Strips ONLY a trailing Windows DisplayIcon index like `,0` or `,-101` while preserving commas
/// inside legitimate folder or file names (e.g. `C:\Program Files\Acme, Inc\app.exe`).
fn strip_trailing_icon_index(s: &str) -> &str {
    let trimmed = s.trim();
    if let Some((before, after)) = trimmed.rsplit_once(',') {
        let idx_part = after.trim();
        let digits = idx_part.strip_prefix('-').unwrap_or(idx_part);
        if !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()) {
            return before.trim();
        }
    }
    trimmed
}

/// Safely extracts an executable or file path from a Windows command line string
/// (such as `UninstallString`, `Run` entry, or `DisplayIcon`).
pub fn extract_executable_path(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }

    let expanded = expand_env_vars(trimmed);
    let expanded = expanded.trim();

    // Quoted path: "C:\Program Files\Acme, Inc\bar.exe" --arg
    if let Some(rest) = expanded.strip_prefix('"') {
        if let Some(end_quote) = rest.find('"') {
            let candidate = rest[..end_quote].trim();
            return normalize_icon_suffix(candidate);
        }
    }

    // Strip only trailing DisplayIcon index `,0` / `,-1` (preserves commas inside folder names)
    let without_icon = strip_trailing_icon_index(expanded);

    // If the entire string exists as a file/dir, return it right away
    if Path::new(without_icon).exists() {
        return Some(without_icon.to_string());
    }

    // Search for known executable/binary extensions on original UTF-8 bytes (immune to Unicode
    // case-length mismatches like Turkish 'İ') and require a true delimiter boundary after the extension
    // so folder names like `my.company\app.exe` or `my.com\app.exe` never falsely truncate at `.com`.
    let bytes = without_icon.as_bytes();
    let exts = [".exe", ".bat", ".cmd", ".vbs", ".msc", ".dll", ".ico", ".msi", ".com"];
    for ext in exts {
        let ext_bytes = ext.as_bytes();
        let ext_len = ext_bytes.len();
        if bytes.len() < ext_len {
            continue;
        }
        let mut idx = 0usize;
        while idx + ext_len <= bytes.len() {
            let end = idx + ext_len;
            if without_icon.is_char_boundary(idx)
                && without_icon.is_char_boundary(end)
                && bytes[idx..end].eq_ignore_ascii_case(ext_bytes)
            {
                let after_ok = if end == bytes.len() {
                    true
                } else {
                    let next = bytes[end];
                    next.is_ascii_whitespace()
                        || next == b'"'
                        || (next == b',' && {
                            let rest_after = without_icon[end + 1..].trim();
                            let digits = rest_after.strip_prefix('-').unwrap_or(rest_after);
                            !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit())
                        })
                };
                if after_ok {
                    let candidate = without_icon[..end].trim();
                    if candidate.len() >= 4 {
                        return Some(candidate.to_string());
                    }
                }
            }
            idx += 1;
        }
    }

    // Fallback: first whitespace token if it looks like a drive path
    let first_token = without_icon.split_whitespace().next()?;
    if first_token.len() >= 3
        && first_token.as_bytes()[0].is_ascii_alphabetic()
        && first_token.as_bytes()[1] == b':'
    {
        return Some(first_token.to_string());
    }

    None
}

fn normalize_icon_suffix(candidate: &str) -> Option<String> {
    let cleaned = strip_trailing_icon_index(candidate);
    if cleaned.is_empty() {
        None
    } else {
        Some(cleaned.to_string())
    }
}

/// Checks whether a command/path refers to a built-in Windows launcher (msiexec, rundll32, cmd, powershell, etc.)
/// which should NOT be falsely flagged as an orphaned file just because args exist.
pub fn is_system_launcher(path_or_cmd: &str) -> bool {
    let trimmed = path_or_cmd.trim();
    if trimmed.is_empty() {
        return false;
    }
    let first_token = if let Some(rest) = trimmed.strip_prefix('"') {
        rest.split('"').next().unwrap_or(trimmed)
    } else {
        trimmed.split_whitespace().next().unwrap_or(trimmed)
    };
    let exe_name = first_token
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or(first_token)
        .to_lowercase();
    let exe_stem = exe_name.strip_suffix(".exe").unwrap_or(exe_name.as_str());
    // Read-only registry/shortcut launcher name check (never invokes any shell).
    if matches!(
        exe_stem,
        "msiexec"
            | "rundll32"
            | "cmd"
            | "powershell"
            | "pwsh"
            | "wscript"
            | "cscript"
            | "regsvr32"
            | "explorer"
            | "svchost"
            | "mshta"
            | "schtasks"
            | "control"
    ) {
        return true;
    }
    let lower = trimmed.to_lowercase();
    let launchers = [
        "msiexec",
        "rundll32",
        "cmd.exe",
        "powershell",
        "pwsh",
        "wscript",
        "cscript",
        "regsvr32",
        "explorer.exe",
        "svchost.exe",
        "mshta",
        "schtasks",
        "control.exe",
    ];
    launchers.iter().any(|l| lower.contains(l))
}

#[derive(Debug, Default, Clone)]
pub struct DirScanStats {
    pub total_bytes: u64,
    pub file_count: usize,
    pub sample_files: Vec<(String, u64)>,
}

/// Safely scans a directory without following symlinks/junctions and collects size, count, and top sample items.
pub fn scan_directory_safe(dir: &Path, max_depth: Option<usize>, max_samples: usize) -> DirScanStats {
    let mut stats = DirScanStats::default();
    if !dir.exists() || is_reparse_point(dir) {
        return stats;
    }

    let mut walker = WalkDir::new(dir).follow_links(false);
    if let Some(d) = max_depth {
        walker = walker.max_depth(d);
    }

    let mut it = walker.into_iter();
    while let Some(entry_res) = it.next() {
        let Ok(entry) = entry_res else {
            continue;
        };
        let path = entry.path();
        if entry.depth() > 0 && entry.file_type().is_dir() && is_reparse_point(path) {
            it.skip_current_dir();
            continue;
        }
        if entry.file_type().is_file() {
            if let Ok(meta) = entry.metadata() {
                let sz = meta.len();
                stats.total_bytes = stats.total_bytes.saturating_add(sz);
                stats.file_count += 1;
                if stats.sample_files.len() < max_samples {
                    stats
                        .sample_files
                        .push((path.to_string_lossy().to_string(), sz));
                }
            }
        }
    }

    // Keep largest files in sample preview
    stats.sample_files.sort_by_key(|a| std::cmp::Reverse(a.1));
    stats
}

fn is_personal_user_folder(trimmed_lower: &str, base_lower: &str) -> bool {
    if base_lower.is_empty() {
        return false;
    }
    for folder in ["documents", "pictures", "videos", "music", "desktop"] {
        let exact = format!("{base_lower}\\{folder}");
        if trimmed_lower == exact || trimmed_lower.starts_with(&format!("{exact}\\")) {
            return true;
        }
    }
    false
}

/// Strict safety check to prevent deleting system-critical roots, user profiles, Desktop, or user documents.
pub fn is_safe_cleanup_path(path: &Path) -> bool {
    let stripped = strip_extended_path_prefix(path);
    if stripped
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return false;
    }

    let norm = lexical_normalize(&stripped)
        .to_string_lossy()
        .to_lowercase()
        .replace('/', "\\");
    let trimmed = norm.trim_end_matches('\\');
    if trimmed.is_empty() || (trimmed.len() == 2 && trimmed.as_bytes()[1] == b':') {
        return false;
    }

    if crate::safety::guard::is_system_protected_path(&stripped) {
        return false;
    }

    let sys_drive = std::env::var("SystemDrive")
        .unwrap_or_else(|_| "C:".to_string())
        .trim()
        .trim_end_matches('\\')
        .to_lowercase();
    let after_drive = if trimmed.len() >= 3
        && trimmed.as_bytes()[1] == b':'
        && trimmed.as_bytes()[2] == b'\\'
    {
        &trimmed[2..]
    } else {
        ""
    };

    // Guard drive:\users\<name> roots, Public/Default profiles, and user personal folders
    if let Some(rest) = after_drive.strip_prefix("\\users\\") {
        if !rest.is_empty() && !rest.contains('\\') {
            return false;
        }
        if (rest.starts_with("public\\") || rest.starts_with("default\\") || rest == "public" || rest == "default" || rest == "all users")
            && !trimmed.ends_with(".lnk")
        {
            return false;
        }
        if let Some((_, sub_after_user)) = rest.split_once('\\') {
            for personal in ["documents", "pictures", "videos", "music", "desktop"] {
                if sub_after_user == personal
                    || sub_after_user.starts_with(&format!("{personal}\\"))
                {
                    return trimmed.ends_with(".lnk");
                }
            }
        }
    }

    // Guard active %USERPROFILE% and OneDrive personal folders (even if redirected off C:\Users)
    if let Ok(up) = std::env::var("USERPROFILE") {
        let up_clean = lexical_normalize(&strip_extended_path_prefix(Path::new(up.trim())))
            .to_string_lossy()
            .to_lowercase()
            .replace('/', "\\");
        let up_trimmed = up_clean.trim_end_matches('\\');
        if !up_trimmed.is_empty() {
            if trimmed == up_trimmed {
                return false;
            }
            if is_personal_user_folder(trimmed, up_trimmed) {
                return trimmed.ends_with(".lnk");
            }
        }
    }
    for env_key in ["OneDrive", "OneDriveConsumer", "OneDriveCommercial"] {
        if let Ok(od) = std::env::var(env_key) {
            let od_clean = lexical_normalize(&strip_extended_path_prefix(Path::new(od.trim())))
                .to_string_lossy()
                .to_lowercase()
                .replace('/', "\\");
            let od_trimmed = od_clean.trim_end_matches('\\');
            if is_personal_user_folder(trimmed, od_trimmed) {
                return trimmed.ends_with(".lnk");
            }
        }
    }

    // Guard %SystemDrive% system directories (in case SystemDrive != C:)
    !(trimmed.starts_with(&sys_drive)
        && matches!(
            after_drive,
            "\\windows" | "\\program files" | "\\program files (x86)" | "\\programdata" | "\\users"
        ))
}

/// Returns true if `path` is a Windows/User Temp root directory itself (`%TEMP%`, `%TMP%`,
/// `%LOCALAPPDATA%\Temp`, `%SystemRoot%\Temp`, `C:\Windows\Temp`, `std::env::temp_dir()`).
/// Temp root folders must NEVER be deleted or moved to Recycle Bin themselves — only their contents!
pub fn is_temp_root_dir(path: &Path) -> bool {
    let cand = normalize_for_prefix_check(path)
        .to_string_lossy()
        .replace('/', "\\")
        .trim_end_matches('\\')
        .to_lowercase();
    if cand.is_empty() {
        return false;
    }
    let mut roots = vec![PathBuf::from(r"C:\Windows\Temp"), std::env::temp_dir()];
    if let Ok(sys_root) = std::env::var("SystemRoot") {
        if !sys_root.trim().is_empty() {
            roots.push(PathBuf::from(sys_root).join("Temp"));
        }
    }
    for key in ["TEMP", "TMP"] {
        if let Ok(t) = std::env::var(key) {
            if !t.trim().is_empty() {
                roots.push(PathBuf::from(t));
            }
        }
    }
    if let Ok(local) = std::env::var("LOCALAPPDATA") {
        if !local.trim().is_empty() {
            roots.push(PathBuf::from(local).join("Temp"));
        }
    }
    roots.iter().any(|r| {
        let rn = normalize_for_prefix_check(r)
            .to_string_lossy()
            .replace('/', "\\")
            .trim_end_matches('\\')
            .to_lowercase();
        !rn.is_empty() && cand == rn
    })
}

/// Canonical prefix validation restricting Read-Only clearing, bottom-up sweep, and `MoveFileExW`
/// strictly to `%TEMP%`, `%LOCALAPPDATA%\Temp`, `C:\Windows\Temp`, or isolated directories under `std::env::temp_dir()`.
pub fn is_allowed_temp_path(path: &Path) -> bool {
    if !is_safe_cleanup_path(path) || is_reparse_point(path) {
        return false;
    }
    let mut allowed_roots = vec![PathBuf::from(r"C:\Windows\Temp"), std::env::temp_dir()];
    if let Ok(sys_root) = std::env::var("SystemRoot") {
        if !sys_root.trim().is_empty() {
            allowed_roots.push(PathBuf::from(sys_root).join("Temp"));
        }
    }
    if let Ok(t) = std::env::var("TEMP") {
        if !t.trim().is_empty() {
            allowed_roots.push(PathBuf::from(t));
        }
    }
    if let Ok(t) = std::env::var("TMP") {
        if !t.trim().is_empty() {
            allowed_roots.push(PathBuf::from(t));
        }
    }
    if let Ok(local) = std::env::var("LOCALAPPDATA") {
        if !local.trim().is_empty() {
            allowed_roots.push(PathBuf::from(local).join("Temp"));
        }
    }

    allowed_roots
        .iter()
        .any(|root| path_starts_with_ci(path, root))
}

/// Opens a file (with `/select,`) or directory in Windows File Explorer safely without `cmd /C`.
pub fn open_in_explorer(path: &Path) -> Result<(), String> {
    let clean = strip_extended_path_prefix(path);
    let path_str = clean.to_string_lossy().to_string();
    if path_str.trim().is_empty()
        || path_str.contains('\0')
        || path_str.contains('\r')
        || path_str.contains('\n')
        || path_str.contains('"')
    {
        return Err("Invalid path characters for Explorer launch.".to_string());
    }
    if !clean.exists() {
        return Err(format!("Path does not exist: {}", clean.display()));
    }

    if clean.is_file() {
        Command::new("explorer.exe")
            .raw_arg(format!("/select,\"{path_str}\""))
            .spawn()
            .map_err(|e| format!("Failed to open Explorer: {e}"))?;
    } else {
        Command::new("explorer.exe")
            .arg(&clean)
            .spawn()
            .map_err(|e| format!("Failed to open Explorer: {e}"))?;
    }
    Ok(())
}

fn record_skipped(
    operation: &str,
    path: &Path,
    os_error_code: Option<i32>,
    os_error_message: String,
    locking: &[(String, u32)],
    scheduled_for_reboot: bool,
) {
    let (locking_process, locking_pid) = locking
        .first()
        .map(|(n, pid)| (Some(n.clone()), Some(*pid)))
        .unwrap_or((None, None));
    DebugHub::global().record_skipped(SkippedItemRecord {
        timestamp: Utc::now().to_rfc3339(),
        operation: operation.to_string(),
        path_or_key: path.to_string_lossy().to_string(),
        os_error_code,
        os_error_message,
        locking_process,
        locking_pid,
        scheduled_for_reboot,
    });
}

/// Moves a file or directory to the Windows Recycle Bin (`Safe Trash`) via COM `IFileOperation`
/// with `FOFX_RECYCLEONDELETE`, guaranteeing recycle-or-fail without silent permanent deletion.
pub fn move_to_recycle_bin(path: &Path) -> Result<(), (Option<i32>, String)> {
    move_to_recycle_bin_impl(path, false)
}

/// Moves a user-explicitly-selected item (e.g. from Large Files, Duplicates, or Disk Explorer)
/// to the Windows Recycle Bin. Still strictly blocks protected OS roots, user profile roots,
/// and symlinks/junctions anywhere in ancestry.
pub fn move_user_selected_to_recycle_bin(path: &Path) -> Result<(), (Option<i32>, String)> {
    move_to_recycle_bin_impl(path, true)
}

fn move_to_recycle_bin_impl(
    path: &Path,
    allow_user_selected: bool,
) -> Result<(), (Option<i32>, String)> {
    let clean = strip_extended_path_prefix(path);
    if !clean.exists() {
        let msg = format!("Target does not exist: {}", clean.display());
        record_skipped("move_to_recycle_bin", &clean, Some(2), msg.clone(), &[], false);
        return Err((Some(2), msg));
    }
    if is_temp_root_dir(&clean) {
        let msg = format!(
            "Blocked moving Temp root directory itself to Recycle Bin (clean contents only): {}",
            clean.display()
        );
        record_skipped("move_to_recycle_bin", &clean, Some(5), msg.clone(), &[], false);
        return Err((Some(5), msg));
    }
    if allow_user_selected {
        if crate::safety::guard::is_system_protected_path(&clean) {
            let msg = format!(
                "Blocked protected system/profile root path: {}",
                clean.display()
            );
            record_skipped("move_to_recycle_bin", &clean, Some(5), msg.clone(), &[], false);
            return Err((Some(5), msg));
        }
        if crate::safety::guard::has_reparse_point_in_ancestry(&clean) {
            let msg = format!(
                "Blocked reparse point / junction in ancestry: {}",
                clean.display()
            );
            record_skipped("move_to_recycle_bin", &clean, Some(5), msg.clone(), &[], false);
            return Err((Some(5), msg));
        }
    } else if !is_safe_cleanup_path(&clean) {
        let msg = format!(
            "Blocked unsafe Recycle Bin path by safety guardrail: {}",
            clean.display()
        );
        record_skipped("move_to_recycle_bin", &clean, Some(5), msg.clone(), &[], false);
        return Err((Some(5), msg));
    }
    if is_reparse_point(&clean) {
        let msg = format!("Skipped reparse point / junction: {}", clean.display());
        record_skipped("move_to_recycle_bin", &clean, Some(5), msg.clone(), &[], false);
        return Err((Some(5), msg));
    }

    let wide = to_wide(clean.as_os_str());
    unsafe {
        let co_hr = CoInitializeEx(None, COINIT_APARTMENTTHREADED);
        struct ComUninit(bool);
        impl Drop for ComUninit {
            fn drop(&mut self) {
                if self.0 {
                    unsafe { CoUninitialize() };
                }
            }
        }
        let _com_guard = ComUninit(co_hr.is_ok());

        let op: IFileOperation = CoCreateInstance(&FileOperation, None, CLSCTX_ALL).map_err(|e| {
            let code = e.code().0;
            let msg = format!("CoCreateInstance(IFileOperation) failed: {e}");
            record_skipped("move_to_recycle_bin", &clean, Some(code), msg.clone(), &[], false);
            (Some(code), msg)
        })?;

        let flags = FILEOPERATION_FLAGS(
            FOF_ALLOWUNDO.0
                | FOF_NOCONFIRMATION.0
                | FOF_NOERRORUI.0
                | FOF_SILENT.0
                | FOFX_RECYCLEONDELETE.0,
        );
        op.SetOperationFlags(flags).map_err(|e| {
            let code = e.code().0;
            let msg = format!("IFileOperation::SetOperationFlags failed: {e}");
            record_skipped("move_to_recycle_bin", &clean, Some(code), msg.clone(), &[], false);
            (Some(code), msg)
        })?;

        let item: IShellItem =
            SHCreateItemFromParsingName(PCWSTR(wide.as_ptr()), None).map_err(|e| {
                let code = e.code().0;
                let msg = format!("SHCreateItemFromParsingName failed: {e}");
                record_skipped("move_to_recycle_bin", &clean, Some(code), msg.clone(), &[], false);
                (Some(code), msg)
            })?;

        op.DeleteItem(&item, None).map_err(|e| {
            let code = e.code().0;
            let msg = format!("IFileOperation::DeleteItem failed: {e}");
            record_skipped("move_to_recycle_bin", &clean, Some(code), msg.clone(), &[], false);
            (Some(code), msg)
        })?;

        if let Err(e) = op.PerformOperations() {
            let code = e.code().0;
            let msg = format!("IFileOperation::PerformOperations failed: {e}");
            let locking = query_locking_processes_rm(&clean);
            record_skipped("move_to_recycle_bin", &clean, Some(code), msg.clone(), &locking, false);
            return Err((Some(code), msg));
        }

        if let Ok(aborted) = op.GetAnyOperationsAborted() {
            if aborted.as_bool() {
                let msg = "Recycle Bin operation was aborted by Windows Shell.".to_string();
                let locking = query_locking_processes_rm(&clean);
                record_skipped("move_to_recycle_bin", &clean, None, msg.clone(), &locking, false);
                return Err((None, msg));
            }
        }
    }

    if clean.exists() {
        let msg = format!(
            "Item still exists after Recycle Bin operation (locked or access denied): {}",
            clean.display()
        );
        let locking = query_locking_processes_rm(&clean);
        record_skipped("move_to_recycle_bin", &clean, Some(32), msg.clone(), &locking, false);
        return Err((Some(32), msg));
    }

    Ok(())
}

/// Queries Windows Restart Manager API (`RmStartSession` / `RmRegisterResources` / `RmGetList`)
/// to detect processes currently holding a lock on `path`. Always calls `RmEndSession`.
pub fn query_locking_processes_rm(path: &Path) -> Vec<(String, u32)> {
    let clean = strip_extended_path_prefix(path);
    if !clean.exists() {
        return Vec::new();
    }

    struct RmSessionGuard(u32);
    impl Drop for RmSessionGuard {
        fn drop(&mut self) {
            unsafe {
                let _ = RmEndSession(self.0);
            }
        }
    }

    let mut session_handle: u32 = 0;
    let mut session_key = [0u16; (CCH_RM_SESSION_KEY as usize) + 1];
    let start_err = unsafe { RmStartSession(&mut session_handle, 0, PWSTR(session_key.as_mut_ptr())) };
    if start_err != ERROR_SUCCESS {
        return Vec::new();
    }
    let _guard = RmSessionGuard(session_handle);

    let wide = to_wide(clean.as_os_str());
    let resources = [PCWSTR(wide.as_ptr())];
    let reg_err = unsafe { RmRegisterResources(session_handle, Some(&resources), None, None) };
    if reg_err != ERROR_SUCCESS {
        return Vec::new();
    }

    let mut needed: u32 = 0;
    let mut count: u32 = 0;
    let mut reason: u32 = 0;

    let first = unsafe { RmGetList(session_handle, &mut needed, &mut count, None, &mut reason) };
    if first != ERROR_MORE_DATA || needed == 0 {
        return Vec::new();
    }

    let mut infos = vec![RM_PROCESS_INFO::default(); needed as usize];
    count = needed;
    let second = unsafe {
        RmGetList(
            session_handle,
            &mut needed,
            &mut count,
            Some(infos.as_mut_ptr()),
            &mut reason,
        )
    };
    if second != ERROR_SUCCESS {
        return Vec::new();
    }

    let mut result = Vec::new();
    for info in infos.into_iter().take(count as usize) {
        let nul = info
            .strAppName
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(info.strAppName.len());
        let name = String::from_utf16_lossy(&info.strAppName[..nul])
            .trim()
            .to_string();
        let pid = info.Process.dwProcessId;
        if !name.is_empty() {
            result.push((name, pid));
        }
    }
    result
}

/// Schedules a stubborn locked file inside an allowed Temp path for deletion on next reboot
/// via `MoveFileExW(..., MOVEFILE_DELAY_UNTIL_REBOOT)`. Requires Administrator elevation.
pub fn schedule_delete_on_reboot(path: &Path) -> Result<(), (Option<i32>, String)> {
    let clean = strip_extended_path_prefix(path);
    if !is_allowed_temp_path(&clean) {
        return Err((
            Some(5),
            format!(
                "Blocked MoveFileExW outside allowed Temp paths: {}",
                clean.display()
            ),
        ));
    }
    if !is_elevated() {
        return Err((
            Some(5),
            "Administrator privileges required for MoveFileExW reboot scheduling.".to_string(),
        ));
    }

    let wide = to_wide(clean.as_os_str());
    let res = unsafe {
        MoveFileExW(
            PCWSTR(wide.as_ptr()),
            PCWSTR::null(),
            MOVEFILE_DELAY_UNTIL_REBOOT,
        )
    };
    match res {
        Ok(_) => Ok(()),
        Err(e) => {
            let err = std::io::Error::last_os_error();
            Err((err.raw_os_error(), format!("MoveFileExW failed: {e}")))
        }
    }
}

/// Performs a bottom-up post-order sweep of empty subdirectories under `root`,
/// skipping reparse points and preserving `root` itself when `clean_contents_only == true`.
pub fn sweep_empty_dirs_bottom_up(root: &Path, clean_contents_only: bool) -> (usize, usize) {
    if !root.exists() || !root.is_dir() || !is_safe_cleanup_path(root) || is_reparse_point(root) {
        return (0, 0);
    }

    let mut removed = 0usize;
    let mut skipped = 0usize;

    let it = WalkDir::new(root)
        .contents_first(true)
        .follow_links(false)
        .into_iter();
    for entry_res in it {
        let Ok(entry) = entry_res else {
            continue;
        };
        if !entry.file_type().is_dir() {
            continue;
        }
        let p = entry.path();
        if clean_contents_only && entry.depth() == 0 {
            continue;
        }
        if is_reparse_point(p) {
            skipped += 1;
            continue;
        }
        match fs::remove_dir(p) {
            Ok(_) => removed += 1,
            Err(_) => {
                // Non-empty directory or in-use directory: skip cleanly
                skipped += 1;
            }
        }
    }

    (removed, skipped)
}

#[derive(Debug, Default, Clone)]
pub struct CleanPathOutcome {
    pub freed_bytes: u64,
    pub removed_count: usize,
    pub skipped_count: usize,
    pub errors: Vec<String>,
}

#[derive(Debug, Default, Clone)]
pub struct DeepCleanOutcome {
    pub freed_bytes: u64,
    pub removed_count: usize,
    pub removed_dirs: usize,
    pub skipped_count: usize,
    pub scheduled_reboot_count: usize,
    pub locking_processes: Vec<String>,
    pub errors: Vec<String>,
}

/// Deep Temp cleanup:
/// 1. Validates `is_allowed_temp_path` & `!is_reparse_point`.
/// 2. Clears `Read-Only` attributes inside allowed Temp paths before `remove_file`.
/// 3. Captures `raw_os_error()` on failure, queries `RmGetList` for locking processes,
///    optionally schedules `MoveFileExW` (`MOVEFILE_DELAY_UNTIL_REBOOT`) ONLY when
///    `schedule_reboot_if_locked && is_elevated()`, and records `SkippedItemRecord` in `DebugHub`.
/// 4. Runs a bottom-up empty subfolder sweep (`sweep_empty_dirs_bottom_up`).
pub fn deep_clean_temp_path(
    target: &Path,
    contents_only: bool,
    schedule_reboot_if_locked: bool,
) -> DeepCleanOutcome {
    let mut out = DeepCleanOutcome::default();
    if !target.exists() {
        return out;
    }
    if !is_allowed_temp_path(target) {
        let msg = format!(
            "Blocked deep temp cleanup outside allowed Temp paths: {}",
            target.display()
        );
        out.errors.push(msg.clone());
        record_skipped("deep_clean_temp", target, Some(5), msg, &[], false);
        return out;
    }
    if is_reparse_point(target) {
        out.skipped_count += 1;
        return out;
    }

    let mut files_to_clean = Vec::new();
    if target.is_file() {
        files_to_clean.push(target.to_path_buf());
    } else if target.is_dir() {
        let mut it = WalkDir::new(target).follow_links(false).into_iter();
        while let Some(entry_res) = it.next() {
            let Ok(entry) = entry_res else {
                continue;
            };
            let p = entry.path();
            if entry.depth() > 0 && entry.file_type().is_dir() && is_reparse_point(p) {
                it.skip_current_dir();
                out.skipped_count += 1;
                continue;
            }
            if entry.depth() > 0
                && entry.file_type().is_dir()
                && crate::utils::safe_fs::is_dotnet_singlefile_runtime_dir(p)
            {
                it.skip_current_dir();
                out.skipped_count += 1;
                continue;
            }
            if entry.file_type().is_file() && !is_reparse_point(p) {
                files_to_clean.push(p.to_path_buf());
            }
        }
    }

    for file_path in files_to_clean {
        if !is_allowed_temp_path(&file_path) {
            continue;
        }
        let meta = match fs::metadata(&file_path) {
            Ok(m) => m,
            Err(_) => continue,
        };
        let sz = meta.len();
        let mut perms = meta.permissions();
        if perms.readonly() {
            // Clearing Windows FILE_ATTRIBUTE_READONLY on temp files is required before fs::remove_file.
            #[allow(clippy::permissions_set_readonly_false)]
            perms.set_readonly(false);
            let _ = fs::set_permissions(&file_path, perms);
        }

        match fs::remove_file(&file_path) {
            Ok(_) => {
                out.freed_bytes = out.freed_bytes.saturating_add(sz);
                out.removed_count += 1;
            }
            Err(err) => {
                out.skipped_count += 1;
                let os_code = err.raw_os_error();
                let locking = query_locking_processes_rm(&file_path);
                for (name, pid) in &locking {
                    let label = format!("{name} (PID {pid})");
                    if !out.locking_processes.contains(&label) {
                        out.locking_processes.push(label);
                    }
                }

                let mut reboot_scheduled = false;
                if schedule_reboot_if_locked
                    && is_elevated()
                    && schedule_delete_on_reboot(&file_path).is_ok()
                {
                    reboot_scheduled = true;
                    out.scheduled_reboot_count += 1;
                }

                record_skipped(
                    "deep_clean_temp",
                    &file_path,
                    os_code,
                    err.to_string(),
                    &locking,
                    reboot_scheduled,
                );
            }
        }
    }

    if target.is_dir() {
        let (removed_dirs, _) = sweep_empty_dirs_bottom_up(target, contents_only);
        out.removed_dirs = removed_dirs;
    }

    out
}

#[derive(Debug, Clone)]
pub struct DirTrashChild {
    pub path: String,
    pub label: String,
    pub size_bytes: u64,
    pub is_dir: bool,
}

#[derive(Debug, Default, Clone)]
pub struct DirContentsTrashOutcome {
    pub trashed: Vec<DirTrashChild>,
    pub skipped_count: usize,
    pub freed_bytes: u64,
    pub errors: Vec<String>,
}

/// Safely moves direct children of a root cache/temp directory (e.g. `%TEMP%`, GPU shader cache)
/// into the Windows Recycle Bin one-by-one while NEVER removing `dir` itself and never letting
/// a single locked file abort the remaining entries.
pub fn move_dir_contents_to_recycle_bin(
    dir: &Path,
    allow_user_selected: bool,
) -> DirContentsTrashOutcome {
    let mut out = DirContentsTrashOutcome::default();
    let clean = strip_extended_path_prefix(dir);
    if !clean.exists() || !clean.is_dir() {
        return out;
    }
    if crate::safety::guard::is_system_protected_path(&clean)
        || crate::safety::guard::has_reparse_point_in_ancestry(&clean)
        || (!allow_user_selected && !is_safe_cleanup_path(&clean))
    {
        out.errors.push(format!(
            "Blocked unsafe directory contents trash target: {}",
            clean.display()
        ));
        return out;
    }

    let Ok(rd) = fs::read_dir(&clean) else {
        out.errors.push(format!("Could not enumerate directory: {}", clean.display()));
        return out;
    };

    for ent in rd.flatten() {
        let child = strip_extended_path_prefix(&ent.path());
        if is_reparse_point(&child) {
            out.skipped_count += 1;
            continue;
        }
        let is_dir = ent.file_type().map(|ft| ft.is_dir()).unwrap_or(false);
        let sz = if is_dir {
            scan_directory_safe(&child, Some(4), 1).total_bytes
        } else {
            ent.metadata().map(|m| m.len()).unwrap_or(0)
        };
        let label = child
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| child.to_string_lossy().to_string());
        match move_to_recycle_bin_impl(&child, allow_user_selected) {
            Ok(()) => {
                out.freed_bytes = out.freed_bytes.saturating_add(sz);
                out.trashed.push(DirTrashChild {
                    path: child.to_string_lossy().to_string(),
                    label,
                    size_bytes: sz,
                    is_dir,
                });
            }
            Err((_, msg)) => {
                out.skipped_count += 1;
                if out.errors.len() < 16 {
                    out.errors.push(msg);
                }
            }
        }
    }

    out
}

/// Safely removes files/subdirectories inside `root` (or the target file/dir itself if `contents_only == false`),
/// never following symlinks or junctions, and gracefully skipping in-use locked files.
pub fn clean_path_safe(target: &Path, contents_only: bool) -> CleanPathOutcome {
    clean_path_impl(target, contents_only, false)
}

/// Permanently removes a user-explicitly-selected path (e.g. from Large Files, Duplicates, Explorer)
/// after enforcing protected system roots and symlink/junction ancestry checks.
pub fn clean_user_selected_path_permanent(target: &Path, contents_only: bool) -> CleanPathOutcome {
    clean_path_impl(target, contents_only, true)
}

fn clean_path_impl(
    target: &Path,
    contents_only: bool,
    allow_user_selected: bool,
) -> CleanPathOutcome {
    let mut out = CleanPathOutcome::default();
    let clean = strip_extended_path_prefix(target);
    if !clean.exists() {
        return out;
    }
    if allow_user_selected {
        if crate::safety::guard::is_system_protected_path(&clean) {
            out.errors.push(format!(
                "Blocked protected system/profile root path: {}",
                clean.display()
            ));
            return out;
        }
        if crate::safety::guard::has_reparse_point_in_ancestry(&clean) {
            out.errors.push(format!(
                "Blocked reparse point / junction in ancestry: {}",
                clean.display()
            ));
            return out;
        }
    } else if !is_safe_cleanup_path(&clean) {
        out.errors.push(format!(
            "Blocked unsafe cleanup path by safety guardrail: {}",
            clean.display()
        ));
        return out;
    }
    if is_reparse_point(&clean) {
        out.skipped_count += 1;
        return out;
    }

    // Handle-verified real path check prevents junction/symlink redirection anywhere in parent ancestry
    let Some(trusted_root) = crate::utils::safe_fs::trusted_real_path(&clean) else {
        out.skipped_count += 1;
        return out;
    };

    // Never delete a Temp root folder itself even if contents_only == false was passed
    let effective_contents_only = contents_only || (clean.is_dir() && is_temp_root_dir(&clean));

    if clean.is_file() {
        let size = fs::metadata(&clean).map(|m| m.len()).unwrap_or(0);
        match crate::utils::safe_fs::delete_file_or_empty_dir_by_handle(&clean, &trusted_root) {
            Ok(_) => {
                out.freed_bytes += size;
                out.removed_count += 1;
            }
            Err(e) => {
                out.skipped_count += 1;
                let locking = query_locking_processes_rm(&clean);
                record_skipped(
                    "clean_path_safe",
                    &clean,
                    None,
                    e,
                    &locking,
                    false,
                );
            }
        }
        return out;
    }

    if clean.is_dir() {
        if let Ok(entries) = fs::read_dir(&clean) {
            for entry in entries.flatten() {
                let p = entry.path();
                if is_reparse_point(&p) {
                    out.skipped_count += 1;
                    continue;
                }
                let Ok(ft) = entry.file_type() else {
                    out.skipped_count += 1;
                    continue;
                };
                if ft.is_dir() && crate::utils::safe_fs::is_dotnet_singlefile_runtime_dir(&p) {
                    out.skipped_count += 1;
                    continue;
                }
                if ft.is_file() {
                    let sz = entry.metadata().map(|m| m.len()).unwrap_or(0);
                    match crate::utils::safe_fs::delete_file_or_empty_dir_by_handle(&p, &trusted_root) {
                        Ok(_) => {
                            out.freed_bytes = out.freed_bytes.saturating_add(sz);
                            out.removed_count += 1;
                        }
                        Err(e) => {
                            out.skipped_count += 1;
                            let locking = query_locking_processes_rm(&p);
                            record_skipped(
                                "clean_path_safe",
                                &p,
                                None,
                                e,
                                &locking,
                                false,
                            );
                        }
                    }
                } else if ft.is_dir() {
                    let sub = clean_path_impl(&p, false, allow_user_selected);
                    out.freed_bytes = out.freed_bytes.saturating_add(sub.freed_bytes);
                    out.removed_count += sub.removed_count;
                    out.skipped_count += sub.skipped_count;
                    out.errors.extend(sub.errors);
                }
            }
        }
        if !effective_contents_only {
            match crate::utils::safe_fs::delete_file_or_empty_dir_by_handle(&clean, &trusted_root) {
                Ok(()) => {
                    if out.removed_count == 0 {
                        out.removed_count = 1;
                    }
                }
                Err(e) => {
                    out.skipped_count += 1;
                    out.errors
                        .push(format!("Failed removing directory {}: {e}", clean.display()));
                    record_skipped(
                        "clean_path_safe",
                        &clean,
                        None,
                        e,
                        &[],
                        false,
                    );
                }
            }
        }
    }

    out
}

/// Returns `%LOCALAPPDATA%\WinMedic` app data directory (creates it if absent).
pub fn app_data_dir() -> PathBuf {
    let base = std::env::var("LOCALAPPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(|_| std::env::temp_dir());
    let dir = base.join("WinMedic");
    let _ = fs::create_dir_all(&dir);
    dir
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::OpenOptions;
    use std::io::Write;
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
    fn test_extract_executable_path_variants() {
        assert_eq!(
            extract_executable_path("\"C:\\Program Files\\My App\\unins000.exe\" /SILENT"),
            Some("C:\\Program Files\\My App\\unins000.exe".to_string())
        );
        assert_eq!(
            extract_executable_path("C:\\Tools\\demo.exe,0"),
            Some("C:\\Tools\\demo.exe".to_string())
        );
        assert_eq!(
            extract_executable_path("C:\\Program Files\\Demo\\run.exe --minimized"),
            Some("C:\\Program Files\\Demo\\run.exe".to_string())
        );
    }

    #[test]
    fn test_safe_cleanup_guardrails_and_allowed_temp_paths() {
        assert!(!is_safe_cleanup_path(Path::new("C:\\Windows\\System32")));
        assert!(!is_safe_cleanup_path(Path::new("C:\\Windows\\System32\\drivers")));
        assert!(!is_safe_cleanup_path(Path::new("C:\\Users\\test\\Documents\\work")));
        assert!(is_safe_cleanup_path(Path::new("C:\\Windows\\Temp")));
        assert!(is_safe_cleanup_path(Path::new("C:\\Users\\test\\AppData\\Local\\Temp")));

        assert!(!is_allowed_temp_path(Path::new(r"C:\Windows\System32")));
        assert!(!is_allowed_temp_path(Path::new(r"C:\Users\test\Documents\notes.txt")));
        assert!(!is_allowed_temp_path(Path::new(r"C:\")));
        assert!(is_allowed_temp_path(Path::new(r"C:\Windows\Temp")));
        let tmp = TestTempDir::new("winmedic_allowed_tmp");
        assert!(is_allowed_temp_path(&tmp.0));
        assert!(is_allowed_temp_path(&tmp.0.join("nested\\a.tmp")));
    }

    #[test]
    fn test_clean_path_safe_isolated_temp_dir() {
        let tmp = TestTempDir::new("winmedic_ut");
        let root = tmp.0.clone();
        let sub = root.join("nested");
        fs::create_dir_all(&sub).unwrap();
        let f1 = root.join("a.tmp");
        let f2 = sub.join("b.tmp");
        fs::write(&f1, vec![1u8; 1024]).unwrap();
        fs::write(&f2, vec![2u8; 2048]).unwrap();

        let stats = scan_directory_safe(&root, None, 10);
        assert_eq!(stats.file_count, 2);
        assert_eq!(stats.total_bytes, 3072);

        let res = clean_path_safe(&root, true);
        assert!(res.errors.is_empty());
        assert_eq!(res.removed_count, 2);
        assert_eq!(res.freed_bytes, 3072);
        assert!(root.exists()); // contents_only preserved root
    }

    #[test]
    fn test_deep_clean_temp_readonly_bottom_up_and_rm_get_list() {
        use std::os::windows::fs::OpenOptionsExt;

        let tmp = TestTempDir::new("winmedic_deep_tmp");
        let nested_empty = tmp.0.join("a\\b\\c");
        fs::create_dir_all(&nested_empty).unwrap();

        let ro_file = tmp.0.join("a\\readonly.tmp");
        fs::write(&ro_file, vec![9u8; 512]).unwrap();
        let mut perms = fs::metadata(&ro_file).unwrap().permissions();
        perms.set_readonly(true);
        fs::set_permissions(&ro_file, perms).unwrap();

        // Open with share_mode(0) so Windows denies deletion with OS Error 32 (Sharing Violation)
        let locked_file = tmp.0.join("locked.tmp");
        let mut handle = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .share_mode(0)
            .open(&locked_file)
            .unwrap();
        handle.write_all(b"locked_bytes").unwrap();
        handle.flush().unwrap();

        // Verify Restart Manager directly detects current process PID holding locked_file
        let procs = query_locking_processes_rm(&locked_file);
        let my_pid = std::process::id();
        assert!(
            procs.iter().any(|(_, pid)| *pid == my_pid),
            "Expected Restart Manager to report current PID {my_pid}, got: {procs:?}"
        );

        // CRITICAL: schedule_reboot_if_locked MUST be false in tests so MoveFileExW is never called
        let outcome = deep_clean_temp_path(&tmp.0, true, false);
        assert!(outcome.errors.is_empty());
        assert_eq!(outcome.removed_count, 1);
        assert_eq!(outcome.freed_bytes, 512);
        assert!(!ro_file.exists());
        assert!(outcome.removed_dirs >= 3); // a\b\c, a\b, a swept bottom-up
        assert!(!tmp.0.join("a").exists());
        assert!(tmp.0.exists()); // root preserved when contents_only == true
        assert_eq!(outcome.skipped_count, 1);
        assert_eq!(outcome.scheduled_reboot_count, 0);
        assert!(!outcome.locking_processes.is_empty());
        assert!(locked_file.exists());

        drop(handle);
    }

    #[test]
    fn test_strip_extended_path_prefix() {
        assert_eq!(
            strip_extended_path_prefix(Path::new(r"\\?\C:\Temp\a.txt")),
            PathBuf::from(r"C:\Temp\a.txt")
        );
        assert_eq!(
            strip_extended_path_prefix(Path::new(r"\\?\UNC\server\share\a.txt")),
            PathBuf::from(r"\\server\share\a.txt")
        );
    }

    #[test]
    fn test_move_to_recycle_bin_guardrails_non_mutating() {
        let err_sys = move_to_recycle_bin(Path::new(r"C:\Windows\System32"));
        assert!(err_sys.is_err());
        let err_missing = move_to_recycle_bin(&std::env::temp_dir().join(format!(
            "winmedic_nonexistent_{}.tmp",
            Uuid::new_v4()
        )));
        assert_eq!(err_missing.unwrap_err().0, Some(2));
    }

    #[test]
    fn test_parent_traversal_and_user_profile_desktop_guardrails() {
        assert!(!is_allowed_temp_path(Path::new(
            r"C:\Windows\Temp\..\nonexistent_dir_12345\evil.txt"
        )));
        assert!(!is_safe_cleanup_path(Path::new(r"C:\Temp\..\Windows")));
        assert!(!is_safe_cleanup_path(Path::new(r"C:\Windows\Temp\..\System32")));
        assert!(!is_safe_cleanup_path(Path::new(r"C:\Users\Public")));
        assert!(!is_safe_cleanup_path(Path::new(r"C:\Users\Default")));
        assert!(!is_safe_cleanup_path(Path::new(r"C:\Users\test\Desktop")));
        assert!(!is_safe_cleanup_path(Path::new(r"C:\Users\test\Desktop\notes.txt")));
        assert!(is_safe_cleanup_path(Path::new(r"C:\Users\test\Desktop\broken.lnk")));

        if let Ok(up) = std::env::var("USERPROFILE") {
            if !up.trim().is_empty() {
                assert!(!is_safe_cleanup_path(Path::new(&up)));
                assert!(!is_safe_cleanup_path(&PathBuf::from(&up).join("Desktop")));
                assert!(is_safe_cleanup_path(
                    &PathBuf::from(&up).join(r"AppData\Local\Temp")
                ));
            }
        }
        // Legitimate project folders containing words like "documents" must NOT be blocked
        assert!(is_safe_cleanup_path(Path::new(
            r"C:\Code\documents_app\node_modules"
        )));
    }

    #[test]
    fn test_extract_executable_path_commas_dir_ext_and_unicode_turkish_i() {
        // Comma inside folder name must NOT truncate path
        assert_eq!(
            extract_executable_path(r"C:\Program Files\Acme, Inc\app.exe --silent"),
            Some(r"C:\Program Files\Acme, Inc\app.exe".to_string())
        );
        assert_eq!(
            extract_executable_path(r"C:\Program Files\Acme, Inc\app.exe,-101"),
            Some(r"C:\Program Files\Acme, Inc\app.exe".to_string())
        );
        // `.com` inside folder name `my.company` or `my.com\` must NOT match
        assert_eq!(
            extract_executable_path(r"C:\Program Files\my.company\app.exe --flag"),
            Some(r"C:\Program Files\my.company\app.exe".to_string())
        );
        assert_eq!(
            extract_executable_path(r"C:\Program Files\my.com\app.exe"),
            Some(r"C:\Program Files\my.com\app.exe".to_string())
        );
        // Turkish capital dotted 'İ' changes UTF-8 byte length when lowercased — must NOT panic!
        assert_eq!(
            extract_executable_path("C:\\Users\\İhsan\\Tools\\demo.exe /quiet"),
            Some("C:\\Users\\İhsan\\Tools\\demo.exe".to_string())
        );
        // Bare system launchers
        assert!(is_system_launcher("cmd /c echo hi"));
        assert!(is_system_launcher("explorer C:\\Windows"));
        assert!(!is_system_launcher(r"C:\Tools\my_explorer_helper.exe"));
    }

    #[test]
    fn test_reparse_tag_classification_cloud_vs_symlink_junction() {
        // OneDrive / Cloud Files tags are NOT unsafe symlink redirections
        assert!(is_cloud_reparse_tag(IO_REPARSE_TAG_CLOUD));
        assert!(is_cloud_reparse_tag(0x9000_101A)); // IO_REPARSE_TAG_CLOUD_1
        assert!(is_cloud_reparse_tag(0x9000_F01A)); // IO_REPARSE_TAG_CLOUD_F
        assert!(is_cloud_reparse_tag(IO_REPARSE_TAG_ONEDRIVE));
        assert!(!is_unsafe_reparse_tag(IO_REPARSE_TAG_CLOUD));
        assert!(!is_unsafe_reparse_tag(IO_REPARSE_TAG_ONEDRIVE));

        // Symlinks & NTFS directory junctions MUST always be classified unsafe
        assert!(is_unsafe_reparse_tag(IO_REPARSE_TAG_SYMLINK));
        assert!(is_unsafe_reparse_tag(IO_REPARSE_TAG_MOUNT_POINT));
        assert!(is_unsafe_reparse_tag(IO_REPARSE_TAG_LX_SYMLINK));

        // Temp root detection must protect %TEMP% itself from Recycle Bin deletion
        let sys_tmp = std::env::temp_dir();
        assert!(is_temp_root_dir(&sys_tmp));
        assert!(move_to_recycle_bin(&sys_tmp).is_err());
    }
}
