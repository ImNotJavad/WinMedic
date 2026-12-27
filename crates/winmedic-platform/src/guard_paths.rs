use std::path::{Path, PathBuf};

pub const IO_REPARSE_TAG_MOUNT_POINT: u32 = 0xA000_0003;
pub const IO_REPARSE_TAG_SYMLINK: u32 = 0xA000_000C;
pub const IO_REPARSE_TAG_LX_SYMLINK: u32 = 0xA000_001D;
pub const IO_REPARSE_TAG_CLOUD: u32 = 0x9000_001A;
pub const IO_REPARSE_TAG_ONEDRIVE: u32 = 0x8000_0021;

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

#[cfg(windows)]
fn to_wide(s: &std::ffi::OsStr) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    s.encode_wide().chain(std::iter::once(0)).collect()
}

/// Queries the Win32 reparse tag (`WIN32_FIND_DATAW.dwReserved0`) if `path` has `FILE_ATTRIBUTE_REPARSE_POINT`.
#[cfg(windows)]
pub fn query_reparse_tag(path: &Path) -> Option<u32> {
    use std::ffi::OsStr;
    use windows::core::PCWSTR;
    use windows::Win32::Storage::FileSystem::{
        FindClose, FindFirstFileW, GetFileAttributesW, FILE_ATTRIBUTE_REPARSE_POINT,
        INVALID_FILE_ATTRIBUTES, WIN32_FIND_DATAW,
    };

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

#[cfg(not(windows))]
pub fn query_reparse_tag(_path: &Path) -> Option<u32> {
    None
}

/// Checks if a path is an unsafe symlink / directory junction / mount point reparse point.
/// Distinguishes OneDrive / Windows Cloud Files (`IO_REPARSE_TAG_CLOUD*`) so OneDrive-redirected
/// Desktop/Documents/Pictures folders are NOT falsely treated as unsafe symlinks.
#[cfg(windows)]
pub fn is_reparse_point(path: &Path) -> bool {
    use std::ffi::OsStr;
    use windows::core::PCWSTR;
    use windows::Win32::Storage::FileSystem::{
        FindClose, FindFirstFileW, GetFileAttributesW, FILE_ATTRIBUTE_REPARSE_POINT,
        INVALID_FILE_ATTRIBUTES, WIN32_FIND_DATAW,
    };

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
        Err(_) => true,
    }
}

#[cfg(not(windows))]
pub fn is_reparse_point(path: &Path) -> bool {
    std::fs::symlink_metadata(path)
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false)
}

/// Walks EVERY ancestor component of `path` up to the drive root to verify that NO
/// symlink or NTFS directory junction exists anywhere in the path chain (TOCTOU symlink defense).
pub fn has_reparse_point_in_ancestry(path: &Path) -> bool {
    let clean = strip_extended_path_prefix(path);
    let mut cur = Some(clean.as_path());
    while let Some(p) = cur {
        if p.parent().is_none() {
            break;
        }
        if std::fs::symlink_metadata(p).is_ok() && is_reparse_point(p) {
            return true;
        }
        cur = p.parent();
    }
    false
}

/// Checks if a path is a protected Windows OS root or critical system folder (including Windows
/// on ARM64 `SysArm32`, `SyChpe32`, and `Program Files (Arm)`) that must NEVER be deleted.
pub fn is_system_protected_path(path: &Path) -> bool {
    let clean = strip_extended_path_prefix(path);
    if clean
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return true;
    }
    let norm = clean
        .to_string_lossy()
        .replace('/', "\\")
        .trim_end_matches('\\')
        .to_lowercase();
    if norm.is_empty() || (norm.len() == 2 && norm.as_bytes()[1] == b':') {
        return true;
    }

    let sys_drive = std::env::var("SystemDrive")
        .unwrap_or_else(|_| "C:".to_string())
        .trim()
        .trim_end_matches('\\')
        .to_lowercase();
    let sys_root = std::env::var("SystemRoot")
        .unwrap_or_else(|_| format!("{sys_drive}\\Windows"))
        .trim()
        .replace('/', "\\")
        .trim_end_matches('\\')
        .to_lowercase();
    let prog_data = std::env::var("ProgramData")
        .unwrap_or_else(|_| format!("{sys_drive}\\ProgramData"))
        .trim()
        .replace('/', "\\")
        .trim_end_matches('\\')
        .to_lowercase();

    let after_drive = if norm.len() >= 3 && norm.as_bytes()[1] == b':' && norm.as_bytes()[2] == b'\\'
    {
        &norm[2..]
    } else {
        ""
    };

    let any_drive_exact = [
        "\\$recycle.bin",
        "\\system volume information",
        "\\hiberfil.sys",
        "\\pagefile.sys",
        "\\swapfile.sys",
        "\\boot",
        "\\recovery",
    ];
    if any_drive_exact.contains(&after_drive)
        || after_drive.starts_with("\\system volume information\\")
        || after_drive.starts_with("\\$recycle.bin\\")
    {
        return true;
    }

    // Dynamic %SystemRoot% + fallback C:\Windows critical OS roots & subtrees (x64 + ARM64)
    for win_root in [sys_root.as_str(), "c:\\windows"] {
        if win_root.is_empty() {
            continue;
        }
        if norm == win_root {
            return true;
        }
        for exact_file in ["explorer.exe", "regedit.exe", "notepad.exe"] {
            if norm == format!("{win_root}\\{exact_file}") {
                return true;
            }
        }
        for protected_sub in [
            "system32",
            "syswow64",
            "sysarm32",
            "sychpe32",
            "winsxs",
            "installer",
            "boot",
            "servicing",
            "fonts",
            "systemapps",
            "globalization",
        ] {
            let sub = format!("{win_root}\\{protected_sub}");
            if norm == sub || norm.starts_with(&format!("{sub}\\")) {
                return true;
            }
        }
    }

    // Dynamic %ProgramData% + fallback C:\ProgramData critical OS roots
    for pd_root in [prog_data.as_str(), "c:\\programdata"] {
        if pd_root.is_empty() {
            continue;
        }
        if norm == pd_root || norm == format!("{pd_root}\\microsoft") {
            return true;
        }
        for uso in ["usoshared", "usoprivate"] {
            let sub = format!("{pd_root}\\{uso}");
            if norm == sub || norm.starts_with(&format!("{sub}\\")) {
                return true;
            }
        }
    }

    let sys_rel_exact = [
        "\\program files",
        "\\program files (x86)",
        "\\program files (arm)",
        "\\users",
        "\\users\\public",
        "\\users\\default",
        "\\users\\all users",
    ];
    if (norm.starts_with(&sys_drive) || norm.starts_with("c:"))
        && sys_rel_exact.contains(&after_drive)
    {
        return true;
    }

    if let Ok(up) = std::env::var("USERPROFILE") {
        let up_norm = up
            .trim()
            .replace('/', "\\")
            .trim_end_matches('\\')
            .to_lowercase();
        if !up_norm.is_empty() {
            if norm == up_norm {
                return true;
            }
            for protected_sub in [
                "desktop",
                "documents",
                "downloads",
                "pictures",
                "videos",
                "music",
                "appdata",
                "appdata\\local",
                "appdata\\roaming",
                "appdata\\locallow",
                "appdata\\local\\microsoft",
                "appdata\\roaming\\microsoft",
                "appdata\\local\\packages",
            ] {
                if norm == format!("{up_norm}\\{protected_sub}") {
                    return true;
                }
            }
            for secret_dir in [".ssh", ".gnupg"] {
                let sub = format!("{up_norm}\\{secret_dir}");
                if norm == sub || norm.starts_with(&format!("{sub}\\")) {
                    return true;
                }
            }
        }
    }

    // Protect OneDrive-redirected personal root directories
    for od_env in ["OneDrive", "OneDriveConsumer", "OneDriveCommercial"] {
        if let Ok(od) = std::env::var(od_env) {
            let od_norm = od
                .trim()
                .replace('/', "\\")
                .trim_end_matches('\\')
                .to_lowercase();
            if !od_norm.is_empty() {
                if norm == od_norm {
                    return true;
                }
                for sub in ["desktop", "documents", "pictures", "videos", "music"] {
                    if norm == format!("{od_norm}\\{sub}") {
                        return true;
                    }
                }
            }
        }
    }

    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_arm64_and_x64_system_paths_always_protected() {
        assert!(is_system_protected_path(Path::new(r"C:\Windows\System32\ntdll.dll")));
        assert!(is_system_protected_path(Path::new(r"C:\Windows\SysWOW64\kernel32.dll")));
        assert!(is_system_protected_path(Path::new(r"C:\Windows\SysArm32\ntdll.dll")));
        assert!(is_system_protected_path(Path::new(r"C:\Windows\SyChpe32\xtajit.dll")));
        assert!(is_system_protected_path(Path::new(r"C:\Program Files (Arm)")));
        assert!(is_system_protected_path(Path::new(r"C:\Program Files (x86)")));
        assert!(!is_system_protected_path(Path::new(r"C:\Temp\my_app_cache\foo.tmp")));
    }
}
