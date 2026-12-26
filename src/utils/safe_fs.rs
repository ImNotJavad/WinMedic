use crate::utils::fs_utils::{is_reparse_point, strip_extended_path_prefix};
use std::ffi::{c_void, OsStr};
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use windows::core::PCWSTR;
use windows::Win32::Foundation::{CloseHandle, HANDLE, HGLOBAL};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, FileDispositionInfo, FileDispositionInfoEx, GetFinalPathNameByHandleW,
    GetLongPathNameW, SetFileInformationByHandle, FILE_DISPOSITION_INFO, FILE_FLAGS_AND_ATTRIBUTES,
    FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES,
    FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_WRITE_ATTRIBUTES, OPEN_EXISTING,
    VOLUME_NAME_DOS,
};
use windows::Win32::System::DataExchange::{
    CloseClipboard, EmptyClipboard, OpenClipboard, SetClipboardData,
};
use windows::Win32::System::Memory::{GlobalAlloc, GlobalLock, GlobalUnlock, GMEM_MOVEABLE};

const DELETE_ACCESS: u32 = 0x0001_0000;
const FILE_DISPOSITION_FLAG_DELETE: u32 = 0x1;
const FILE_DISPOSITION_FLAG_POSIX_SEMANTICS: u32 = 0x2;
const FILE_DISPOSITION_FLAG_IGNORE_READONLY_ATTRIBUTE: u32 = 0x10;
const CF_UNICODETEXT: u32 = 13;

#[repr(C)]
struct FileDispositionInfoExRaw {
    flags: u32,
}

fn to_wide(s: &OsStr) -> Vec<u16> {
    s.encode_wide().chain(std::iter::once(0)).collect()
}

fn extended_path_wide(path: &Path) -> Vec<u16> {
    let raw = path.to_string_lossy();
    let full = if raw.starts_with(r"\\?\") {
        raw.to_string()
    } else if let Some(unc) = raw.strip_prefix(r"\\") {
        format!(r"\\?\UNC\{unc}")
    } else {
        format!(r"\\?\{raw}")
    };
    to_wide(OsStr::new(&full))
}

fn trim_trailing_sep(s: &str) -> &str {
    if s.len() > 3 {
        s.trim_end_matches('\\')
    } else {
        s
    }
}

fn normalize_final_path(raw: &str) -> String {
    let stripped = if let Some(unc) = raw.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{unc}")
    } else {
        raw.strip_prefix(r"\\?\").unwrap_or(raw).to_string()
    };
    trim_trailing_sep(&stripped).to_string()
}

fn query_final_path(handle: HANDLE) -> Option<String> {
    let mut buf = vec![0u16; 1024];
    let len = unsafe { GetFinalPathNameByHandleW(handle, &mut buf, VOLUME_NAME_DOS) } as usize;
    if len == 0 {
        return None;
    }
    if len >= buf.len() {
        buf.resize(len + 1, 0);
        let len2 = unsafe { GetFinalPathNameByHandleW(handle, &mut buf, VOLUME_NAME_DOS) } as usize;
        if len2 == 0 || len2 >= buf.len() {
            return None;
        }
        return Some(normalize_final_path(&String::from_utf16_lossy(&buf[..len2])));
    }
    Some(normalize_final_path(&String::from_utf16_lossy(&buf[..len])))
}

fn expand_long_path(path: &Path) -> Option<String> {
    let clean = strip_extended_path_prefix(path);
    let abs = if clean.is_absolute() {
        clean
    } else {
        std::env::current_dir().ok()?.join(clean)
    };
    let wide_in = extended_path_wide(&abs);
    let mut buf = vec![0u16; 1024];
    let len = unsafe { GetLongPathNameW(PCWSTR(wide_in.as_ptr()), Some(&mut buf)) } as usize;
    if len == 0 {
        return Some(normalize_final_path(&abs.to_string_lossy()));
    }
    if len >= buf.len() {
        buf.resize(len + 1, 0);
        let len2 = unsafe { GetLongPathNameW(PCWSTR(wide_in.as_ptr()), Some(&mut buf)) } as usize;
        if len2 == 0 || len2 >= buf.len() {
            return None;
        }
        return Some(normalize_final_path(&String::from_utf16_lossy(&buf[..len2])));
    }
    Some(normalize_final_path(&String::from_utf16_lossy(&buf[..len])))
}

fn open_entry_handle(path: &Path, for_delete: bool) -> Option<HANDLE> {
    let wide = extended_path_wide(path);
    let access = FILE_READ_ATTRIBUTES.0
        | if for_delete {
            DELETE_ACCESS | FILE_WRITE_ATTRIBUTES.0
        } else {
            0
        };
    let share = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
    let flags = FILE_FLAGS_AND_ATTRIBUTES(
        FILE_FLAG_BACKUP_SEMANTICS.0 | FILE_FLAG_OPEN_REPARSE_POINT.0,
    );
    let handle = unsafe {
        CreateFileW(
            PCWSTR(wide.as_ptr()),
            access,
            share,
            None,
            OPEN_EXISTING,
            flags,
            HANDLE::default(),
        )
    }
    .ok()?;
    if handle.is_invalid() {
        None
    } else {
        Some(handle)
    }
}

/// Returns `true` if `real_path` is equal to `trusted_root` or strictly inside `trusted_root`.
pub fn is_path_inside_trusted_root(real_path: &str, trusted_root: &str) -> bool {
    let r = trim_trailing_sep(real_path).to_lowercase();
    let root = trim_trailing_sep(trusted_root).to_lowercase();
    if r.is_empty() || root.is_empty() {
        return false;
    }
    if r == root {
        return true;
    }
    let prefix = if root.ends_with('\\') {
        root
    } else {
        format!("{root}\\")
    };
    r.starts_with(&prefix)
}

/// Handle-verified trusted path resolution:
/// Verifies that the real kernel-resolved location (`GetFinalPathNameByHandleW`) matches the
/// expected long path (`GetLongPathNameW`) so NO junction, symlink, or mount point anywhere in
/// the parent ancestry can silently redirect cleanup, AND rejects unsafe reparse points.
pub fn trusted_real_path(path: &Path) -> Option<PathBuf> {
    let expected = expand_long_path(path)?;
    let expected_p = PathBuf::from(&expected);
    if is_reparse_point(&expected_p) {
        return None;
    }
    let handle = open_entry_handle(&expected_p, false)?;
    let real = query_final_path(handle);
    unsafe {
        let _ = CloseHandle(handle);
    }
    let real = real?;
    if !real.eq_ignore_ascii_case(&expected) {
        return None;
    }
    Some(PathBuf::from(real))
}

/// TOCTOU-proof handle-based deletion of a single file or empty directory.
/// Opens the entry itself (`FILE_FLAG_OPEN_REPARSE_POINT`), verifies `GetFinalPathNameByHandleW`
/// lives strictly inside `trusted_root` ON THAT SAME HANDLE, and deletes via
/// `SetFileInformationByHandle(FileDispositionInfoEx)` (with classic `FileDispositionInfo` fallback).
pub fn delete_file_or_empty_dir_by_handle(path: &Path, trusted_root: &Path) -> Result<(), String> {
    let clean = strip_extended_path_prefix(path);
    let root_str = normalize_final_path(&trusted_root.to_string_lossy());
    let Some(handle) = open_entry_handle(&clean, true) else {
        return Err(format!(
            "Cannot open handle for deletion (locked or inaccessible): {}",
            clean.display()
        ));
    };

    let result = (|| {
        let Some(real) = query_final_path(handle) else {
            return Err("Failed resolving final path from open handle.".to_string());
        };
        if !is_path_inside_trusted_root(&real, &root_str) {
            return Err(format!(
                "TOCTOU guard blocked delete outside trusted root: {real} not in {root_str}"
            ));
        }

        let ex = FileDispositionInfoExRaw {
            flags: FILE_DISPOSITION_FLAG_DELETE
                | FILE_DISPOSITION_FLAG_POSIX_SEMANTICS
                | FILE_DISPOSITION_FLAG_IGNORE_READONLY_ATTRIBUTE,
        };
        let ok_ex = unsafe {
            SetFileInformationByHandle(
                handle,
                FileDispositionInfoEx,
                (&ex as *const FileDispositionInfoExRaw).cast::<c_void>(),
                std::mem::size_of::<FileDispositionInfoExRaw>() as u32,
            )
            .is_ok()
        };
        if ok_ex {
            return Ok(());
        }

        // Fallback for filesystems without POSIX delete semantics (FAT32 / exFAT / network)
        let classic = FILE_DISPOSITION_INFO {
            DeleteFile: true.into(),
        };
        unsafe {
            SetFileInformationByHandle(
                handle,
                FileDispositionInfo,
                (&classic as *const FILE_DISPOSITION_INFO).cast::<c_void>(),
                std::mem::size_of::<FILE_DISPOSITION_INFO>() as u32,
            )
            .map_err(|e| format!("Handle deletion failed: {e}"))
        }
    })();

    unsafe {
        let _ = CloseHandle(handle);
    }
    result
}

/// Returns true for `%TEMP%\.net` single-file .NET runtime extraction directories that MUST NOT
/// be wiped during Temp cleanup (otherwise running single-file .NET apps crash on exit).
pub fn is_dotnet_singlefile_runtime_dir(path: &Path) -> bool {
    path.file_name()
        .and_then(|n| n.to_str())
        .map(|n| n.eq_ignore_ascii_case(".net"))
        .unwrap_or(false)
}

/// Copies UTF-16 text to the native Windows clipboard (zero external crates).
pub fn copy_text_to_clipboard(text: &str) -> Result<(), String> {
    let wide: Vec<u16> = text.encode_utf16().chain(std::iter::once(0)).collect();
    let byte_len = wide.len() * std::mem::size_of::<u16>();

    unsafe {
        OpenClipboard(None).map_err(|e| format!("OpenClipboard failed: {e}"))?;
        let res = (|| {
            EmptyClipboard().map_err(|e| format!("EmptyClipboard failed: {e}"))?;
            let hmem: HGLOBAL =
                GlobalAlloc(GMEM_MOVEABLE, byte_len).map_err(|e| format!("GlobalAlloc failed: {e}"))?;
            let ptr = GlobalLock(hmem);
            if ptr.is_null() {
                return Err("GlobalLock returned null.".to_string());
            }
            std::ptr::copy_nonoverlapping(wide.as_ptr() as *const u8, ptr as *mut u8, byte_len);
            let _ = GlobalUnlock(hmem);
            SetClipboardData(CF_UNICODETEXT, HANDLE(hmem.0))
                .map_err(|e| format!("SetClipboardData failed: {e}"))?;
            Ok(())
        })();
        let _ = CloseClipboard();
        res
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use uuid::Uuid;

    #[test]
    fn test_trusted_path_and_handle_delete_in_temp_dir() {
        let root = std::env::temp_dir().join(format!("winmedic_safefs_{}", Uuid::new_v4()));
        fs::create_dir_all(&root).unwrap();
        let trusted_root = trusted_real_path(&root).expect("temp dir should resolve");

        let sub = trusted_root.join("nested");
        fs::create_dir_all(&sub).unwrap();
        let file = sub.join("sample.tmp");
        fs::write(&file, b"hello safefs").unwrap();

        // Cross-root delete MUST be rejected on handle verification!
        let fake_other_root = trusted_root.join("unrelated_root");
        fs::create_dir_all(&fake_other_root).unwrap();
        assert!(delete_file_or_empty_dir_by_handle(&file, &fake_other_root).is_err());
        assert!(file.exists());

        // Same-root delete succeeds on the open handle
        delete_file_or_empty_dir_by_handle(&file, &trusted_root).unwrap();
        assert!(!file.exists());

        // Empty subdir delete succeeds
        delete_file_or_empty_dir_by_handle(&sub, &trusted_root).unwrap();
        assert!(!sub.exists());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn test_dotnet_singlefile_runtime_dir_guard() {
        assert!(is_dotnet_singlefile_runtime_dir(Path::new(
            r"C:\Users\me\AppData\Local\Temp\.net"
        )));
        assert!(is_dotnet_singlefile_runtime_dir(Path::new(
            r"C:\Temp\.NET"
        )));
        assert!(!is_dotnet_singlefile_runtime_dir(Path::new(
            r"C:\Temp\dotnet_logs"
        )));
    }
}
