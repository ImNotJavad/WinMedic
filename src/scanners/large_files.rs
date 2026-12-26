use crate::safety::guard::{has_reparse_point_in_ancestry, is_system_protected_path};
use crate::safety::verdict::SafetyVerdict;
use crate::utils::fs_utils::{
    is_reparse_point, move_user_selected_to_recycle_bin, strip_extended_path_prefix,
};
use chrono::{DateTime, SecondsFormat, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::fs::{self, File, OpenOptions};
use std::io::{BufReader, BufWriter, Read, Write};
use std::os::windows::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::{Instant, SystemTime};
use walkdir::WalkDir;
use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ};
use winreg::RegKey;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LargeFileItem {
    pub id: String,
    pub path: String,
    pub name: String,
    pub extension: String,
    pub size_bytes: u64,
    pub modified_at: Option<String>,
    pub age_days: u64,
    pub category: String, // "video" | "archive" | "installer" | "vm" | "ai_model" | "incomplete" | "other"
    pub installer_already_installed: Option<bool>,
    pub is_onedrive_local: bool,
    pub verdict: SafetyVerdict,
    #[serde(default)]
    pub friendly_disk_label_en: Option<String>,
    #[serde(default)]
    pub friendly_disk_label_fa: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LargeFilesReport {
    pub items: Vec<LargeFileItem>,
    pub total_bytes: u64,
    pub scanned_roots: Vec<String>,
    pub duration_ms: u64,
}

fn collect_installed_display_names() -> Vec<String> {
    let mut names = Vec::new();
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    for (hive, path) in [
        (&hkcu, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
        (&hklm, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
        (&hklm, r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"),
    ] {
        if let Ok(base) = hive.open_subkey_with_flags(path, KEY_READ) {
            for sub in base.enum_keys().flatten() {
                if let Ok(k) = base.open_subkey_with_flags(&sub, KEY_READ) {
                    if let Ok(dn) = k.get_value::<String, _>("DisplayName") {
                        let low = dn.trim().to_lowercase();
                        if low.len() >= 3 {
                            names.push(low);
                        }
                    }
                }
            }
        }
    }
    names
}

fn is_loose_in_downloads_root(path: &Path) -> bool {
    let Some(parent) = path.parent() else {
        return false;
    };
    parent
        .file_name()
        .and_then(|n| n.to_str())
        .map(|n| n.eq_ignore_ascii_case("downloads"))
        .unwrap_or(false)
}

fn classify_large_file(path: &Path, ext: &str, name_low: &str) -> &'static str {
    if matches!(ext, "crdownload" | "part" | "opdownload" | "download" | "aria2") {
        return "incomplete";
    }
    if matches!(ext, "gguf" | "safetensors" | "onnx" | "pt" | "ckpt") {
        return "ai_model";
    }
    if matches!(ext, "vmdk" | "vdi" | "vhdx" | "avhdx" | "vhd" | "qcow2" | "ova" | "ovf" | "iso") {
        return "vm";
    }
    // Only loose `.exe` directly in the Downloads root (not inside extracted portable app folders!)
    // or `.exe` explicitly named setup/installer is classified as an installer.
    if matches!(ext, "msi" | "msix" | "msixbundle" | "appx" | "appxbundle")
        || (ext == "exe"
            && (name_low.contains("setup")
                || name_low.contains("install")
                || is_loose_in_downloads_root(path)))
    {
        return "installer";
    }
    if matches!(ext, "mp4" | "mkv" | "mov" | "avi" | "webm" | "wmv" | "m4v" | "flv") {
        return "video";
    }
    if matches!(ext, "zip" | "7z" | "rar" | "tar" | "gz" | "xz" | "zst" | "bz2") {
        return "archive";
    }
    "other"
}

fn match_installer_installed(file_stem_low: &str, installed_names: &[String]) -> bool {
    // Strip version digits and common suffixes like `setup`, `installer`, `x64`, `win64`
    let tokens: Vec<&str> = file_stem_low
        .split(|c: char| !c.is_ascii_alphabetic())
        .filter(|t| {
            t.len() >= 4
                && !matches!(
                    *t,
                    "setup"
                        | "installer"
                        | "install"
                        | "windows"
                        | "release"
                        | "final"
                        | "latest"
                        | "update"
                        | "portable"
                        | "official"
                        | "download"
                        | "client"
                        | "desktop"
                )
        })
        .collect();
    if tokens.is_empty() {
        return false;
    }
    let primary = tokens[0];
    installed_names.iter().any(|dn| {
        dn.split(|c: char| !c.is_ascii_alphanumeric())
            .any(|word| word == primary)
    })
}

pub fn scan_large_files(min_mb: u64, extra_folders: &[PathBuf]) -> LargeFilesReport {
    let start = Instant::now();
    let min_bytes = min_mb.max(10) * 1024 * 1024;
    let user = std::env::var("USERPROFILE").map(PathBuf::from).unwrap_or_default();
    let onedrive = std::env::var("OneDrive")
        .or_else(|_| std::env::var("OneDriveConsumer"))
        .unwrap_or_default()
        .to_lowercase();

    let mut roots = Vec::new();
    if !user.as_os_str().is_empty() {
        for sub in ["Downloads", "Desktop", "Documents", "Videos", "Pictures", "Music", "VirtualBox VMs"] {
            let p = user.join(sub);
            if p.exists() && p.is_dir() {
                roots.push(p);
            }
        }
        if !onedrive.is_empty() {
            let od = PathBuf::from(&onedrive);
            if od.exists() && od.is_dir() {
                roots.push(od);
            }
        }
    }
    for ef in extra_folders {
        if ef.exists() && ef.is_dir() {
            roots.push(ef.clone());
        }
    }
    let mut seen_roots = HashSet::new();
    roots.retain(|r| seen_roots.insert(r.to_string_lossy().to_lowercase()));

    let installed_names = collect_installed_display_names();
    let wsl_bases = crate::utils::disk_label::load_wsl_distro_bases();
    let mut items = Vec::new();
    let mut seen_files = HashSet::new();

    for root in &roots {
        let mut it = WalkDir::new(root)
            .max_depth(6)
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
            let sz = meta.len();
            let clean = strip_extended_path_prefix(p);
            let ext = clean
                .extension()
                .map(|e| e.to_string_lossy().to_lowercase())
                .unwrap_or_default();
            // Include incomplete downloads even if smaller (down to 1 MB)
            let is_incomplete = matches!(ext.as_str(), "crdownload" | "part" | "opdownload" | "download");
            if sz < min_bytes && !(is_incomplete && sz >= 1024 * 1024) {
                continue;
            }

            let p_str = clean.to_string_lossy().to_string();
            let low = p_str.to_lowercase();
            if !seen_files.insert(low.clone()) {
                continue;
            }

            let name = clean
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_else(|| p_str.clone());
            let name_low = name.to_lowercase();
            let stem_low = clean
                .file_stem()
                .map(|s| s.to_string_lossy().to_lowercase())
                .unwrap_or_default();

            let mtime = meta.modified().ok();
            let age_days = mtime
                .and_then(|t| SystemTime::now().duration_since(t).ok())
                .map(|d| d.as_secs() / 86400)
                .unwrap_or(0);
            let modified_at = mtime.map(|t| {
                let dt: DateTime<Utc> = t.into();
                dt.to_rfc3339_opts(SecondsFormat::Secs, true)
            });

            let category = classify_large_file(&clean, &ext, &name_low);
            let installer_installed = if category == "installer" {
                Some(match_installer_installed(&stem_low, &installed_names))
            } else {
                None
            };

            // Skip 0-local-byte OneDrive / cloud-only dehydrated placeholders
            const FILE_ATTRIBUTE_OFFLINE: u32 = 0x0000_1000;
            const FILE_ATTRIBUTE_RECALL_ON_OPEN: u32 = 0x0004_0000;
            const FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS: u32 = 0x0040_0000;
            const FILE_ATTRIBUTE_UNPINNED: u32 = 0x0010_0000;
            let attrs = meta.file_attributes();
            let already_cloud_only = (attrs
                & (FILE_ATTRIBUTE_OFFLINE
                    | FILE_ATTRIBUTE_RECALL_ON_OPEN
                    | FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS
                    | FILE_ATTRIBUTE_UNPINNED))
                != 0;
            if already_cloud_only {
                continue;
            }
            let onedrive_prefix = format!("{}\\", onedrive.trim_end_matches('\\'));
            let is_onedrive_local =
                !onedrive.is_empty() && low.starts_with(&onedrive_prefix);

            let verdict = if (category == "incomplete" && age_days >= 1)
                || (category == "installer" && installer_installed == Some(true))
            {
                SafetyVerdict::Safe
            } else {
                SafetyVerdict::CheckFirst {
                    reason_en: "Personal or user file — moves to Recycle Bin so you can recover it."
                        .to_string(),
                    reason_fa: "فایل شخصی/کاربری — به سطل بازیافت منتقل می‌شود تا قابل بازیابی باشد."
                        .to_string(),
                }
            };

            let (friendly_disk_label_en, friendly_disk_label_fa) =
                match crate::utils::disk_label::describe_virtual_disk_with_list(&p_str, &wsl_bases) {
                    Some((en, fa)) => (Some(en), Some(fa)),
                    None => (None, None),
                };

            items.push(LargeFileItem {
                id: format!("lf_{}", items.len()),
                path: p_str,
                name,
                extension: ext,
                size_bytes: sz,
                modified_at,
                age_days,
                category: category.to_string(),
                installer_already_installed: installer_installed,
                is_onedrive_local,
                verdict,
                friendly_disk_label_en,
                friendly_disk_label_fa,
            });
        }
    }

    items.sort_by_key(|a| std::cmp::Reverse(a.size_bytes));
    items.truncate(300);
    let total_bytes = items.iter().map(|i| i.size_bytes).sum();

    LargeFilesReport {
        items,
        total_bytes,
        scanned_roots: roots
            .iter()
            .map(|r| r.to_string_lossy().to_string())
            .collect(),
        duration_ms: start.elapsed().as_millis() as u64,
    }
}

/// Computes the full SHA-256 hash of a file in streaming 128KB chunks.
pub fn hash_file_sha256(path: &Path) -> Result<String, String> {
    let f = File::open(path).map_err(|e| format!("Failed opening {}: {e}", path.display()))?;
    let mut reader = BufReader::with_capacity(128 * 1024, f);
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 128 * 1024];
    loop {
        let n = reader
            .read(&mut buf)
            .map_err(|e| format!("Read error on {}: {e}", path.display()))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(format!("{:x}", hasher.finalize()))
}

/// Purge-grade Verified Move to External Drive / Folder:
/// 1. Validates source & destination (no protected paths, no symlinks, no overwrite)
/// 2. Copies file to destination directory
/// 3. Verifies exact file size AND full SHA-256 byte-for-byte hash match
/// 4. Moves original file to Recycle Bin (or deletes in test mode) ONLY after 100% hash match!
pub fn move_file_verified(
    src_path: &Path,
    dest_dir: &Path,
    trash_source: bool,
) -> Result<(String, u64, String), String> {
    let src = strip_extended_path_prefix(src_path);
    let dst_root = strip_extended_path_prefix(dest_dir);

    if !src.exists() || !src.is_file() {
        return Err("Source file does not exist.".to_string());
    }
    if is_system_protected_path(&src) || has_reparse_point_in_ancestry(&src) {
        return Err("Source file is protected or behind a symlink.".to_string());
    }
    if !dst_root.exists() || !dst_root.is_dir() {
        return Err("Destination folder does not exist.".to_string());
    }
    let fname = src
        .file_name()
        .ok_or_else(|| "Invalid source filename.".to_string())?;
    let dst_file = dst_root.join(fname);
    if dst_file.exists() {
        return Err(format!(
            "A file named '{}' already exists at the destination (never overwritten).",
            fname.to_string_lossy()
        ));
    }

    let src_file = File::open(&src)
        .map_err(|e| format!("Failed opening source {}: {e}", src.display()))?;
    let mut reader = BufReader::with_capacity(128 * 1024, src_file);

    // Atomic create_new(true) prevents TOCTOU overwrite if destination appeared concurrently.
    let dst_handle = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&dst_file)
        .map_err(|e| {
            if e.kind() == std::io::ErrorKind::AlreadyExists {
                format!(
                    "A file named '{}' already exists at the destination (never overwritten).",
                    fname.to_string_lossy()
                )
            } else {
                format!("Failed creating destination file: {e}")
            }
        })?;
    let mut writer = BufWriter::with_capacity(128 * 1024, dst_handle);
    let mut src_hasher = Sha256::new();
    let mut src_size: u64 = 0;
    let mut buf = [0u8; 128 * 1024];

    let copy_res: Result<(), String> = (|| {
        loop {
            let n = reader
                .read(&mut buf)
                .map_err(|e| format!("Read error during verified copy: {e}"))?;
            if n == 0 {
                break;
            }
            src_hasher.update(&buf[..n]);
            writer
                .write_all(&buf[..n])
                .map_err(|e| format!("Write error during verified copy: {e}"))?;
            src_size = src_size.saturating_add(n as u64);
        }
        writer
            .flush()
            .map_err(|e| format!("Flush error during verified copy: {e}"))?;
        if let Ok(inner) = writer.into_inner() {
            let _ = inner.sync_all();
        }
        Ok(())
    })();

    if let Err(e) = copy_res {
        let _ = fs::remove_file(&dst_file);
        return Err(e);
    }

    let src_hash = format!("{:x}", src_hasher.finalize());
    let dst_size = fs::metadata(&dst_file).map(|m| m.len()).unwrap_or(0);
    let dst_hash = hash_file_sha256(&dst_file)?;

    if dst_size != src_size || dst_hash != src_hash {
        let _ = fs::remove_file(&dst_file);
        return Err("Verification failed: destination SHA-256 checksum did not match source. Source was kept untouched.".to_string());
    }

    if trash_source {
        if let Err((_, e)) = move_user_selected_to_recycle_bin(&src) {
            return Err(format!(
                "Verified copy succeeded at '{}', but could not move original to Recycle Bin: {e}",
                dst_file.display()
            ));
        }
    } else {
        fs::remove_file(&src).map_err(|e| format!("Verified copy succeeded, failed removing source: {e}"))?;
    }

    Ok((dst_file.to_string_lossy().to_string(), src_size, dst_hash))
}

/// Offloads a local OneDrive file to cloud-only (Files On-Demand) natively via Win32 `SetFileAttributesW`
/// (`FILE_ATTRIBUTE_UNPINNED`, clearing `FILE_ATTRIBUTE_PINNED`) — zero external subprocess!
pub fn offload_onedrive_file(path: &Path) -> Result<(String, String), String> {
    use std::os::windows::ffi::OsStrExt;
    use windows::core::PCWSTR;
    use windows::Win32::Storage::FileSystem::{
        GetFileAttributesW, SetFileAttributesW, FILE_ATTRIBUTE_PINNED, FILE_ATTRIBUTE_UNPINNED,
        FILE_FLAGS_AND_ATTRIBUTES, INVALID_FILE_ATTRIBUTES,
    };

    let clean = strip_extended_path_prefix(path);
    if !clean.exists() || !clean.is_file() {
        return Err("File does not exist.".to_string());
    }
    let onedrive = std::env::var("OneDrive")
        .or_else(|_| std::env::var("OneDriveConsumer"))
        .unwrap_or_default()
        .trim_end_matches('\\')
        .to_lowercase();
    let onedrive_prefix = format!("{onedrive}\\");
    if onedrive.is_empty() || !clean.to_string_lossy().to_lowercase().starts_with(&onedrive_prefix) {
        return Err("File is not inside your OneDrive folder.".to_string());
    }

    let wide: Vec<u16> = clean
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let current = unsafe { GetFileAttributesW(PCWSTR(wide.as_ptr())) };
    if current == INVALID_FILE_ATTRIBUTES {
        return Err("Could not read file attributes for OneDrive offload.".to_string());
    }
    let updated = (current | FILE_ATTRIBUTE_UNPINNED.0) & !FILE_ATTRIBUTE_PINNED.0;
    let res = unsafe { SetFileAttributesW(PCWSTR(wide.as_ptr()), FILE_FLAGS_AND_ATTRIBUTES(updated)) };
    match res {
        Ok(()) => Ok((
            "Freed local space — file remains available in OneDrive On-Demand.".to_string(),
            "فضای محلی آزاد شد — فایل همچنان به‌صورت ابری در OneDrive در دسترس است.".to_string(),
        )),
        Err(e) => Err(format!("OneDrive offload failed: {e}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    #[test]
    fn test_move_file_verified_sha256_roundtrip() {
        let tmp = std::env::temp_dir().join(format!("winmedic_move_v_{}", Uuid::new_v4()));
        let src_dir = tmp.join("src");
        let dst_dir = tmp.join("dst");
        fs::create_dir_all(&src_dir).unwrap();
        fs::create_dir_all(&dst_dir).unwrap();

        let src_file = src_dir.join("archive.bin");
        let payload: Vec<u8> = (0..50_000).map(|i| (i % 251) as u8).collect();
        fs::write(&src_file, &payload).unwrap();

        let (dst_str, bytes, hash) = move_file_verified(&src_file, &dst_dir, false).unwrap();
        assert_eq!(bytes, 50_000);
        assert!(!hash.is_empty());
        assert!(!src_file.exists());
        assert_eq!(fs::read(&dst_str).unwrap(), payload);

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_match_installer_installed_rejects_short_false_positives() {
        let installed = vec![
            "visual studio code".to_string(),
            "7-zip 24.08".to_string(),
            "discord".to_string(),
        ];
        // Short 3-letter tokens like "app" or "pro" must NOT falsely match installed apps
        assert!(!match_installer_installed("app_v2_setup", &installed));
        assert!(!match_installer_installed("pro_tool_installer", &installed));
        // Exact word match on >= 4-letter product token succeeds
        assert!(!match_installer_installed("discordsetup", &installed));
        assert!(match_installer_installed("discord_setup_x64", &installed));
    }

    #[test]
    fn test_loose_downloads_exe_vs_extracted_portable_app() {
        assert_eq!(
            classify_large_file(
                Path::new(r"C:\Users\me\Downloads\SomeApp.exe"),
                "exe",
                "someapp.exe"
            ),
            "installer"
        );
        // Portable app inside an extracted subfolder must NOT be flagged as an installer!
        assert_eq!(
            classify_large_file(
                Path::new(r"C:\Users\me\Downloads\PortableTool\tool.exe"),
                "exe",
                "tool.exe"
            ),
            "other"
        );
        assert_eq!(
            classify_large_file(Path::new(r"D:\VMs\disk.avhdx"), "avhdx", "disk.avhdx"),
            "vm"
        );
    }
}
