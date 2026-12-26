use crate::utils::cmd_utils::run_silent_with_timeout;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::fs;
use std::path::PathBuf;
use winreg::enums::{HKEY_CURRENT_USER, KEY_READ};
use winreg::RegKey;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DockerSummary {
    pub available: bool,
    pub images_reclaimable_bytes: u64,
    pub build_cache_reclaimable_bytes: u64,
    pub containers_reclaimable_bytes: u64,
    pub total_reclaimable_bytes: u64,
    pub note_en: String,
    pub note_fa: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WslDistroDisk {
    pub name: String,
    pub vhdx_path: String,
    pub size_bytes: u64,
    pub is_running: bool,
    pub compact_command: String,
}

fn parse_human_size(raw: &str) -> u64 {
    let cleaned = raw
        .split('(')
        .next()
        .unwrap_or(raw)
        .trim()
        .replace(',', "");
    if cleaned.is_empty() || cleaned == "0B" {
        return 0;
    }
    let idx = cleaned
        .find(|c: char| !c.is_ascii_digit() && c != '.')
        .unwrap_or(cleaned.len());
    let num: f64 = cleaned[..idx].parse().unwrap_or(0.0);
    let unit = cleaned[idx..].trim().to_uppercase();
    let mult = match unit.as_str() {
        "B" => 1.0,
        "KB" | "KIB" => 1024.0,
        "MB" | "MIB" => 1024.0 * 1024.0,
        "GB" | "GIB" => 1024.0 * 1024.0 * 1024.0,
        "TB" | "TIB" => 1024.0 * 1024.0 * 1024.0 * 1024.0,
        _ => 1.0,
    };
    (num * mult) as u64
}

/// Queries Docker Desktop reclaimable build cache & dangling images (`docker system df`).
/// NEVER touches or recommends pruning Docker Volumes!
pub fn scan_docker_summary() -> DockerSummary {
    let Ok(res) = run_silent_with_timeout("docker", &["system", "df", "--format", "json"], 3500)
    else {
        return DockerSummary {
            available: false,
            images_reclaimable_bytes: 0,
            build_cache_reclaimable_bytes: 0,
            containers_reclaimable_bytes: 0,
            total_reclaimable_bytes: 0,
            note_en: "Docker CLI is not running or not installed.".to_string(),
            note_fa: "Docker در حال اجرا نیست یا نصب نشده است.".to_string(),
        };
    };
    if !res.success {
        return DockerSummary {
            available: false,
            images_reclaimable_bytes: 0,
            build_cache_reclaimable_bytes: 0,
            containers_reclaimable_bytes: 0,
            total_reclaimable_bytes: 0,
            note_en: "Docker daemon is stopped — start Docker Desktop to inspect build cache."
                .to_string(),
            note_fa: "سرویس Docker خاموش است — برای بررسی کش بیلد، Docker Desktop را اجرا کنید."
                .to_string(),
        };
    }

    let mut images = 0u64;
    let mut build_cache = 0u64;
    let mut containers = 0u64;

    for line in res.stdout.lines() {
        let Ok(v) = serde_json::from_str::<Value>(line.trim()) else {
            continue;
        };
        let kind = v
            .get("Type")
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_lowercase();
        let reclaim = v
            .get("Reclaimable")
            .and_then(|x| x.as_str())
            .map(parse_human_size)
            .unwrap_or(0);
        if kind.contains("image") {
            images = reclaim;
        } else if kind.contains("build") {
            build_cache = reclaim;
        } else if kind.contains("container") {
            containers = reclaim;
        }
    }

    DockerSummary {
        available: true,
        images_reclaimable_bytes: images,
        build_cache_reclaimable_bytes: build_cache,
        containers_reclaimable_bytes: containers,
        total_reclaimable_bytes: images.saturating_add(build_cache),
        note_en: "Docker Volumes (database data) are strictly excluded and never pruned.".to_string(),
        note_fa: "Volumeهای Docker (دیتابیس‌ها) کاملاً محفوظ هستند و هرگز پاک نمی‌شوند.".to_string(),
    }
}

/// Validates that a VHDX path points to a supported WSL2 (`ext4.vhdx`) or Docker Desktop (`docker_data.vhdx`) disk.
pub fn is_supported_wsl_or_docker_vhdx(vhdx_path: &str) -> bool {
    let low = vhdx_path.trim().to_lowercase();
    low.ends_with(r"\ext4.vhdx")
        || low.ends_with("/ext4.vhdx")
        || low == "ext4.vhdx"
        || low.ends_with(r"\docker_data.vhdx")
        || low.ends_with("/docker_data.vhdx")
        || low == "docker_data.vhdx"
}

/// Discovers WSL2 `ext4.vhdx` virtual disks from `HKCU\Software\Microsoft\Windows\CurrentVersion\Lxss`
/// plus Docker Desktop VHDX disks (`docker_data.vhdx` / `data\ext4.vhdx`).
pub fn scan_wsl_disks() -> Vec<WslDistroDisk> {
    let mut running_set = std::collections::HashSet::new();
    if let Ok(res) = run_silent_with_timeout("wsl.exe", &["--list", "--running", "--quiet"], 2500) {
        if res.success {
            for line in res.stdout.lines() {
                let n = line.trim().trim_matches('\0');
                if !n.is_empty() {
                    running_set.insert(n.to_lowercase());
                }
            }
        }
    }

    let mut seen_paths = std::collections::HashSet::new();
    let mut disks = Vec::new();
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    if let Ok(lxss) = hkcu.open_subkey_with_flags(
        r"Software\Microsoft\Windows\CurrentVersion\Lxss",
        KEY_READ,
    ) {
        for guid in lxss.enum_keys().flatten() {
            let Ok(sub) = lxss.open_subkey_with_flags(&guid, KEY_READ) else {
                continue;
            };
            let Ok(name) = sub.get_value::<String, _>("DistributionName") else {
                continue;
            };
            let Ok(base) = sub.get_value::<String, _>("BasePath") else {
                continue;
            };
            let clean_base = base.strip_prefix(r"\\?\").unwrap_or(&base);
            let vhdx = PathBuf::from(clean_base).join("ext4.vhdx");
            if !vhdx.exists() {
                continue;
            }
            let sz = fs::metadata(&vhdx).map(|m| m.len()).unwrap_or(0);
            let vhdx_str = vhdx.to_string_lossy().to_string();
            seen_paths.insert(vhdx_str.to_lowercase());
            let is_running = running_set.contains(&name.to_lowercase());
            let compact_command =
                "WinMedic Native Win32 VirtDisk (wsl --shutdown + CompactVirtualDisk)".to_string();
            disks.push(WslDistroDisk {
                name,
                vhdx_path: vhdx_str,
                size_bytes: sz,
                is_running,
                compact_command,
            });
        }
    }

    // Also discover Docker Desktop virtual disks when not already registered in Lxss
    if let Ok(local) = std::env::var("LOCALAPPDATA") {
        let docker_candidates = [
            ("Docker Desktop Data", PathBuf::from(&local).join(r"Docker\wsl\disk\docker_data.vhdx")),
            ("Docker Desktop (legacy)", PathBuf::from(&local).join(r"Docker\wsl\data\ext4.vhdx")),
        ];
        for (label, vhdx) in docker_candidates {
            if !vhdx.exists() {
                continue;
            }
            let vhdx_str = vhdx.to_string_lossy().to_string();
            if !seen_paths.insert(vhdx_str.to_lowercase()) {
                continue;
            }
            let sz = fs::metadata(&vhdx).map(|m| m.len()).unwrap_or(0);
            let is_running = running_set.contains("docker-desktop")
                || running_set.contains("docker-desktop-data");
            disks.push(WslDistroDisk {
                name: label.to_string(),
                vhdx_path: vhdx_str,
                size_bytes: sz,
                is_running,
                compact_command: "WinMedic Native Win32 VirtDisk (wsl --shutdown + CompactVirtualDisk)".to_string(),
            });
        }
    }

    disks.sort_by_key(|a| std::cmp::Reverse(a.size_bytes));
    disks
}

/// Safely shuts down WSL and compacts a WSL2 `ext4.vhdx` file natively via Win32 `VirtDisk` API
/// (`OpenVirtualDisk` + `CompactVirtualDisk` with explicit V1 params) — zero PowerShell!
pub fn compact_wsl_vhdx(vhdx_path: &str) -> Result<(u64, u64, String), String> {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{CloseHandle, HANDLE};
    use windows::Win32::Storage::Vhd::{
        CompactVirtualDisk, OpenVirtualDisk, COMPACT_VIRTUAL_DISK_FLAG_NONE,
        COMPACT_VIRTUAL_DISK_PARAMETERS, COMPACT_VIRTUAL_DISK_PARAMETERS_0,
        COMPACT_VIRTUAL_DISK_PARAMETERS_0_0, COMPACT_VIRTUAL_DISK_VERSION_1,
        OPEN_VIRTUAL_DISK_FLAG_NONE, VIRTUAL_DISK_ACCESS_ALL, VIRTUAL_STORAGE_TYPE,
        VIRTUAL_STORAGE_TYPE_DEVICE_VHDX, VIRTUAL_STORAGE_TYPE_VENDOR_MICROSOFT,
    };

    let p = PathBuf::from(vhdx_path);
    if !p.exists() || !is_supported_wsl_or_docker_vhdx(vhdx_path) {
        return Err("Invalid WSL2 / Docker Desktop VHDX path (only ext4.vhdx and docker_data.vhdx are allowed).".to_string());
    }
    if !crate::utils::elevation::is_elevated() {
        return Err("Administrator privileges are required to compact WSL2 VHDX disks.".to_string());
    }
    let before = fs::metadata(&p).map(|m| m.len()).unwrap_or(0);

    // 1. Gracefully shutdown WSL2 so the VHDX is cleanly detached
    let _ = run_silent_with_timeout("wsl.exe", &["--shutdown"], 15_000);
    std::thread::sleep(std::time::Duration::from_secs(2));

    // 2. Compact natively via Win32 VirtDisk API
    let wide: Vec<u16> = OsStr::new(vhdx_path)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let storage_type = VIRTUAL_STORAGE_TYPE {
        DeviceId: VIRTUAL_STORAGE_TYPE_DEVICE_VHDX,
        VendorId: VIRTUAL_STORAGE_TYPE_VENDOR_MICROSOFT,
    };
    let mut handle = HANDLE::default();
    let open_status = unsafe {
        OpenVirtualDisk(
            &storage_type,
            PCWSTR(wide.as_ptr()),
            VIRTUAL_DISK_ACCESS_ALL,
            OPEN_VIRTUAL_DISK_FLAG_NONE,
            None,
            &mut handle,
        )
    };
    if open_status.0 != 0 {
        return Err(format!(
            "Win32 OpenVirtualDisk failed with error code {}",
            open_status.0
        ));
    }

    let compact_params = COMPACT_VIRTUAL_DISK_PARAMETERS {
        Version: COMPACT_VIRTUAL_DISK_VERSION_1,
        Anonymous: COMPACT_VIRTUAL_DISK_PARAMETERS_0 {
            Version1: COMPACT_VIRTUAL_DISK_PARAMETERS_0_0 { Reserved: 0 },
        },
    };
    let compact_status = unsafe {
        CompactVirtualDisk(
            handle,
            COMPACT_VIRTUAL_DISK_FLAG_NONE,
            Some(&compact_params),
            None,
        )
    };
    unsafe {
        let _ = CloseHandle(handle);
    }

    if compact_status.0 != 0 {
        return Err(format!(
            "Win32 CompactVirtualDisk failed with error code {}",
            compact_status.0
        ));
    }

    let after = fs::metadata(&p).map(|m| m.len()).unwrap_or(before);
    let reclaimed = before.saturating_sub(after);
    Ok((
        before,
        reclaimed,
        format!("Win32 VirtDisk compacted {} -> {} bytes", before, after),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_is_supported_wsl_or_docker_vhdx() {
        assert!(is_supported_wsl_or_docker_vhdx(r"C:\Users\me\AppData\Local\Docker\wsl\disk\docker_data.vhdx"));
        assert!(is_supported_wsl_or_docker_vhdx(r"C:\WSL\Ubuntu\ext4.vhdx"));
        assert!(!is_supported_wsl_or_docker_vhdx(r"C:\VMs\Windows11.vhdx"));
        assert!(!is_supported_wsl_or_docker_vhdx(r"C:\Temp\my_ext4.vhdx"));
    }
}
