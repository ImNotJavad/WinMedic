use std::path::Path;
use winreg::enums::{HKEY_CURRENT_USER, KEY_READ};
use winreg::RegKey;

/// Reads registered WSL2 distribution `(DistributionName, BasePath)` pairs from `HKCU\...\Lxss`.
pub fn load_wsl_distro_bases() -> Vec<(String, String)> {
    let mut out = Vec::new();
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let Ok(lxss) = hkcu.open_subkey_with_flags(
        r"Software\Microsoft\Windows\CurrentVersion\Lxss",
        KEY_READ,
    ) else {
        return out;
    };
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
        out.push((name, base));
    }
    out
}

/// Returns human-friendly bilingual labels `(en, fa)` for virtual disk files (`.vhdx` / `.avhdx`)
/// so users know what owns huge virtual disk files (WSL2 distro, Docker Desktop, Hyper-V checkpoint).
/// Strictly read-only — never modifies or deletes any virtual disk.
pub fn describe_virtual_disk_with_list(
    full_path: &str,
    wsl_distros: &[(String, String)],
) -> Option<(String, String)> {
    let p = Path::new(full_path);
    let name = p.file_name()?.to_str()?;
    let name_low = name.to_lowercase();
    let path_low = full_path.replace('/', "\\").to_lowercase();

    if name_low.ends_with(".avhdx") {
        return Some((
            "Hyper-V Checkpoint Disk (manage in Hyper-V Manager)".to_string(),
            "نقطه بازیابی Hyper-V (مدیریت از طریق Hyper-V Manager)".to_string(),
        ));
    }
    if !name_low.ends_with(".vhdx") {
        return None;
    }
    if name_low == "docker_data.vhdx" || path_low.contains(r"\docker\wsl\") {
        return Some((
            "Docker Desktop Virtual Disk (compact in Dev & AI -> Docker & WSL2)".to_string(),
            "دیسک مجازی Docker Desktop (قابل فشرده‌سازی در تب Dev & AI)".to_string(),
        ));
    }
    for (distro, base_raw) in wsl_distros {
        let clean_base = base_raw
            .strip_prefix(r"\\?\")
            .unwrap_or(base_raw)
            .replace('/', "\\")
            .trim_end_matches('\\')
            .to_lowercase();
        if !clean_base.is_empty() && path_low.starts_with(&format!("{clean_base}\\")) {
            return Some((
                format!("{distro} (WSL2) Virtual Disk — compact in Dev & AI"),
                format!("دیسک مجازی {distro} (WSL2) — قابل فشرده‌سازی در تب Dev & AI"),
            ));
        }
    }
    None
}

pub fn describe_virtual_disk(full_path: &str) -> Option<(String, String)> {
    let wsl = load_wsl_distro_bases();
    describe_virtual_disk_with_list(full_path, &wsl)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_describe_virtual_disk_variants() {
        let wsl = vec![(
            "Ubuntu-24.04".to_string(),
            r"\\?\C:\Users\me\AppData\Local\Packages\Ubuntu\LocalState".to_string(),
        )];

        let (en_d, _) = describe_virtual_disk_with_list(
            r"C:\Users\me\AppData\Local\Docker\wsl\disk\docker_data.vhdx",
            &wsl,
        )
        .unwrap();
        assert!(en_d.contains("Docker Desktop"));

        let (en_w, fa_w) = describe_virtual_disk_with_list(
            r"C:\Users\me\AppData\Local\Packages\Ubuntu\LocalState\ext4.vhdx",
            &wsl,
        )
        .unwrap();
        assert!(en_w.contains("Ubuntu-24.04"));
        assert!(fa_w.contains("Ubuntu-24.04"));

        let (en_h, _) = describe_virtual_disk_with_list(
            r"D:\VMs\Win11_Snapshot.avhdx",
            &wsl,
        )
        .unwrap();
        assert!(en_h.contains("Hyper-V"));

        assert!(describe_virtual_disk_with_list(r"C:\Users\me\Downloads\movie.mkv", &wsl).is_none());
    }
}
