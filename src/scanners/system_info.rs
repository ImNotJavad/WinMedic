use crate::models::SystemOverview;
use crate::utils::backup::load_eventlog_baseline;
use crate::utils::elevation::is_elevated;
use crate::utils::fs_utils::get_drive_space;
use sysinfo::{CpuRefreshKind, MemoryRefreshKind, RefreshKind, System};
use windows::Win32::System::SystemInformation::GetTickCount64;
use winreg::enums::HKEY_LOCAL_MACHINE;
use winreg::RegKey;

pub fn check_pending_reboot() -> bool {
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);

    if hklm
        .open_subkey(r"SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending")
        .is_ok()
    {
        return true;
    }

    if hklm
        .open_subkey(r"SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired")
        .is_ok()
    {
        return true;
    }

    if let Ok(sm) = hklm.open_subkey(r"SYSTEM\CurrentControlSet\Control\Session Manager") {
        if let Ok(val) = sm.get_value::<Vec<String>, _>("PendingFileRenameOperations") {
            if !val.is_empty() {
                return true;
            }
        }
    }

    false
}

pub fn read_windows_version() -> (String, String, String) {
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    if let Ok(cv) = hklm.open_subkey(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion") {
        let mut product_name: String = cv
            .get_value("ProductName")
            .unwrap_or_else(|_| "Windows".to_string());
        let display_ver: String = cv
            .get_value("DisplayVersion")
            .or_else(|_| cv.get_value("ReleaseId"))
            .unwrap_or_else(|_| "".to_string());
        let build_str: String = cv
            .get_value("CurrentBuildNumber")
            .unwrap_or_else(|_| "0".to_string());
        let ubr: u32 = cv.get_value("UBR").unwrap_or(0);

        let build_num: u32 = build_str.parse().unwrap_or(0);
        if build_num >= 22000 && product_name.contains("Windows 10") {
            product_name = product_name.replace("Windows 10", "Windows 11");
        }

        let full_build = if ubr > 0 {
            format!("{build_str}.{ubr}")
        } else {
            build_str
        };

        return (product_name, display_ver, full_build);
    }

    (
        System::name().unwrap_or_else(|| "Windows".to_string()),
        System::os_version().unwrap_or_default(),
        String::new(),
    )
}

pub fn collect_system_overview(last_scan_at: Option<String>) -> SystemOverview {
    let sys = System::new_with_specifics(
        RefreshKind::nothing()
            .with_memory(MemoryRefreshKind::everything())
            .with_cpu(CpuRefreshKind::nothing()),
    );

    let (os_name, os_version, os_build) = read_windows_version();
    let hostname = System::host_name().unwrap_or_else(|| "Windows-PC".to_string());
    let cpu_brand = sys
        .cpus()
        .first()
        .map(|c| c.brand().trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "Unknown CPU".to_string());
    let cpu_cores = sys.cpus().len();
    let total_ram_bytes = sys.total_memory();
    let used_ram_bytes = sys.used_memory();
    let uptime_seconds = unsafe { GetTickCount64() / 1000 };
    let sys_drive = format!(
        "{}\\",
        std::env::var("SystemDrive").unwrap_or_else(|_| "C:".to_string())
    );
    let (system_drive_total_bytes, system_drive_free_bytes) = get_drive_space(&sys_drive);

    SystemOverview {
        hostname,
        os_name,
        os_version,
        os_build,
        cpu_brand,
        cpu_cores,
        total_ram_bytes,
        used_ram_bytes,
        uptime_seconds,
        system_drive_total_bytes,
        system_drive_free_bytes,
        is_admin: is_elevated(),
        pending_reboot: check_pending_reboot(),
        last_scan_at,
        eventlog_baseline_at: load_eventlog_baseline(),
    }
}
