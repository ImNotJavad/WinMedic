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
    let caps = winmedic_platform::detect_windows_capabilities();
    if caps.os_build > 0 {
        return (
            caps.os_name.clone(),
            caps.display_version.clone(),
            caps.full_build_string(),
        );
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

    let caps = winmedic_platform::detect_windows_capabilities();
    let (os_name, os_version, os_build) = if caps.os_build > 0 {
        (
            caps.os_name.clone(),
            caps.display_version.clone(),
            caps.full_build_string(),
        )
    } else {
        read_windows_version()
    };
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
        os_arch: caps.arch_label,
        is_win11: caps.is_win11,
        is_server: caps.is_server,
        webview2_version: caps.webview2_version,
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
