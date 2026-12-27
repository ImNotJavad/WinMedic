use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use windows::core::PCWSTR;
use windows::Win32::UI::Shell::ShellExecuteW;
use windows::Win32::UI::WindowsAndMessaging::{
    MessageBoxW, IDYES, MB_ICONWARNING, MB_YESNO, SW_SHOWNORMAL,
};
use winmedic_core::capabilities::{CpuArch, PlatformCapabilities};
use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ};
use winreg::RegKey;

pub const WEBVIEW2_EVERGREEN_URL: &str = "https://go.microsoft.com/fwlink/p/?LinkId=2124703";
const WEBVIEW2_CLIENT_GUID: &str = "{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}";

/// Validates a WebView2 `pv` registry string, rejecting empty or `"0.0.0.0"` placeholders.
pub fn parse_webview2_version(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "0.0.0.0" {
        return None;
    }
    let has_nonzero_digit = trimmed.chars().any(|c| matches!(c, '1'..='9'));
    if !has_nonzero_digit {
        return None;
    }
    Some(trimmed.to_string())
}

/// Checks all 3 official Microsoft EdgeUpdate WebView2 Runtime registry paths
/// (HKLM WOW6432Node on x64, native HKLM on ARM64/x86, and per-user HKCU).
pub fn detect_webview2_runtime() -> Option<String> {
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);

    let candidates: [(&RegKey, String); 3] = [
        (
            &hklm,
            format!(r"SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate\Clients\{WEBVIEW2_CLIENT_GUID}"),
        ),
        (
            &hklm,
            format!(r"SOFTWARE\Microsoft\EdgeUpdate\Clients\{WEBVIEW2_CLIENT_GUID}"),
        ),
        (
            &hkcu,
            format!(r"Software\Microsoft\EdgeUpdate\Clients\{WEBVIEW2_CLIENT_GUID}"),
        ),
    ];

    for (hive, subkey) in candidates {
        if let Ok(key) = hive.open_subkey_with_flags(&subkey, KEY_READ) {
            if let Ok(pv) = key.get_value::<String, _>("pv") {
                if let Some(valid) = parse_webview2_version(&pv) {
                    return Some(valid);
                }
            }
        }
    }
    None
}

/// Reads raw Windows edition metadata `(product_name, display_version, build_num, ubr, installation_type)`.
pub fn read_windows_version_parts() -> (String, String, u32, u32, String) {
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    if let Ok(cv) = hklm.open_subkey_with_flags(
        r"SOFTWARE\Microsoft\Windows NT\CurrentVersion",
        KEY_READ,
    ) {
        let product_name: String = cv
            .get_value("ProductName")
            .unwrap_or_else(|_| "Windows".to_string());
        let display_ver: String = cv
            .get_value("DisplayVersion")
            .or_else(|_| cv.get_value("ReleaseId"))
            .unwrap_or_default();
        let build_str: String = cv
            .get_value("CurrentBuildNumber")
            .unwrap_or_else(|_| "0".to_string());
        let ubr: u32 = cv.get_value("UBR").unwrap_or(0);
        let install_type: String = cv
            .get_value("InstallationType")
            .unwrap_or_else(|_| "Client".to_string());
        let build_num: u32 = build_str.trim().parse().unwrap_or(0);
        return (product_name, display_ver, build_num, ubr, install_type);
    }
    ("Windows".to_string(), String::new(), 0, 0, "Client".to_string())
}

/// Detects full runtime capabilities for the host Windows 10 / 11 / Server (x64 or ARM64) system.
pub fn detect_windows_capabilities() -> PlatformCapabilities {
    let (product_name, display_ver, build_num, ubr, install_type) = read_windows_version_parts();
    let arch = CpuArch::current();
    let has_battery = crate::windows::idle_power::has_battery_hardware();
    let webview2 = detect_webview2_runtime();

    PlatformCapabilities::from_windows_info(
        &product_name,
        &display_ver,
        build_num,
        ubr,
        &install_type,
        arch,
        has_battery,
        webview2,
    )
}

fn to_wide(s: &str) -> Vec<u16> {
    OsStr::new(s)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

/// Verifies Microsoft Edge WebView2 Runtime is installed before launching Dioxus Desktop.
/// On older Windows 10 / Windows Server machines without WebView2, displays a helpful native
/// Win32 dialog offering to open the official Evergreen WebView2 download page instead of crashing.
/// Returns `true` if GUI launch may proceed, or `false` if WebView2 is missing.
pub fn ensure_webview2_or_prompt() -> bool {
    if detect_webview2_runtime().is_some() {
        return true;
    }

    let title = to_wide("WinMedic — WebView2 Runtime Required");
    let msg = to_wide(
        "Microsoft Edge WebView2 Runtime was not found on this Windows installation.\n\n\
         Windows 11 includes WebView2 by default, while some Windows 10 and Windows Server \
         machines require the free Microsoft WebView2 Evergreen Runtime for the desktop UI.\n\n\
         • Click YES to open Microsoft's official WebView2 download page.\n\
         • Click NO to exit (you can still run WinMedic headless CLI via `winmedic --help`).",
    );

    let choice = unsafe {
        MessageBoxW(
            None,
            PCWSTR(msg.as_ptr()),
            PCWSTR(title.as_ptr()),
            MB_YESNO | MB_ICONWARNING,
        )
    };
    if choice == IDYES {
        let verb = to_wide("open");
        let url = to_wide(WEBVIEW2_EVERGREEN_URL);
        unsafe {
            let _ = ShellExecuteW(
                None,
                PCWSTR(verb.as_ptr()),
                PCWSTR(url.as_ptr()),
                PCWSTR::null(),
                PCWSTR::null(),
                SW_SHOWNORMAL,
            );
        }
    }
    false
}

/// Opens a validated `https://` external URL in the user's default browser via `ShellExecuteW`.
/// Rejects non-HTTPS schemes (`http://`, `file://`, `javascript:`, etc.), embedded quotes,
/// NUL bytes, newlines, and whitespace/control characters.
pub fn open_external_url(url: &str) -> Result<(), String> {
    let valid = crate::validate_external_https_url(url)?;
    let verb = to_wide("open");
    let target = to_wide(valid);
    let result = unsafe {
        ShellExecuteW(
            None,
            PCWSTR(verb.as_ptr()),
            PCWSTR(target.as_ptr()),
            PCWSTR::null(),
            PCWSTR::null(),
            SW_SHOWNORMAL,
        )
    };
    if (result.0 as isize) > 32 {
        Ok(())
    } else {
        Err(format!(
            "Failed to open external URL in default browser (ShellExecuteW code: {}).",
            result.0 as isize
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_webview2_version_filters_placeholders() {
        assert_eq!(parse_webview2_version(""), None);
        assert_eq!(parse_webview2_version("   "), None);
        assert_eq!(parse_webview2_version("0.0.0.0"), None);
        assert_eq!(
            parse_webview2_version(" 131.0.2903.112 "),
            Some("131.0.2903.112".to_string())
        );
    }

    #[test]
    fn test_detect_windows_capabilities_live_host() {
        let caps = detect_windows_capabilities();
        assert!(caps.os_build >= 10240, "expected modern Windows 10/11/Server build");
        assert!(!caps.arch_label.is_empty());
        assert!(caps.has_registry);
    }
}
