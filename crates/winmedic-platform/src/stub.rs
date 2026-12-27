//! Non-Windows PAL scaffold.
//! Reserved for future Linux (`systemd`, `/proc`, FreeDesktop Trash, `pkexec`)
//! and macOS (`launchctl`, `IOKit`, `tmutil`, `~/.Trash`) backends behind `crate::traits`.

use winmedic_core::capabilities::{CpuArch, OsFamily, PlatformCapabilities, WindowsEditionKind};

pub fn detect_capabilities_stub() -> PlatformCapabilities {
    let os_family = if cfg!(target_os = "linux") {
        OsFamily::Linux
    } else if cfg!(target_os = "macos") {
        OsFamily::MacOs
    } else {
        OsFamily::Other
    };
    let arch = CpuArch::current();
    PlatformCapabilities {
        os_family,
        arch,
        arch_label: arch.display_label().to_string(),
        edition_kind: WindowsEditionKind::LegacyOrUnknown,
        os_name: std::env::consts::OS.to_string(),
        display_version: String::new(),
        os_build: 0,
        os_ubr: 0,
        is_win11: false,
        is_win10: false,
        is_server: false,
        is_arm64: arch == CpuArch::Arm64,
        has_registry: false,
        has_restore_points: false,
        has_classic_context_menu_tweak: false,
        has_modern_appx_context_menu: false,
        has_widgets_tweak: false,
        has_copilot_tweak: false,
        has_wsl2_support: false,
        has_battery: false,
        webview2_version: None,
    }
}

/// Stub for non-Windows targets: applies the exact same strict `https://` validation
/// before reporting that browser launch is only implemented on Windows.
pub fn open_external_url(url: &str) -> Result<(), String> {
    let _ = crate::validate_external_https_url(url)?;
    Err("External URL launch is only supported on Windows.".to_string())
}
