use std::path::{Path, PathBuf};
use winmedic_core::capabilities::PlatformCapabilities;

/// Filesystem safety & clipboard primitives implemented per OS.
pub trait PlatformFs {
    fn is_reparse_point(&self, path: &Path) -> bool;
    fn trusted_real_path(&self, path: &Path) -> Option<PathBuf>;
    fn delete_by_handle(&self, path: &Path, trusted_root: &Path) -> Result<(), String>;
    fn copy_to_clipboard(&self, text: &str) -> Result<(), String>;
}

/// Privilege detection and on-demand elevation primitives implemented per OS.
pub trait PlatformElevation {
    fn is_elevated(&self) -> bool;
    fn relaunch_elevated(&self) -> Result<(), String>;
}

/// Power, battery, and idle detection primitives implemented per OS.
pub trait PlatformPower {
    fn is_on_battery(&self) -> bool;
    fn has_battery(&self) -> bool;
    fn user_idle_ms(&self) -> Option<u64>;
}

/// Runtime environment & WebView host checks implemented per OS.
pub trait PlatformRuntime {
    fn capabilities(&self) -> PlatformCapabilities;
    fn webview_runtime_version(&self) -> Option<String>;
}

#[cfg(windows)]
pub struct WindowsPlatform;

#[cfg(windows)]
impl PlatformFs for WindowsPlatform {
    fn is_reparse_point(&self, path: &Path) -> bool {
        crate::guard_paths::is_reparse_point(path)
    }

    fn trusted_real_path(&self, path: &Path) -> Option<PathBuf> {
        crate::windows::safe_fs::trusted_real_path(path)
    }

    fn delete_by_handle(&self, path: &Path, trusted_root: &Path) -> Result<(), String> {
        crate::windows::safe_fs::delete_file_or_empty_dir_by_handle(path, trusted_root)
    }

    fn copy_to_clipboard(&self, text: &str) -> Result<(), String> {
        crate::windows::safe_fs::copy_text_to_clipboard(text)
    }
}

#[cfg(windows)]
impl PlatformElevation for WindowsPlatform {
    fn is_elevated(&self) -> bool {
        crate::windows::elevation::is_elevated()
    }

    fn relaunch_elevated(&self) -> Result<(), String> {
        crate::windows::elevation::relaunch_as_admin()
    }
}

#[cfg(windows)]
impl PlatformPower for WindowsPlatform {
    fn is_on_battery(&self) -> bool {
        crate::windows::idle_power::is_on_battery_power()
    }

    fn has_battery(&self) -> bool {
        crate::windows::idle_power::has_battery_hardware()
    }

    fn user_idle_ms(&self) -> Option<u64> {
        crate::windows::idle_power::user_idle_duration_ms()
    }
}

#[cfg(windows)]
impl PlatformRuntime for WindowsPlatform {
    fn capabilities(&self) -> PlatformCapabilities {
        crate::windows::env::detect_windows_capabilities()
    }

    fn webview_runtime_version(&self) -> Option<String> {
        crate::windows::env::detect_webview2_runtime()
    }
}
