pub mod app_paths;
pub mod guard_paths;
pub mod traits;

#[cfg(windows)]
pub mod windows;

#[cfg(not(windows))]
pub mod stub;

#[cfg(windows)]
pub use windows::{crash_log, disk_label, elevation, env, idle_power, safe_fs, single_instance};

#[cfg(windows)]
pub use windows::env::{
    detect_webview2_runtime, detect_windows_capabilities, ensure_webview2_or_prompt,
    open_external_url, read_windows_version_parts,
};

#[cfg(not(windows))]
pub use stub::open_external_url;

/// Validates that an external URL uses strict `https://` without control characters,
/// whitespace, quotes, or embedded credentials.
pub(crate) fn validate_external_https_url(url: &str) -> Result<&str, String> {
    if url.is_empty() {
        return Err("External URL cannot be empty.".to_string());
    }
    if url
        .chars()
        .any(|c| c.is_control() || c.is_whitespace() || matches!(c, '"' | '\'' | '`' | '<' | '>'))
    {
        return Err("External URL contains disallowed characters.".to_string());
    }
    let rest = url
        .strip_prefix("https://")
        .ok_or_else(|| "Only https:// external URLs are permitted.".to_string())?;
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') || authority.starts_with('.') {
        return Err("External URL must contain a valid host.".to_string());
    }
    Ok(url)
}
