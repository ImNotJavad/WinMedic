use std::fs;
use std::path::PathBuf;

/// Returns the per-user WinMedic application data directory (`%LOCALAPPDATA%\WinMedic` on Windows,
/// XDG/Library equivalents on Unix for future cross-platform PAL compatibility).
pub fn app_data_dir() -> PathBuf {
    #[cfg(windows)]
    let base = std::env::var("LOCALAPPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(|_| std::env::temp_dir());

    #[cfg(target_os = "macos")]
    let base = std::env::var("HOME")
        .map(|h| PathBuf::from(h).join("Library").join("Application Support"))
        .unwrap_or_else(|_| std::env::temp_dir());

    #[cfg(all(not(windows), not(target_os = "macos")))]
    let base = std::env::var("XDG_DATA_HOME")
        .map(PathBuf::from)
        .or_else(|_| std::env::var("HOME").map(|h| PathBuf::from(h).join(".local").join("share")))
        .unwrap_or_else(|_| std::env::temp_dir());

    let dir = base.join("WinMedic");
    let _ = fs::create_dir_all(&dir);
    dir
}
