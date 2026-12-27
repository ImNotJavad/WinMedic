use crate::models::ActionLogEntry;
use crate::utils::backup::append_action_log;
use crate::utils::cmd_utils::run_silent_with_timeout;
use crate::utils::elevation::is_elevated;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::PathBuf;
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HibernationStatus {
    pub enabled: bool,
    pub hiberfil_bytes: u64,
    pub hiberfil_path: String,
    pub is_admin: bool,
}

/// Reads `hiberfil.sys` size without requiring Administrator privileges.
pub fn query_hibernation_status() -> HibernationStatus {
    let sys_drv = std::env::var("SystemDrive")
        .map(|d| format!("{}\\", d.trim().trim_end_matches('\\')))
        .unwrap_or_else(|_| r"C:\".to_string());
    let hiber_path = PathBuf::from(&sys_drv).join("hiberfil.sys");
    let hiberfil_bytes = fs::metadata(&hiber_path).map(|m| m.len()).unwrap_or(0);
    HibernationStatus {
        enabled: hiberfil_bytes > 0,
        hiberfil_bytes,
        hiberfil_path: hiber_path.to_string_lossy().to_string(),
        is_admin: is_elevated(),
    }
}

/// Switches Windows Hibernation mode via official `powercfg.exe`:
/// - `"off"`: `powercfg.exe /hibernate off` (reclaims 100% of `hiberfil.sys`; turns off Fast Startup)
/// - `"reduced"`: `powercfg.exe /h /type reduced` (shrinks `hiberfil.sys` ~40% while keeping Fast Startup)
/// - `"on"`: `powercfg.exe /hibernate on` (re-enables full hibernation & Fast Startup)
pub fn set_hibernation_mode(mode: &str) -> Result<(String, String), String> {
    let m = mode.trim().to_lowercase();
    let args: &[&str] = match m.as_str() {
        "off" => &["/hibernate", "off"],
        "reduced" => &["/h", "/type", "reduced"],
        "on" => &["/hibernate", "on"],
        other => return Err(format!("Unsupported hibernation mode: {other}")),
    };
    if !is_elevated() {
        return Err("ADMIN_REQUIRED: Administrator privileges are required for powercfg.".to_string());
    }

    let res = run_silent_with_timeout("powercfg.exe", args, 15_000)?;
    if !res.success {
        return Err(format!(
            "powercfg failed (exit {}): {}",
            res.exit_code,
            res.stderr.trim()
        ));
    }

    let (msg_en, msg_fa) = match m.as_str() {
        "off" => (
            "Hibernation turned OFF via Windows powercfg — hiberfil.sys removed. You can re-enable anytime in Settings.".to_string(),
            "قابلیت Hibernation با دستور رسمی powercfg خاموش و فایل hiberfil.sys حذف شد. هر زمان خواستید از تنظیمات دوباره روشن کنید.".to_string(),
        ),
        "reduced" => (
            "Hibernation set to Reduced mode (~40% smaller hiberfil.sys, Fast Startup preserved).".to_string(),
            "حالت فشرده Hibernation فعال شد (کاهش حدود ۴۰٪ حجم با حفظ Fast Startup).".to_string(),
        ),
        _ => (
            "Hibernation turned ON via Windows powercfg (Fast Startup restored).".to_string(),
            "قابلیت Hibernation مجدداً روشن شد (Fast Startup فعال شد).".to_string(),
        ),
    };

    append_action_log(ActionLogEntry {
        id: Uuid::new_v4().to_string(),
        timestamp: Utc::now().to_rfc3339(),
        action_type: "hibernation_mode".to_string(),
        summary_en: msg_en.clone(),
        summary_fa: msg_fa.clone(),
        success: true,
        freed_bytes: 0,
        items_affected: 1,
        details: format!("powercfg.exe {}", args.join(" ")),
    });

    Ok((msg_en, msg_fa))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_hibernation_rejects_invalid_mode_without_mutating() {
        let err = set_hibernation_mode("invalid_xyz").unwrap_err();
        assert!(err.contains("Unsupported hibernation mode"));
        let status = query_hibernation_status();
        assert!(status.hiberfil_path.to_lowercase().ends_with("hiberfil.sys"));
    }
}
