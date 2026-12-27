use serde::{Deserialize, Serialize};
use std::ffi::OsStr;
use std::fs;
use std::os::windows::ffi::OsStrExt;
use uuid::Uuid;
use windows::core::PCWSTR;
use windows::Win32::Foundation::CloseHandle;
use windows::Win32::System::Threading::{WaitForSingleObject, INFINITE};
use windows::Win32::UI::Shell::{
    IsUserAnAdmin, ShellExecuteExW, ShellExecuteW, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW,
};
use windows::Win32::UI::WindowsAndMessaging::{SW_HIDE, SW_SHOWNORMAL};

pub const ALLOWED_ELEVATED_OPS: &[&str] = &[
    "flush_standby",
    "take_ownership",
    "compact_wsl",
    "apply_debloat_admin",
    "hibernation_mode",
];

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ElevatedOpResult {
    pub success: bool,
    pub message_en: String,
    pub message_fa: String,
    #[serde(default)]
    pub freed_bytes: u64,
    #[serde(default)]
    pub details: String,
}

/// Returns true if the current process has Administrator privileges.
pub fn is_elevated() -> bool {
    unsafe { IsUserAnAdmin().as_bool() }
}

fn to_wide(s: &OsStr) -> Vec<u16> {
    s.encode_wide().chain(std::iter::once(0)).collect()
}

fn quote_win_arg(arg: &str) -> String {
    let escaped = arg.replace('"', "\\\"");
    format!("\"{escaped}\"")
}

/// Attempts to relaunch the current executable elevated via UAC (`runas`).
pub fn relaunch_as_admin() -> Result<(), String> {
    let exe_path = std::env::current_exe().map_err(|e| format!("Failed to locate executable: {e}"))?;
    let verb = to_wide(OsStr::new("runas"));
    let file = to_wide(exe_path.as_os_str());

    let result = unsafe {
        ShellExecuteW(
            None,
            PCWSTR(verb.as_ptr()),
            PCWSTR(file.as_ptr()),
            PCWSTR::null(),
            PCWSTR::null(),
            SW_SHOWNORMAL,
        )
    };

    if (result.0 as isize) > 32 {
        Ok(())
    } else {
        Err(format!(
            "UAC elevation request was cancelled or failed (code: {})",
            result.0 as isize
        ))
    }
}

/// Executes a single allowlisted privileged operation via On-Demand UAC (`ShellExecuteExW` + `runas`)
/// without requiring the entire desktop GUI to restart as Administrator.
pub fn run_elevated_operation(op: &str, arg: Option<&str>) -> Result<ElevatedOpResult, String> {
    if !ALLOWED_ELEVATED_OPS.contains(&op) {
        return Err(format!("Unsupported elevated operation: {op}"));
    }

    let exe_path =
        std::env::current_exe().map_err(|e| format!("Failed to locate executable: {e}"))?;
    let out_path = std::env::temp_dir().join(format!("winmedic_elev_{}.json", Uuid::new_v4()));
    let out_str = out_path.to_string_lossy().to_string();

    let mut params = format!("--elevated-op {op}");
    if let Some(a) = arg {
        if !a.trim().is_empty() {
            params.push(' ');
            params.push_str("--arg ");
            params.push_str(&quote_win_arg(a.trim()));
        }
    }
    params.push(' ');
    params.push_str("--out ");
    params.push_str(&quote_win_arg(&out_str));

    let verb = to_wide(OsStr::new("runas"));
    let file = to_wide(exe_path.as_os_str());
    let params_w = to_wide(OsStr::new(&params));

    let mut sei = SHELLEXECUTEINFOW {
        cbSize: std::mem::size_of::<SHELLEXECUTEINFOW>() as u32,
        fMask: SEE_MASK_NOCLOSEPROCESS,
        lpVerb: PCWSTR(verb.as_ptr()),
        lpFile: PCWSTR(file.as_ptr()),
        lpParameters: PCWSTR(params_w.as_ptr()),
        nShow: SW_HIDE.0,
        ..Default::default()
    };

    if let Err(e) = unsafe { ShellExecuteExW(&mut sei) } {
        let _ = fs::remove_file(&out_path);
        return Err(format!("UAC elevation was cancelled or denied: {e}"));
    }

    if !sei.hProcess.is_invalid() {
        // Wait up to 90s for compact_wsl / takeown / icacls
        let wait_ms = if op == "compact_wsl" { INFINITE } else { 90_000 };
        unsafe {
            let _ = WaitForSingleObject(sei.hProcess, wait_ms);
            let _ = CloseHandle(sei.hProcess);
        }
    }

    let raw = fs::read_to_string(&out_path);
    let _ = fs::remove_file(&out_path);
    match raw {
        Ok(json_str) => serde_json::from_str::<ElevatedOpResult>(json_str.trim_start_matches('\u{feff}'))
            .map_err(|e| format!("Failed parsing elevated result: {e}")),
        Err(_) => Err("Elevated helper exited without writing a result (UAC cancelled or failed).".to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_run_elevated_operation_rejects_unknown_op() {
        let err = run_elevated_operation("arbitrary_cmd", None).unwrap_err();
        assert!(err.contains("Unsupported elevated operation"));
    }
}
