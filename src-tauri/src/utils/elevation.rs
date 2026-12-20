use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use windows::core::PCWSTR;
use windows::Win32::UI::Shell::{IsUserAnAdmin, ShellExecuteW};
use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

/// Returns true if the current process has Administrator privileges.
pub fn is_elevated() -> bool {
    unsafe { IsUserAnAdmin().as_bool() }
}

fn to_wide(s: &OsStr) -> Vec<u16> {
    s.encode_wide().chain(std::iter::once(0)).collect()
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
