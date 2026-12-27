use windows::Win32::System::Power::{GetSystemPowerStatus, SYSTEM_POWER_STATUS};
use windows::Win32::System::SystemInformation::GetTickCount;
use windows::Win32::UI::Input::KeyboardAndMouse::{GetLastInputInfo, LASTINPUTINFO};

/// Minimum user inactivity (5 minutes) required before background idle cache checks run.
pub const DEFAULT_MIN_IDLE_MS: u64 = 5 * 60 * 1000;

/// Returns milliseconds since the user's last keyboard or mouse input via Win32 `GetLastInputInfo`.
pub fn user_idle_duration_ms() -> Option<u64> {
    let mut info = LASTINPUTINFO {
        cbSize: std::mem::size_of::<LASTINPUTINFO>() as u32,
        dwTime: 0,
    };
    let ok = unsafe { GetLastInputInfo(&mut info).as_bool() };
    if !ok {
        return None;
    }
    let now_tick = unsafe { GetTickCount() };
    Some(now_tick.wrapping_sub(info.dwTime) as u64)
}

/// Returns `true` when running on battery power (`ACLineStatus == 0`).
pub fn is_on_battery_power() -> bool {
    let mut sps = SYSTEM_POWER_STATUS::default();
    if unsafe { GetSystemPowerStatus(&mut sps).is_ok() } {
        sps.ACLineStatus == 0
    } else {
        false
    }
}

/// Returns `true` when the system reports an installed battery (`BatteryFlag != 128 && != 255`).
pub fn has_battery_hardware() -> bool {
    let mut sps = SYSTEM_POWER_STATUS::default();
    if unsafe { GetSystemPowerStatus(&mut sps).is_ok() } {
        sps.BatteryFlag != 128 && sps.BatteryFlag != 255
    } else {
        false
    }
}

/// Returns `true` only when the user has been idle for at least `min_idle_ms` AND is not on battery.
pub fn can_run_idle_background_check(min_idle_ms: u64) -> bool {
    if is_on_battery_power() {
        return false;
    }
    user_idle_duration_ms()
        .map(|idle| idle >= min_idle_ms)
        .unwrap_or(false)
}
