use crate::automation::settings::WinMedicSettings;
use chrono::{DateTime, Duration as ChronoDuration, Utc};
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

/// Returns `true` only when the user has been idle for at least `min_idle_ms` AND is not on battery.
pub fn can_run_idle_background_check(min_idle_ms: u64) -> bool {
    if is_on_battery_power() {
        return false;
    }
    user_idle_duration_ms()
        .map(|idle| idle >= min_idle_ms)
        .unwrap_or(false)
}

/// Evaluates whether a daily reminder may be displayed at `now_utc`:
/// - Respects user Snooze (`reminders_snoozed_until`)
/// - Enforces at most 1 reminder per 24 hours (`last_reminder_sent_at`)
pub fn can_send_reminder(settings: &WinMedicSettings, now_utc: DateTime<Utc>) -> bool {
    if let Some(ref snooze_iso) = settings.reminders_snoozed_until {
        if let Ok(until) = DateTime::parse_from_rfc3339(snooze_iso) {
            if now_utc < until.with_timezone(&Utc) {
                return false;
            }
        }
    }
    if let Some(ref last_iso) = settings.last_reminder_sent_at {
        if let Ok(last) = DateTime::parse_from_rfc3339(last_iso) {
            if now_utc.signed_duration_since(last.with_timezone(&Utc)) < ChronoDuration::hours(24) {
                return false;
            }
        }
    }
    true
}

pub fn snooze_until_iso(now_utc: DateTime<Utc>, hours: i64) -> String {
    (now_utc + ChronoDuration::hours(hours.max(1))).to_rfc3339()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_reminder_cooldown_and_snooze_policy() {
        let now = Utc::now();
        let mut s = WinMedicSettings::default();
        assert!(can_send_reminder(&s, now));

        // Snoozed 24h into the future -> blocked
        s.reminders_snoozed_until = Some(snooze_until_iso(now, 24));
        assert!(!can_send_reminder(&s, now));
        assert!(can_send_reminder(&s, now + ChronoDuration::hours(25)));

        // Clear snooze, set last reminder 6h ago -> blocked (max 1/day)
        s.reminders_snoozed_until = None;
        s.last_reminder_sent_at = Some((now - ChronoDuration::hours(6)).to_rfc3339());
        assert!(!can_send_reminder(&s, now));
        assert!(can_send_reminder(&s, now + ChronoDuration::hours(20)));
    }
}
