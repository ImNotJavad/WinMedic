use crate::automation::settings::WinMedicSettings;
use chrono::{DateTime, Duration as ChronoDuration, Utc};

pub use winmedic_platform::idle_power::{
    can_run_idle_background_check, has_battery_hardware, is_on_battery_power,
    user_idle_duration_ms, DEFAULT_MIN_IDLE_MS,
};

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

        s.reminders_snoozed_until = Some(snooze_until_iso(now, 24));
        assert!(!can_send_reminder(&s, now));
        assert!(can_send_reminder(&s, now + ChronoDuration::hours(25)));

        s.reminders_snoozed_until = None;
        s.last_reminder_sent_at = Some((now - ChronoDuration::hours(6)).to_rfc3339());
        assert!(!can_send_reminder(&s, now));
        assert!(can_send_reminder(&s, now + ChronoDuration::hours(20)));
    }
}
