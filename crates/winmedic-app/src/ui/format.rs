/// Formats bytes cleanly into B / KB / MB / GB / TB with consistent tabular precision.
pub fn format_bytes(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = KB * 1024.0;
    const GB: f64 = MB * 1024.0;
    const TB: f64 = GB * 1024.0;
    let b = bytes as f64;
    if b >= TB {
        format!("{:.2} TB", b / TB)
    } else if b >= GB {
        format!("{:.2} GB", b / GB)
    } else if b >= MB {
        format!("{:.1} MB", b / MB)
    } else if b >= KB {
        format!("{:.0} KB", b / KB)
    } else {
        format!("{bytes} B")
    }
}

pub fn format_bytes_signed(bytes: i64) -> String {
    let abs = bytes.unsigned_abs();
    let sign = if bytes > 0 {
        "+"
    } else if bytes < 0 {
        "-"
    } else {
        ""
    };
    format!("{sign}{}", format_bytes(abs))
}

pub fn short_timestamp(ts: &str) -> String {
    ts.chars().take(16).collect::<String>().replace('T', " ")
}

pub fn format_uptime(secs: u64, is_fa: bool) -> String {
    let days = secs / 86_400;
    let hours = (secs % 86_400) / 3600;
    let mins = (secs % 3600) / 60;
    if is_fa {
        if days > 0 {
            format!("{days} روز و {hours} ساعت")
        } else if hours > 0 {
            format!("{hours} ساعت و {mins} دقیقه")
        } else {
            format!("{mins} دقیقه")
        }
    } else if days > 0 {
        format!("{days}d {hours}h")
    } else if hours > 0 {
        format!("{hours}h {mins}m")
    } else {
        format!("{mins}m")
    }
}

pub fn pct_clamped(part: u64, total: u64) -> f64 {
    if total == 0 {
        0.0
    } else {
        ((part as f64 / total as f64) * 100.0).clamp(0.0, 100.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_short_timestamp_is_utf8_safe_on_multibyte_persian() {
        assert_eq!(short_timestamp("2026-12-26T09:41:15Z"), "2026-12-26 09:41");
        let fa = "تاریخ ۱۴۰۵/۱۰/۰۵ ساعت ۰۹:۴۱";
        let out = short_timestamp(fa);
        assert_eq!(out.chars().count(), 16);
    }
}
