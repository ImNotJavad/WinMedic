use crate::index::system_data::SystemDataItem;
use crate::index::{DiskOverviewBreakdown, StorageSegment};
use crate::models::SystemOverview;
use crate::safety::verdict::SafetyVerdict;
use crate::scanners::steam_games::{SteamGameItem, SteamGamesReport};

/// Synthetic read-only demo dataset for `--demo` mode (screen recordings, screenshots, safe demos).
/// Never reads or mutates any real file, registry key, or setting on the host PC.
pub fn demo_system_overview() -> SystemOverview {
    let gb = 1024u64 * 1024 * 1024;
    SystemOverview {
        hostname: "WINMEDIC-DEMO".to_string(),
        os_name: "Windows 11 Pro".to_string(),
        os_version: "25H2 (Demo Mode)".to_string(),
        os_build: "26200".to_string(),
        os_arch: "x64".to_string(),
        is_win11: true,
        is_server: false,
        webview2_version: Some("132.0.0.0".to_string()),
        cpu_brand: "AMD Ryzen 7 7840U (Demo)".to_string(),
        cpu_cores: 16,
        total_ram_bytes: 32 * gb,
        used_ram_bytes: 14 * gb,
        uptime_seconds: 12_400,
        system_drive_total_bytes: 512 * gb,
        system_drive_free_bytes: 68 * gb,
        is_admin: false,
        pending_reboot: false,
        last_scan_at: None,
        eventlog_baseline_at: None,
    }
}

pub fn demo_disk_breakdown() -> DiskOverviewBreakdown {
    let gb = 1024u64 * 1024 * 1024;
    let total = 512 * gb;
    let free = 68 * gb;
    let used = total - free;
    let pct = |b: u64| ((b as f64 / total as f64) * 100.0) as f32;
    let other = used - (18 + 16 + 46 + 4) * gb;

    DiskOverviewBreakdown {
        drive_root: r"C:\".to_string(),
        total_bytes: total,
        free_bytes: free,
        used_bytes: used,
        trash_bytes: 4 * gb,
        safe_reclaimable_bytes: 34 * gb,
        total_reclaimable_bytes: 52 * gb,
        segments: vec![
            StorageSegment {
                key: "caches".to_string(),
                label_en: "App & Browser Caches".to_string(),
                label_fa: "کش برنامه‌ها و مرورگرها".to_string(),
                bytes: 18 * gb,
                percent: pct(18 * gb),
            },
            StorageSegment {
                key: "dev".to_string(),
                label_en: "Dev & AI Toolchains".to_string(),
                label_fa: "کش توسعه و هوش مصنوعی".to_string(),
                bytes: 16 * gb,
                percent: pct(16 * gb),
            },
            StorageSegment {
                key: "system".to_string(),
                label_en: "System Data".to_string(),
                label_fa: "داده‌های سیستمی".to_string(),
                bytes: 46 * gb,
                percent: pct(46 * gb),
            },
            StorageSegment {
                key: "trash".to_string(),
                label_en: "Recycle Bin".to_string(),
                label_fa: "سطل بازیافت".to_string(),
                bytes: 4 * gb,
                percent: pct(4 * gb),
            },
            StorageSegment {
                key: "other".to_string(),
                label_en: "Apps & Personal Files".to_string(),
                label_fa: "برنامه‌ها و فایل‌های شخصی".to_string(),
                bytes: other,
                percent: pct(other),
            },
            StorageSegment {
                key: "free".to_string(),
                label_en: "Free Space".to_string(),
                label_fa: "فضای آزاد".to_string(),
                bytes: free,
                percent: pct(free),
            },
        ],
        system_data_items: vec![
            SystemDataItem {
                id: "sys_winsxs".to_string(),
                name_en: "Windows Component Store (WinSxS)".to_string(),
                name_fa: "انبار کامپوننت ویندوز (WinSxS)".to_string(),
                path_or_cmd: "DISM /Online /Cleanup-Image /StartComponentCleanup".to_string(),
                size_bytes: 14 * gb,
                reclaimable_hint_bytes: 6 * gb,
                verdict: SafetyVerdict::CheckFirst {
                    reason_en: "Managed safely via official DISM component cleanup.".to_string(),
                    reason_fa: "پاک‌سازی ایمن از طریق دستور رسمی DISM.".to_string(),
                },
                explanation_en: "Superseded Windows Update components reclaimable via DISM.".to_string(),
                explanation_fa: "بسته‌های قدیمی Windows Update قابل پاک‌سازی با DISM.".to_string(),
                action_kind: "dism_cleanup".to_string(),
            },
            SystemDataItem {
                id: "sys_hiber_page".to_string(),
                name_en: "Hibernation (hiberfil.sys)".to_string(),
                name_fa: "فایل هایبرنیت (hiberfil.sys)".to_string(),
                path_or_cmd: r"C:\hiberfil.sys".to_string(),
                size_bytes: 12 * gb,
                reclaimable_hint_bytes: 12 * gb,
                verdict: SafetyVerdict::CheckFirst {
                    reason_en: "Turn off or reduce via Windows powercfg.".to_string(),
                    reason_fa: "خاموش‌کردن یا فشرده‌سازی با دستور رسمی powercfg.".to_string(),
                },
                explanation_en: "Hidden hibernation file — can be reduced (~40%) or turned off in Settings.".to_string(),
                explanation_fa: "فایل مخفی Hibernation — قابل کاهش (~۴۰٪) یا خاموش‌کردن از تنظیمات.".to_string(),
                action_kind: "reduce_hiber".to_string(),
            },
        ],
        inaccessible_dirs_count: 0,
        inaccessible_dirs_sample: vec![],
        is_indexed: true,
        indexed_at: Some("2026-12-26T22:00:00Z".to_string()),
    }
}

pub fn demo_steam_games() -> SteamGamesReport {
    let gb = 1024u64 * 1024 * 1024;
    SteamGamesReport {
        steam_detected: true,
        library_count: 2,
        total_reclaimable_bytes: 128 * gb,
        unplayed_games: vec![
            SteamGameItem {
                app_id: "1091500".to_string(),
                name: "Cyber Demo 2099".to_string(),
                size_bytes: 76 * gb,
                install_path: r"D:\SteamLibrary\steamapps\common\CyberDemo".to_string(),
                last_played_epoch: Some(1_700_000_000),
                days_since_played: Some(142),
                never_played: false,
            },
            SteamGameItem {
                app_id: "1245620".to_string(),
                name: "Elden Backlog".to_string(),
                size_bytes: 52 * gb,
                install_path: r"C:\Program Files (x86)\Steam\steamapps\common\EldenBacklog".to_string(),
                last_played_epoch: None,
                days_since_played: None,
                never_played: true,
            },
        ],
    }
}
