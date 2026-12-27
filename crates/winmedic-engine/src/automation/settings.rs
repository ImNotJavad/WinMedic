use crate::models::IgnoreRule;
use crate::utils::fs_utils::app_data_dir;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WinMedicProfileBundle {
    #[serde(default = "default_profile_schema_version")]
    pub schema_version: u32,
    #[serde(default)]
    pub exported_at: String,
    pub settings: WinMedicSettings,
    #[serde(default)]
    pub ignore_rules: Vec<IgnoreRule>,
    #[serde(default)]
    pub applied_debloat_ids: Vec<String>,
}

fn default_profile_schema_version() -> u32 {
    1
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AutoCleanRule {
    pub id: String,
    pub artifact_kind_id: String,
    pub label_en: String,
    pub label_fa: String,
    pub min_age_days: u64,
    pub enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WinMedicSettings {
    #[serde(default = "default_theme")]
    pub theme: String,
    #[serde(default = "default_language")]
    pub language: String,
    #[serde(default)]
    pub high_contrast: bool,
    #[serde(default)]
    pub onboarding_completed: bool,
    #[serde(default)]
    pub tray_enabled: bool,
    #[serde(default)]
    pub explorer_context_menu: bool,
    #[serde(default)]
    pub low_space_alert_enabled: bool,
    #[serde(default = "default_low_space_gb")]
    pub low_space_threshold_gb: u64,
    #[serde(default)]
    pub scheduled_clean_enabled: bool,
    #[serde(default = "default_cadence")]
    pub scheduled_clean_cadence: String,
    #[serde(default)]
    pub project_roots: Vec<String>,
    #[serde(default)]
    pub extra_scan_folders: Vec<String>,
    #[serde(default = "default_auto_clean_rules")]
    pub auto_clean_rules: Vec<AutoCleanRule>,
    #[serde(default)]
    pub ram_keep_running: Vec<String>,
    #[serde(default)]
    pub auto_ram_guard_enabled: bool,
    #[serde(default = "default_auto_ram_guard_threshold_pct")]
    pub auto_ram_guard_threshold_pct: u8,
    #[serde(default = "default_auto_ram_guard_cooldown_mins")]
    pub auto_ram_guard_cooldown_mins: u32,
    #[serde(default = "default_true")]
    pub auto_ram_guard_flush_standby: bool,
    #[serde(default)]
    pub leftover_watcher_enabled: bool,
    #[serde(default = "default_true")]
    pub idle_battery_guard_enabled: bool,
    #[serde(default)]
    pub weekly_cache_reminder_enabled: bool,
    #[serde(default)]
    pub reminders_snoozed_until: Option<String>,
    #[serde(default)]
    pub last_reminder_sent_at: Option<String>,
    #[serde(default = "default_true")]
    pub auto_check_updates: bool,
}

fn default_auto_ram_guard_threshold_pct() -> u8 {
    85
}

fn default_auto_ram_guard_cooldown_mins() -> u32 {
    10
}

fn default_true() -> bool {
    true
}

fn default_theme() -> String {
    "dark".to_string()
}

fn default_language() -> String {
    "en".to_string()
}

fn default_low_space_gb() -> u64 {
    15
}

fn default_cadence() -> String {
    "weekly".to_string()
}

pub fn default_auto_clean_rules() -> Vec<AutoCleanRule> {
    vec![
        AutoCleanRule {
            id: "rule_node_modules".to_string(),
            artifact_kind_id: "node_modules".to_string(),
            label_en: "Inactive node_modules (verified with package.json)".to_string(),
            label_fa: "پوشه‌های node_modules پروژه‌های غیرفعال (تاییدشده با package.json)".to_string(),
            min_age_days: 30,
            enabled: false,
        },
        AutoCleanRule {
            id: "rule_rust_target".to_string(),
            artifact_kind_id: "rust_target".to_string(),
            label_en: "Inactive Rust target/ folders (verified with Cargo.toml)".to_string(),
            label_fa: "پوشه‌های target/ پروژه‌های Rust غیرفعال (تاییدشده با Cargo.toml)".to_string(),
            min_age_days: 30,
            enabled: false,
        },
        AutoCleanRule {
            id: "rule_nextjs".to_string(),
            artifact_kind_id: "nextjs".to_string(),
            label_en: "Stale Next.js .next/ build caches".to_string(),
            label_fa: "کش‌های قدیمی بیلد Next.js (.next/)".to_string(),
            min_age_days: 14,
            enabled: false,
        },
        AutoCleanRule {
            id: "rule_gradle_local".to_string(),
            artifact_kind_id: "gradle_local".to_string(),
            label_en: "Stale project .gradle caches".to_string(),
            label_fa: "کش‌های قدیمی .gradle در پروژه‌ها".to_string(),
            min_age_days: 30,
            enabled: false,
        },
        AutoCleanRule {
            id: "rule_py_venv".to_string(),
            artifact_kind_id: "py_dot_venv".to_string(),
            label_en: "Stale Python .venv (only when lockfile exists)".to_string(),
            label_fa: "محیط‌های .venv قدیمی پایتون (فقط در صورت وجود lockfile)".to_string(),
            min_age_days: 60,
            enabled: false,
        },
    ]
}

impl Default for WinMedicSettings {
    fn default() -> Self {
        Self {
            theme: default_theme(),
            language: default_language(),
            high_contrast: false,
            onboarding_completed: false,
            tray_enabled: false,
            explorer_context_menu: false,
            low_space_alert_enabled: false,
            low_space_threshold_gb: default_low_space_gb(),
            scheduled_clean_enabled: false,
            scheduled_clean_cadence: default_cadence(),
            project_roots: vec![],
            extra_scan_folders: vec![],
            auto_clean_rules: default_auto_clean_rules(),
            ram_keep_running: vec![],
            auto_ram_guard_enabled: false,
            auto_ram_guard_threshold_pct: default_auto_ram_guard_threshold_pct(),
            auto_ram_guard_cooldown_mins: default_auto_ram_guard_cooldown_mins(),
            auto_ram_guard_flush_standby: true,
            leftover_watcher_enabled: false,
            idle_battery_guard_enabled: true,
            weekly_cache_reminder_enabled: false,
            reminders_snoozed_until: None,
            last_reminder_sent_at: None,
            auto_check_updates: true,
        }
    }
}

pub fn v2_settings_path() -> PathBuf {
    app_data_dir().join("v2_settings.json")
}

pub fn load_settings() -> WinMedicSettings {
    load_settings_from(&v2_settings_path())
}

pub fn load_settings_from(path: &Path) -> WinMedicSettings {
    fs::read_to_string(path)
        .ok()
        .and_then(|s| {
            let clean = s.trim_start_matches('\u{feff}');
            serde_json::from_str(clean).ok()
        })
        .unwrap_or_default()
}

pub fn save_settings(settings: &WinMedicSettings) -> Result<(), String> {
    save_settings_to(&v2_settings_path(), settings)
}

pub fn save_settings_to(path: &Path, settings: &WinMedicSettings) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("Failed creating settings dir: {e}"))?;
    }
    let json = serde_json::to_string_pretty(settings)
        .map_err(|e| format!("Failed serializing settings: {e}"))?;
    let fname = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("v2_settings.json");
    let tmp_path = path.with_file_name(format!("{fname}.tmp.{}", Uuid::new_v4()));
    fs::write(&tmp_path, json).map_err(|e| format!("Failed writing temp settings: {e}"))?;
    if let Err(e) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("Failed committing settings atomically: {e}"));
    }
    Ok(())
}

/// Safe non-admin tweak IDs applied by the Fresh Windows 11 Setup Preset.
pub const FRESH_WIN11_DEBLOAT_IDS: &[&str] = &[
    "advertising_id",
    "tailored_experiences",
    "start_suggestions",
    "settings_suggestions",
    "lockscreen_tips",
    "explorer_sync_ads",
    "bing_search",
];

pub fn build_fresh_win11_preset(current: &WinMedicSettings) -> (WinMedicSettings, Vec<String>) {
    let mut next = current.clone();
    next.auto_ram_guard_enabled = true;
    next.auto_ram_guard_threshold_pct = 85;
    next.auto_ram_guard_cooldown_mins = 10;
    next.auto_ram_guard_flush_standby = true;
    next.low_space_alert_enabled = true;
    next.low_space_threshold_gb = 15;
    next.leftover_watcher_enabled = true;
    let ids = FRESH_WIN11_DEBLOAT_IDS
        .iter()
        .filter(|id| crate::scanners::debloat_privacy::is_tweak_applicable_on_host(id))
        .map(|s| (*s).to_string())
        .collect();
    (next, ids)
}

pub fn export_profile_to_path(
    path: &Path,
    settings: &WinMedicSettings,
    ignore_rules: &[IgnoreRule],
    applied_debloat_ids: &[String],
) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("Failed creating export dir: {e}"))?;
    }
    let bundle = WinMedicProfileBundle {
        schema_version: 1,
        exported_at: Utc::now().to_rfc3339(),
        settings: settings.clone(),
        ignore_rules: ignore_rules.to_vec(),
        applied_debloat_ids: applied_debloat_ids.to_vec(),
    };
    let json = serde_json::to_string_pretty(&bundle)
        .map_err(|e| format!("Failed serializing profile bundle: {e}"))?;
    let fname = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("winmedic-profile.json");
    let tmp = path.with_file_name(format!("{fname}.tmp.{}", Uuid::new_v4()));
    fs::write(&tmp, json).map_err(|e| format!("Failed writing temp profile: {e}"))?;
    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(format!("Failed committing profile file: {e}"));
    }
    Ok(())
}

pub fn import_profile_from_path(path: &Path) -> Result<WinMedicProfileBundle, String> {
    let raw = fs::read_to_string(path).map_err(|e| format!("Failed reading profile file: {e}"))?;
    let clean = raw.trim_start_matches('\u{feff}');
    let mut bundle: WinMedicProfileBundle =
        serde_json::from_str(clean).map_err(|e| format!("Invalid profile JSON: {e}"))?;
    if bundle.schema_version == 0 {
        return Err("Unsupported profile schema_version (must be >= 1).".to_string());
    }
    bundle.settings.auto_ram_guard_threshold_pct =
        bundle.settings.auto_ram_guard_threshold_pct.clamp(50, 95);
    bundle.settings.auto_ram_guard_cooldown_mins =
        bundle.settings.auto_ram_guard_cooldown_mins.clamp(2, 120);
    bundle.settings.low_space_threshold_gb = bundle.settings.low_space_threshold_gb.clamp(5, 500);
    Ok(bundle)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_settings_utf8_bom_parsing_and_atomic_save() {
        let tmp = std::env::temp_dir().join(format!("winmedic_settings_bom_{}", Uuid::new_v4()));
        fs::create_dir_all(&tmp).unwrap();
        let file = tmp.join("v2_settings.json");

        // PowerShell `Set-Content -Encoding UTF8` writes a leading UTF-8 BOM (`\u{feff}`)
        let bom_json = "\u{feff}{\"theme\":\"light\",\"language\":\"fa\",\"low_space_threshold_gb\":42,\"scheduled_clean_enabled\":true}";
        fs::write(&file, bom_json).unwrap();

        let loaded = load_settings_from(&file);
        assert_eq!(loaded.theme, "light");
        assert_eq!(loaded.language, "fa");
        assert_eq!(loaded.low_space_threshold_gb, 42);
        assert!(loaded.scheduled_clean_enabled);

        // Round-trip atomic save must overwrite cleanly without leaving temp files
        let mut updated = loaded;
        updated.low_space_threshold_gb = 64;
        save_settings_to(&file, &updated).unwrap();
        let reloaded = load_settings_from(&file);
        assert_eq!(reloaded.low_space_threshold_gb, 64);

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_profile_export_import_roundtrip_and_fresh_win11_preset() {
        let tmp = std::env::temp_dir().join(format!("winmedic_profile_{}", Uuid::new_v4()));
        fs::create_dir_all(&tmp).unwrap();
        let path = tmp.join("profile.json");

        let (preset, debloat_ids) = build_fresh_win11_preset(&WinMedicSettings::default());
        assert!(preset.auto_ram_guard_enabled);
        assert_eq!(preset.auto_ram_guard_threshold_pct, 85);
        assert!(preset.low_space_alert_enabled);
        assert!(preset.leftover_watcher_enabled);
        assert!(debloat_ids.contains(&"advertising_id".to_string()));
        assert!(!debloat_ids.contains(&"telemetry_basic".to_string())); // Admin tweak stays opt-in

        export_profile_to_path(&path, &preset, &[], &debloat_ids).unwrap();
        let imported = import_profile_from_path(&path).unwrap();
        assert_eq!(imported.schema_version, 1);
        assert!(imported.settings.leftover_watcher_enabled);
        assert_eq!(imported.applied_debloat_ids, debloat_ids);

        let _ = fs::remove_dir_all(&tmp);
    }
}
