use crate::models::ActionLogEntry;
use crate::utils::backup::{append_action_log, backup_registry_key, RegistryView, backup_registry_key_with_view};
use crate::utils::cmd_utils::run_silent_with_timeout;
use crate::utils::elevation::is_elevated;
use crate::utils::fs_utils::app_data_dir;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use uuid::Uuid;
use winmedic_core::capabilities::PlatformCapabilities;
use winreg::enums::*;
use winreg::RegKey;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum DebloatCategory {
    Privacy,
    AdsSuggestions,
    Telemetry,
    StartTaskbar,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DebloatTweakStatus {
    pub id: String,
    pub category: DebloatCategory,
    pub title_en: String,
    pub title_fa: String,
    pub description_en: String,
    pub description_fa: String,
    pub requires_admin: bool,
    pub is_applied: bool,
    pub has_saved_backup: bool,
    pub registry_preview: String,
    #[serde(default = "default_true")]
    pub applicable: bool,
    #[serde(default)]
    pub os_requirement_en: Option<String>,
    #[serde(default)]
    pub os_requirement_fa: Option<String>,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DebloatScanReport {
    pub tweaks: Vec<DebloatTweakStatus>,
    pub applied_count: usize,
    pub total_count: usize,
    pub is_admin: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DebloatActionResult {
    pub succeeded: Vec<String>,
    pub skipped: Vec<String>,
    pub errors: Vec<String>,
    pub backup_ids: Vec<String>,
}

#[derive(Debug, Clone, Copy)]
enum RegSpecKind {
    Dword(u32),
    /// Creates the subkey with an empty default string value (`""`); restoring deletes `delete_root_subkey`.
    CreateEmptyDefaultKey {
        delete_root_subkey: &'static str,
    },
}

#[derive(Debug, Clone, Copy)]
struct RegValueSpec {
    hive: &'static str, // "HKCU" | "HKLM"
    subkey: &'static str,
    value_name: &'static str,
    kind: RegSpecKind,
}

#[derive(Debug, Clone, Copy)]
struct DebloatTweakDef {
    id: &'static str,
    category: DebloatCategory,
    title_en: &'static str,
    title_fa: &'static str,
    description_en: &'static str,
    description_fa: &'static str,
    requires_admin: bool,
    /// Minimum Windows build number required (`0` = all Win 10/11/Server builds; `22000` = Win 11+; `22621` = Win 11 22H2+).
    min_build: u32,
    applicable_on_server: bool,
    specs: &'static [RegValueSpec],
}

fn tweak_applicability(def: &DebloatTweakDef, caps: &PlatformCapabilities) -> (bool, Option<String>, Option<String>) {
    if caps.is_server && !def.applicable_on_server {
        return (
            false,
            Some("Client Windows only (not applicable on Windows Server)".to_string()),
            Some("مخصوص ویندوز دسکتاپ (در ویندوز سرور کاربرد ندارد)".to_string()),
        );
    }
    if def.min_build >= 22621 && (!caps.is_win11 || caps.os_build < def.min_build) {
        return (
            false,
            Some("Windows 11 22H2+ only".to_string()),
            Some("مخصوص ویندوز ۱۱ (22H2 به بعد)".to_string()),
        );
    }
    if def.min_build >= 22000 && !caps.is_win11 {
        return (
            false,
            Some("Windows 11+ only".to_string()),
            Some("مخصوص ویندوز ۱۱ به بعد".to_string()),
        );
    }
    (true, None, None)
}

/// Returns `true` if the given debloat tweak ID applies to the running Windows edition/build.
pub fn is_tweak_applicable_on_host(id: &str) -> bool {
    let caps = winmedic_platform::detect_windows_capabilities();
    TWEAKS
        .iter()
        .find(|t| t.id == id)
        .map(|def| tweak_applicability(def, &caps).0)
        .unwrap_or(false)
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct SavedRegValue {
    hive: String,
    subkey: String,
    value_name: String,
    previous_dword: Option<u32>,
    #[serde(default)]
    is_empty_default_key: bool,
    #[serde(default)]
    delete_root_subkey: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
struct SavedTweakState {
    values: Vec<SavedRegValue>,
    backup_ids: Vec<String>,
    applied_at: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
struct DebloatStateStore {
    tweaks: HashMap<String, SavedTweakState>,
}

const TWEAKS: &[DebloatTweakDef] = &[
    DebloatTweakDef {
        id: "advertising_id",
        category: DebloatCategory::Privacy,
        title_en: "Disable Windows Advertising ID",
        title_fa: "غیرفعال‌سازی شناسه تبلیغاتی ویندوز",
        description_en: "Prevents apps from using your advertising ID for cross-app ad tracking.",
        description_fa: "از استفاده برنامه‌ها از شناسه تبلیغاتی برای ردیابی تبلیغات جلوگیری می‌کند.",
        requires_admin: false,
        min_build: 0,
        applicable_on_server: true,
        specs: &[RegValueSpec {
            hive: "HKCU",
            subkey: r"Software\Microsoft\Windows\CurrentVersion\AdvertisingInfo",
            value_name: "Enabled",
            kind: RegSpecKind::Dword(0),
        }],
    },
    DebloatTweakDef {
        id: "tailored_experiences",
        category: DebloatCategory::Privacy,
        title_en: "Disable Tailored Experiences",
        title_fa: "غیرفعال‌سازی پیشنهادهای مبتنی بر داده‌های تشخیصی",
        description_en: "Stops Microsoft from using diagnostic data for personalized tips and ads.",
        description_fa: "استفاده از داده‌های تشخیصی برای نمایش نکات و تبلیغات شخصی‌سازی‌شده را متوقف می‌کند.",
        requires_admin: false,
        min_build: 0,
        applicable_on_server: true,
        specs: &[RegValueSpec {
            hive: "HKCU",
            subkey: r"Software\Microsoft\Windows\CurrentVersion\Privacy",
            value_name: "TailoredExperiencesWithDiagnosticDataEnabled",
            kind: RegSpecKind::Dword(0),
        }],
    },
    DebloatTweakDef {
        id: "start_suggestions",
        category: DebloatCategory::AdsSuggestions,
        title_en: "Disable Start Menu Suggestions & Ads",
        title_fa: "حذف تبلیغات و پیشنهادها از منوی استارت",
        description_en: "Turns off promoted apps and suggestions in Start menu recommendations.",
        description_fa: "برنامه‌های تبلیغاتی و پیشنهادها در منوی Start را خاموش می‌کند.",
        requires_admin: false,
        min_build: 0,
        applicable_on_server: false,
        specs: &[
            RegValueSpec {
                hive: "HKCU",
                subkey: r"Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager",
                value_name: "SubscribedContent-338388Enabled",
                kind: RegSpecKind::Dword(0),
            },
            RegValueSpec {
                hive: "HKCU",
                subkey: r"Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager",
                value_name: "SystemPaneSuggestionsEnabled",
                kind: RegSpecKind::Dword(0),
            },
            RegValueSpec {
                hive: "HKCU",
                subkey: r"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced",
                value_name: "Start_IrisRecommendations",
                kind: RegSpecKind::Dword(0),
            },
        ],
    },
    DebloatTweakDef {
        id: "settings_suggestions",
        category: DebloatCategory::AdsSuggestions,
        title_en: "Disable Settings App Suggested Content",
        title_fa: "حذف محتوای پیشنهادی در برنامه Settings",
        description_en: "Hides promotional banners and tips inside Windows 11 Settings pages.",
        description_fa: "بنرها و نکات تبلیغاتی داخل بخش تنظیمات ویندوز ۱۱ را مخفی می‌کند.",
        requires_admin: false,
        min_build: 0,
        applicable_on_server: false,
        specs: &[
            RegValueSpec {
                hive: "HKCU",
                subkey: r"Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager",
                value_name: "SubscribedContent-338393Enabled",
                kind: RegSpecKind::Dword(0),
            },
            RegValueSpec {
                hive: "HKCU",
                subkey: r"Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager",
                value_name: "SubscribedContent-353694Enabled",
                kind: RegSpecKind::Dword(0),
            },
            RegValueSpec {
                hive: "HKCU",
                subkey: r"Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager",
                value_name: "SubscribedContent-353696Enabled",
                kind: RegSpecKind::Dword(0),
            },
        ],
    },
    DebloatTweakDef {
        id: "lockscreen_tips",
        category: DebloatCategory::AdsSuggestions,
        title_en: "Disable Lock Screen Tips & Facts",
        title_fa: "غیرفعال‌سازی نکات و تبلیغات صفحه قفل",
        description_en: "Removes fun facts, tips, and promotional overlays on the lock screen.",
        description_fa: "متن‌های تبلیغاتی و نکات روی صفحه Lock Screen را غیرفعال می‌کند.",
        requires_admin: false,
        min_build: 0,
        applicable_on_server: false,
        specs: &[
            RegValueSpec {
                hive: "HKCU",
                subkey: r"Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager",
                value_name: "RotatingLockScreenOverlayEnabled",
                kind: RegSpecKind::Dword(0),
            },
            RegValueSpec {
                hive: "HKCU",
                subkey: r"Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager",
                value_name: "SubscribedContent-338387Enabled",
                kind: RegSpecKind::Dword(0),
            },
        ],
    },
    DebloatTweakDef {
        id: "explorer_sync_ads",
        category: DebloatCategory::AdsSuggestions,
        title_en: "Disable File Explorer Provider Notifications",
        title_fa: "غیرفعال‌سازی اعلان‌های تبلیغاتی File Explorer",
        description_en: "Hides OneDrive/Microsoft 365 promotional banners inside File Explorer.",
        description_fa: "بنرهای تبلیغاتی OneDrive و Microsoft 365 داخل File Explorer را حذف می‌کند.",
        requires_admin: false,
        min_build: 0,
        applicable_on_server: true,
        specs: &[RegValueSpec {
            hive: "HKCU",
            subkey: r"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced",
            value_name: "ShowSyncProviderNotifications",
            kind: RegSpecKind::Dword(0),
        }],
    },
    DebloatTweakDef {
        id: "bing_search",
        category: DebloatCategory::StartTaskbar,
        title_en: "Disable Bing Web Search in Start",
        title_fa: "غیرفعال‌سازی جستجوی وب Bing در منوی استارت",
        description_en: "Keeps Start menu search local, faster, and private without Bing queries.",
        description_fa: "جستجوی استارت را محلی، سریع‌تر و بدون ارسال کوئری به Bing می‌کند.",
        requires_admin: false,
        min_build: 0,
        applicable_on_server: true,
        specs: &[RegValueSpec {
            hive: "HKCU",
            subkey: r"Software\Policies\Microsoft\Windows\Explorer",
            value_name: "DisableSearchBoxSuggestions",
            kind: RegSpecKind::Dword(1),
        }],
    },
    DebloatTweakDef {
        id: "taskbar_widgets",
        category: DebloatCategory::StartTaskbar,
        title_en: "Hide Taskbar Widgets Button",
        title_fa: "مخفی‌سازی دکمه ویجت‌ها از نوار وظیفه",
        description_en: "Removes the Widgets feed button from the Windows 11 taskbar.",
        description_fa: "دکمه ویجت‌ها و اخبار را از Taskbar ویندوز ۱۱ حذف می‌کند.",
        requires_admin: false,
        min_build: 22000,
        applicable_on_server: false,
        specs: &[RegValueSpec {
            hive: "HKCU",
            subkey: r"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced",
            value_name: "TaskbarDa",
            kind: RegSpecKind::Dword(0),
        }],
    },
    DebloatTweakDef {
        id: "copilot_button",
        category: DebloatCategory::StartTaskbar,
        title_en: "Hide Taskbar Copilot Button",
        title_fa: "مخفی‌سازی دکمه Copilot از نوار وظیفه",
        description_en: "Hides the Copilot taskbar icon (does not remove any user data).",
        description_fa: "آیکون Copilot را از Taskbar مخفی می‌کند (هیچ داده‌ای حذف نمی‌شود).",
        requires_admin: false,
        min_build: 22621,
        applicable_on_server: false,
        specs: &[RegValueSpec {
            hive: "HKCU",
            subkey: r"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced",
            value_name: "ShowCopilotButton",
            kind: RegSpecKind::Dword(0),
        }],
    },
    DebloatTweakDef {
        id: "classic_context_menu",
        category: DebloatCategory::StartTaskbar,
        title_en: "Restore Classic Windows 10 Context Menu",
        title_fa: "بازگردانی منوی راست‌کلیک کلاسیک (ویندوز ۱۰)",
        description_en: "Shows the full right-click menu immediately without 'Show more options'. Restart File Explorer to apply immediately.",
        description_fa: "منوی کامل راست‌کلیک را بدون «Show more options» نمایش می‌دهد. برای اعمال فوری، File Explorer را ری‌استارت کنید.",
        requires_admin: false,
        min_build: 22000,
        applicable_on_server: false,
        specs: &[RegValueSpec {
            hive: "HKCU",
            subkey: r"Software\Classes\CLSID\{86ca1aa0-34aa-4e8b-a509-50c905bae2a2}\InprocServer32",
            value_name: "",
            kind: RegSpecKind::CreateEmptyDefaultKey {
                delete_root_subkey: r"Software\Classes\CLSID\{86ca1aa0-34aa-4e8b-a509-50c905bae2a2}",
            },
        }],
    },
    DebloatTweakDef {
        id: "telemetry_basic",
        category: DebloatCategory::Telemetry,
        title_en: "Set Windows Telemetry to Minimum",
        title_fa: "کاهش تله‌متری ویندوز به حداقل مجاز",
        description_en: "Sets AllowTelemetry policy to 0 (Security/Minimum) system-wide. Requires Admin.",
        description_fa: "مقدار AllowTelemetry را در سطح سیستم به حداقل مجاز کاهش می‌دهد (نیازمند Admin).",
        requires_admin: true,
        min_build: 0,
        applicable_on_server: true,
        specs: &[RegValueSpec {
            hive: "HKLM",
            subkey: r"SOFTWARE\Policies\Microsoft\Windows\DataCollection",
            value_name: "AllowTelemetry",
            kind: RegSpecKind::Dword(0),
        }],
    },
];

fn state_file_path() -> PathBuf {
    app_data_dir().join("debloat_state.json")
}

fn load_state_from(path: &Path) -> DebloatStateStore {
    fs::read_to_string(path)
        .ok()
        .and_then(|s| serde_json::from_str(s.trim_start_matches('\u{feff}')).ok())
        .unwrap_or_default()
}

fn save_state_to(path: &Path, store: &DebloatStateStore) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("Failed creating debloat dir: {e}"))?;
    }
    let json = serde_json::to_string_pretty(store)
        .map_err(|e| format!("Failed serializing debloat state: {e}"))?;
    let fname = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("debloat_state.json");
    let tmp = path.with_file_name(format!("{fname}.tmp.{}", Uuid::new_v4()));
    fs::write(&tmp, json).map_err(|e| format!("Failed writing temp debloat state: {e}"))?;
    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(format!("Failed committing debloat state: {e}"));
    }
    Ok(())
}

fn open_root(hive: &str) -> RegKey {
    if hive.eq_ignore_ascii_case("HKLM") {
        RegKey::predef(HKEY_LOCAL_MACHINE)
    } else {
        RegKey::predef(HKEY_CURRENT_USER)
    }
}

fn read_dword(hive: &str, subkey: &str, value_name: &str) -> Option<u32> {
    let root = open_root(hive);
    let key = root.open_subkey_with_flags(subkey, KEY_READ).ok()?;
    key.get_value::<u32, _>(value_name).ok()
}

fn write_dword(hive: &str, subkey: &str, value_name: &str, value: u32) -> Result<(), String> {
    let root = open_root(hive);
    let (key, _) = root
        .create_subkey(subkey)
        .map_err(|e| format!("Cannot open/create {hive}\\{subkey}: {e}"))?;
    key.set_value(value_name, &value)
        .map_err(|e| format!("Cannot write {hive}\\{subkey}\\{value_name}: {e}"))
}

fn delete_value_if_exists(hive: &str, subkey: &str, value_name: &str) -> Result<(), String> {
    let root = open_root(hive);
    let Ok(key) = root.open_subkey_with_flags(subkey, KEY_SET_VALUE) else {
        return Ok(());
    };
    match key.delete_value(value_name) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("Cannot delete {hive}\\{subkey}\\{value_name}: {e}")),
    }
}

fn subkey_exists(hive: &str, subkey: &str) -> bool {
    open_root(hive)
        .open_subkey_with_flags(subkey, KEY_READ)
        .is_ok()
}

fn read_default_string(hive: &str, subkey: &str) -> Option<String> {
    let root = open_root(hive);
    let key = root.open_subkey_with_flags(subkey, KEY_READ).ok()?;
    key.get_value::<String, _>("").ok()
}

fn write_empty_default_key(hive: &str, subkey: &str) -> Result<(), String> {
    let root = open_root(hive);
    let (key, _) = root
        .create_subkey(subkey)
        .map_err(|e| format!("Cannot open/create {hive}\\{subkey}: {e}"))?;
    key.set_value("", &"")
        .map_err(|e| format!("Cannot set empty default value on {hive}\\{subkey}: {e}"))
}

fn delete_subkey_if_exists(hive: &str, subkey: &str) -> Result<(), String> {
    let root = open_root(hive);
    match root.delete_subkey_all(subkey) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("Cannot delete subkey {hive}\\{subkey}: {e}")),
    }
}

/// Safely restarts `explorer.exe` so taskbar/debloat/context-menu changes apply immediately.
pub fn restart_file_explorer_safe() -> Result<String, String> {
    let _ = run_silent_with_timeout("taskkill.exe", &["/F", "/IM", "explorer.exe"], 8_000);
    std::thread::sleep(std::time::Duration::from_millis(400));
    let windir = std::env::var("WINDIR")
        .or_else(|_| std::env::var("SystemRoot"))
        .unwrap_or_else(|_| r"C:\Windows".to_string());
    let explorer = PathBuf::from(windir).join("explorer.exe");
    std::process::Command::new(&explorer)
        .spawn()
        .map_err(|e| format!("Failed restarting File Explorer: {e}"))?;

    append_action_log(ActionLogEntry {
        id: Uuid::new_v4().to_string(),
        timestamp: Utc::now().to_rfc3339(),
        action_type: "restart_explorer".to_string(),
        summary_en: "Restarted Windows File Explorer.".to_string(),
        summary_fa: "File Explorer ویندوز مجدداً راه‌اندازی شد.".to_string(),
        success: true,
        freed_bytes: 0,
        items_affected: 1,
        details: explorer.to_string_lossy().to_string(),
    });
    Ok("File Explorer restarted.".to_string())
}

pub fn scan_debloat_tweaks() -> DebloatScanReport {
    let store = load_state_from(&state_file_path());
    let admin = is_elevated();
    let caps = winmedic_platform::detect_windows_capabilities();
    let mut tweaks = Vec::with_capacity(TWEAKS.len());
    let mut applied_count = 0usize;

    for def in TWEAKS {
        let (applicable, req_en, req_fa) = tweak_applicability(def, &caps);
        let is_applied = applicable
            && def.specs.iter().all(|s| match s.kind {
                RegSpecKind::Dword(target) => {
                    read_dword(s.hive, s.subkey, s.value_name) == Some(target)
                }
                RegSpecKind::CreateEmptyDefaultKey { .. } => {
                    read_default_string(s.hive, s.subkey).as_deref() == Some("")
                }
            });
        if is_applied {
            applied_count += 1;
        }
        let has_saved_backup = store.tweaks.contains_key(def.id);
        let preview = def
            .specs
            .iter()
            .map(|s| match s.kind {
                RegSpecKind::Dword(target) => {
                    format!("{}\\{} -> {} = {}", s.hive, s.subkey, s.value_name, target)
                }
                RegSpecKind::CreateEmptyDefaultKey { .. } => {
                    format!("{}\\{} -> (Default) = \"\"", s.hive, s.subkey)
                }
            })
            .collect::<Vec<_>>()
            .join(" | ");

        tweaks.push(DebloatTweakStatus {
            id: def.id.to_string(),
            category: def.category,
            title_en: def.title_en.to_string(),
            title_fa: def.title_fa.to_string(),
            description_en: def.description_en.to_string(),
            description_fa: def.description_fa.to_string(),
            requires_admin: def.requires_admin,
            is_applied,
            has_saved_backup,
            registry_preview: preview,
            applicable,
            os_requirement_en: req_en,
            os_requirement_fa: req_fa,
        });
    }

    DebloatScanReport {
        total_count: tweaks.len(),
        applied_count,
        tweaks,
        is_admin: admin,
    }
}

pub fn apply_debloat_tweaks(ids: &[String]) -> DebloatActionResult {
    let mut store = load_state_from(&state_file_path());
    let admin = is_elevated();
    let caps = winmedic_platform::detect_windows_capabilities();
    let mut succeeded = Vec::new();
    let mut skipped = Vec::new();
    let mut errors = Vec::new();
    let mut backup_ids = Vec::new();

    for id in ids {
        let Some(def) = TWEAKS.iter().find(|t| t.id == id.as_str()) else {
            skipped.push(id.clone());
            continue;
        };
        let (applicable, _, _) = tweak_applicability(def, &caps);
        if !applicable {
            skipped.push(id.clone());
            continue;
        }
        if def.requires_admin && !admin {
            errors.push(format!(
                "{}: Administrator privileges required.",
                def.title_en
            ));
            continue;
        }

        // Capture exact pre-change values and export `.reg` backups BEFORE modifying anything.
        let mut saved_vals = Vec::new();
        let mut tweak_backups = Vec::new();
        let mut backed_subkeys = std::collections::HashSet::new();
        for spec in def.specs {
            match spec.kind {
                RegSpecKind::Dword(_) => {
                    let prev = read_dword(spec.hive, spec.subkey, spec.value_name);
                    saved_vals.push(SavedRegValue {
                        hive: spec.hive.to_string(),
                        subkey: spec.subkey.to_string(),
                        value_name: spec.value_name.to_string(),
                        previous_dword: prev,
                        is_empty_default_key: false,
                        delete_root_subkey: None,
                    });
                }
                RegSpecKind::CreateEmptyDefaultKey { delete_root_subkey } => {
                    saved_vals.push(SavedRegValue {
                        hive: spec.hive.to_string(),
                        subkey: spec.subkey.to_string(),
                        value_name: String::new(),
                        previous_dword: None,
                        is_empty_default_key: true,
                        delete_root_subkey: Some(delete_root_subkey.to_string()),
                    });
                }
            }
            let bk_key = format!("{}\\{}", spec.hive, spec.subkey).to_lowercase();
            if backed_subkeys.insert(bk_key) && subkey_exists(spec.hive, spec.subkey) {
                let res = if spec.hive.eq_ignore_ascii_case("HKLM") {
                    backup_registry_key_with_view(
                        spec.hive,
                        spec.subkey,
                        1,
                        &format!("Win11 Debloat backup: {}", def.title_en),
                        &format!("بکاپ بهینه‌سازی ویندوز ۱۱: {}", def.title_fa),
                        RegistryView::Reg64,
                    )
                } else {
                    backup_registry_key(
                        spec.hive,
                        spec.subkey,
                        1,
                        &format!("Win11 Debloat backup: {}", def.title_en),
                        &format!("بکاپ بهینه‌سازی ویندوز ۱۱: {}", def.title_fa),
                    )
                };
                if let Ok(entry) = res {
                    tweak_backups.push(entry.id.clone());
                    backup_ids.push(entry.id);
                }
            }
        }

        // Preserve original snapshot if user re-applies an already backed-up tweak
        store.tweaks.entry(def.id.to_string()).or_insert(SavedTweakState {
            values: saved_vals,
            backup_ids: tweak_backups,
            applied_at: Utc::now().to_rfc3339(),
        });

        let mut ok_all = true;
        for spec in def.specs {
            let res = match spec.kind {
                RegSpecKind::Dword(target) => {
                    write_dword(spec.hive, spec.subkey, spec.value_name, target)
                }
                RegSpecKind::CreateEmptyDefaultKey { .. } => {
                    write_empty_default_key(spec.hive, spec.subkey)
                }
            };
            if let Err(e) = res {
                errors.push(format!("{}: {e}", def.title_en));
                ok_all = false;
                break;
            }
        }
        if ok_all {
            succeeded.push(def.id.to_string());
        }
    }

    if !succeeded.is_empty() {
        let _ = save_state_to(&state_file_path(), &store);
        append_action_log(ActionLogEntry {
            id: Uuid::new_v4().to_string(),
            timestamp: Utc::now().to_rfc3339(),
            action_type: "debloat_apply".to_string(),
            summary_en: format!("Applied {} Windows 11 privacy/debloat tweak(s).", succeeded.len()),
            summary_fa: format!("{} تنظیم حریم خصوصی و بهینه‌سازی ویندوز ۱۱ اعمال شد.", succeeded.len()),
            success: errors.is_empty(),
            freed_bytes: 0,
            items_affected: succeeded.len(),
            details: succeeded.join(", "),
        });
    }

    DebloatActionResult {
        succeeded,
        skipped,
        errors,
        backup_ids,
    }
}

/// Restores saved pre-change DWORD values (or deletes values/keys that did not exist before).
/// If `ids` is empty, restores every saved tweak in `debloat_state.json`.
pub fn restore_debloat_tweaks(ids: &[String]) -> DebloatActionResult {
    let mut store = load_state_from(&state_file_path());
    let admin = is_elevated();
    let targets: Vec<String> = if ids.is_empty() {
        store.tweaks.keys().cloned().collect()
    } else {
        ids.to_vec()
    };

    let mut succeeded = Vec::new();
    let mut skipped = Vec::new();
    let mut errors = Vec::new();

    for id in targets {
        let Some(def) = TWEAKS.iter().find(|t| t.id == id.as_str()) else {
            skipped.push(id);
            continue;
        };
        if def.requires_admin && !admin {
            errors.push(format!(
                "{}: Administrator privileges required to restore.",
                def.title_en
            ));
            continue;
        }

        let mut ok_all = true;
        if let Some(saved) = store.tweaks.get(&id) {
            for val in &saved.values {
                let res = if val.is_empty_default_key {
                    let root_key = val.delete_root_subkey.as_deref().unwrap_or(&val.subkey);
                    delete_subkey_if_exists(&val.hive, root_key)
                } else {
                    match val.previous_dword {
                        Some(prev) => write_dword(&val.hive, &val.subkey, &val.value_name, prev),
                        None => delete_value_if_exists(&val.hive, &val.subkey, &val.value_name),
                    }
                };
                if let Err(e) = res {
                    errors.push(format!("{}: {e}", def.title_en));
                    ok_all = false;
                    break;
                }
            }
        } else {
            // No saved snapshot — remove override cleanly to revert toward Windows default
            for spec in def.specs {
                let res = match spec.kind {
                    RegSpecKind::Dword(_) => {
                        delete_value_if_exists(spec.hive, spec.subkey, spec.value_name)
                    }
                    RegSpecKind::CreateEmptyDefaultKey { delete_root_subkey } => {
                        delete_subkey_if_exists(spec.hive, delete_root_subkey)
                    }
                };
                if let Err(e) = res {
                    errors.push(format!("{}: {e}", def.title_en));
                    ok_all = false;
                    break;
                }
            }
        }

        if ok_all {
            store.tweaks.remove(&id);
            succeeded.push(id);
        }
    }

    if !succeeded.is_empty() {
        let _ = save_state_to(&state_file_path(), &store);
        append_action_log(ActionLogEntry {
            id: Uuid::new_v4().to_string(),
            timestamp: Utc::now().to_rfc3339(),
            action_type: "debloat_restore".to_string(),
            summary_en: format!("Restored {} Windows 11 tweak(s) to prior defaults.", succeeded.len()),
            summary_fa: format!("{} تنظیم ویندوز ۱۱ به حالت قبلی بازیابی شد.", succeeded.len()),
            success: errors.is_empty(),
            freed_bytes: 0,
            items_affected: succeeded.len(),
            details: succeeded.join(", "),
        });
    }

    DebloatActionResult {
        succeeded,
        skipped,
        errors,
        backup_ids: vec![],
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn test_debloat_catalog_has_11_unique_reversible_tweaks() {
        assert_eq!(TWEAKS.len(), 11);
        let mut ids = HashSet::new();
        for t in TWEAKS {
            assert!(ids.insert(t.id), "duplicate tweak id: {}", t.id);
            assert!(!t.title_en.is_empty() && !t.title_fa.is_empty());
            assert!(!t.specs.is_empty());
            if t.specs.iter().any(|s| s.hive == "HKLM") {
                assert!(t.requires_admin, "HKLM tweak {} must require admin", t.id);
            }
        }
        assert!(ids.contains("classic_context_menu"));
    }

    #[test]
    fn test_debloat_os_applicability_win10_vs_win11_vs_server() {
        use winmedic_core::capabilities::CpuArch;
        let win10 = PlatformCapabilities::from_windows_info(
            "Windows 10 Pro",
            "22H2",
            19045,
            0,
            "Client",
            CpuArch::X64,
            false,
            None,
        );
        let win11 = PlatformCapabilities::from_windows_info(
            "Windows 11 Pro",
            "25H2",
            26200,
            0,
            "Client",
            CpuArch::Arm64,
            true,
            None,
        );
        let server = PlatformCapabilities::from_windows_info(
            "Windows Server 2025",
            "24H2",
            26100,
            0,
            "Server",
            CpuArch::X64,
            false,
            None,
        );

        let classic = TWEAKS.iter().find(|t| t.id == "classic_context_menu").unwrap();
        let adv = TWEAKS.iter().find(|t| t.id == "advertising_id").unwrap();
        let copilot = TWEAKS.iter().find(|t| t.id == "copilot_button").unwrap();

        assert!(!tweak_applicability(classic, &win10).0);
        assert!(tweak_applicability(classic, &win11).0);
        assert!(!tweak_applicability(classic, &server).0);

        assert!(!tweak_applicability(copilot, &win10).0);
        assert!(tweak_applicability(copilot, &win11).0);
        assert!(!tweak_applicability(copilot, &server).0);

        assert!(tweak_applicability(adv, &win10).0);
        assert!(tweak_applicability(adv, &win11).0);
        assert!(tweak_applicability(adv, &server).0);
    }

    #[test]
    fn test_debloat_state_store_roundtrip_in_temp_dir() {
        let tmp = std::env::temp_dir().join(format!("winmedic_debloat_{}", Uuid::new_v4()));
        let path = tmp.join("debloat_state.json");
        let mut store = DebloatStateStore::default();
        store.tweaks.insert(
            "advertising_id".to_string(),
            SavedTweakState {
                values: vec![SavedRegValue {
                    hive: "HKCU".to_string(),
                    subkey: r"Software\Microsoft\Windows\CurrentVersion\AdvertisingInfo".to_string(),
                    value_name: "Enabled".to_string(),
                    previous_dword: Some(1),
                    is_empty_default_key: false,
                    delete_root_subkey: None,
                }],
                backup_ids: vec!["bk-1".to_string()],
                applied_at: Utc::now().to_rfc3339(),
            },
        );
        store.tweaks.insert(
            "classic_context_menu".to_string(),
            SavedTweakState {
                values: vec![SavedRegValue {
                    hive: "HKCU".to_string(),
                    subkey: r"Software\Classes\CLSID\{86ca1aa0-34aa-4e8b-a509-50c905bae2a2}\InprocServer32".to_string(),
                    value_name: String::new(),
                    previous_dword: None,
                    is_empty_default_key: true,
                    delete_root_subkey: Some(r"Software\Classes\CLSID\{86ca1aa0-34aa-4e8b-a509-50c905bae2a2}".to_string()),
                }],
                backup_ids: vec![],
                applied_at: Utc::now().to_rfc3339(),
            },
        );
        save_state_to(&path, &store).unwrap();
        let loaded = load_state_from(&path);
        assert_eq!(loaded, store);
        let _ = fs::remove_dir_all(&tmp);
    }
}
