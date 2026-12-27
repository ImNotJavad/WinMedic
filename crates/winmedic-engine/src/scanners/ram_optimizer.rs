use crate::models::ActionLogEntry;
use crate::safety::process_control::{friendly_app_name, request_graceful_quit};
use crate::utils::backup::append_action_log;
use crate::utils::elevation::is_elevated;
use crate::utils::fs_utils::app_data_dir;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet, VecDeque};
use std::ffi::OsStr;
use std::fs;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant, UNIX_EPOCH};
use sysinfo::{ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};
use uuid::Uuid;
use windows::core::{PCWSTR, PWSTR};
use windows::Win32::Foundation::{
    BOOL, CloseHandle, ERROR_INSUFFICIENT_BUFFER, HANDLE, HWND, LPARAM, LUID, NO_ERROR,
};
use windows::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, GetExtendedUdpTable, MIB_TCP6TABLE_OWNER_PID, MIB_TCPTABLE_OWNER_PID,
    MIB_UDP6TABLE_OWNER_PID, MIB_UDPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_ALL, UDP_TABLE_OWNER_PID,
};
use windows::Win32::Networking::WinSock::{AF_INET, AF_INET6};
use windows::Win32::Security::WinTrust::{
    WinVerifyTrust, WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_DATA, WINTRUST_DATA_0,
    WINTRUST_FILE_INFO, WTD_CACHE_ONLY_URL_RETRIEVAL, WTD_CHOICE_FILE,
    WTD_REVOCATION_CHECK_NONE, WTD_REVOKE_NONE, WTD_STATEACTION_CLOSE,
    WTD_STATEACTION_VERIFY, WTD_UI_NONE,
};
use windows::Win32::Security::{
    AdjustTokenPrivileges, LookupPrivilegeValueW, LUID_AND_ATTRIBUTES, SE_PRIVILEGE_ENABLED,
    TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES, TOKEN_QUERY,
};
use windows::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
use windows::Win32::System::ProcessStatus::{
    EmptyWorkingSet, GetPerformanceInfo, PERFORMANCE_INFORMATION,
};
use windows::Win32::System::Services::{
    ChangeServiceConfigW, CloseServiceHandle, ControlService, EnumServicesStatusExW,
    OpenSCManagerW, OpenServiceW, QueryServiceConfigW, QueryServiceStatusEx, StartServiceW,
    ENUM_SERVICE_STATUS_PROCESSW, QUERY_SERVICE_CONFIGW, SC_ENUM_PROCESS_INFO,
    SC_HANDLE, SC_MANAGER_ENUMERATE_SERVICE, SC_STATUS_PROCESS_INFO, SERVICE_ACTIVE,
    SERVICE_AUTO_START, SERVICE_BOOT_START, SERVICE_CHANGE_CONFIG, SERVICE_CONTROL_STOP,
    SERVICE_DEMAND_START, SERVICE_DISABLED, SERVICE_ERROR, SERVICE_NO_CHANGE,
    SERVICE_QUERY_CONFIG, SERVICE_QUERY_STATUS, SERVICE_START, SERVICE_START_TYPE,
    SERVICE_STATUS, SERVICE_STATUS_PROCESS, SERVICE_STOP, SERVICE_STOPPED,
    SERVICE_SYSTEM_START, SERVICE_WIN32,
};
use windows::Win32::System::SystemInformation::{GlobalMemoryStatusEx, MEMORYSTATUSEX};
use windows::Win32::System::Threading::{
    OpenProcess, OpenProcessToken, TerminateProcess, PROCESS_QUERY_LIMITED_INFORMATION,
    PROCESS_SET_QUOTA, PROCESS_TERMINATE,
};
use windows::Win32::UI::WindowsAndMessaging::{
    EnumWindows, GetForegroundWindow, GetWindowThreadProcessId, IsWindowVisible,
};

// ============================================================================
// Public Models
// ============================================================================

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct MemoryBreakdown {
    pub total_bytes: u64,
    pub available_bytes: u64,
    pub active_bytes: u64,
    pub standby_cache_bytes: u64,
    pub kernel_paged_bytes: u64,
    pub kernel_nonpaged_bytes: u64,
    pub free_bytes: u64,
    pub commit_used_bytes: u64,
    pub commit_limit_bytes: u64,
    pub used_percent: f32,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SignatureStatus {
    Signed,
    Unsigned,
    Invalid,
    Unknown,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RamSafetyTier {
    Safe,
    CheckFirst,
    Suspicious,
    Protected,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LinkedServiceInfo {
    pub service_name: String,
    pub display_name: String,
    pub pid: Option<u32>,
    pub state: String,
    pub start_type: String,
    pub start_type_raw: u32,
    pub binary_path: String,
    pub is_protected: bool,
    pub safety_tier: RamSafetyTier,
    pub reason_en: String,
    pub reason_fa: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProcessNetworkEndpoint {
    pub protocol: String,
    pub local_addr: String,
    pub local_port: u16,
    pub remote_addr: String,
    pub remote_port: u16,
    pub state: String,
    pub is_external: bool,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RamProfile {
    MinimalRam,
    GameMode,
    AiCoding,
    BatterySaver,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ResourceHogEntry {
    pub app_id: String,
    pub display_name: String,
    pub value_bytes_or_pct: u64,
    pub detail_en: String,
    pub detail_fa: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RamAppCandidate {
    pub id: String,
    pub app_name: String,
    pub exe_name: String,
    pub exe_path: String,
    pub pids: Vec<u32>,
    pub process_count: usize,
    pub memory_bytes: u64,
    pub cpu_percent: f32,
    pub has_visible_window: bool,
    pub signature_status: SignatureStatus,
    pub safety_tier: RamSafetyTier,
    pub is_keep_running: bool,
    pub can_close: bool,
    pub reason_en: String,
    pub reason_fa: String,
    pub linked_services: Vec<LinkedServiceInfo>,
    #[serde(default)]
    pub network_endpoints: Vec<ProcessNetworkEndpoint>,
    #[serde(default)]
    pub external_connections_count: usize,
    #[serde(default)]
    pub leak_delta_bytes: i64,
    #[serde(default)]
    pub leak_rate_mb_per_min: f32,
    #[serde(default)]
    pub is_potential_leak: bool,
    #[serde(default)]
    pub sample_count: usize,
    #[serde(default)]
    pub disk_read_bytes: u64,
    #[serde(default)]
    pub disk_write_bytes: u64,
    #[serde(default)]
    pub gpu_memory_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RamScanReport {
    pub timestamp: String,
    pub memory: MemoryBreakdown,
    pub apps: Vec<RamAppCandidate>,
    pub standalone_services: Vec<LinkedServiceInfo>,
    pub safe_reclaimable_bytes: u64,
    pub suspicious_count: usize,
    pub running_services_count: usize,
    pub stoppable_services_count: usize,
    #[serde(default)]
    pub external_network_apps_count: usize,
    #[serde(default)]
    pub leaking_count: usize,
    #[serde(default)]
    pub top_cpu_hogs: Vec<ResourceHogEntry>,
    #[serde(default)]
    pub top_disk_hogs: Vec<ResourceHogEntry>,
    #[serde(default)]
    pub top_gpu_hogs: Vec<ResourceHogEntry>,
    pub is_admin: bool,
    pub duration_ms: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct RamOptimizeRequest {
    pub app_ids: Vec<String>,
    pub service_names: Vec<String>,
    pub stop_linked_services: bool,
    pub set_services_manual: bool,
    pub force_close_headless: bool,
    pub flush_standby_cache: bool,
    pub trim_background_working_sets: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StoppedServiceRecord {
    pub service_name: String,
    pub display_name: String,
    pub previous_start_type: u32,
    pub was_running: bool,
    pub changed_to_manual: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RamOptimizerSession {
    pub session_id: String,
    pub timestamp: String,
    pub ram_before_bytes: u64,
    pub ram_after_bytes: u64,
    pub freed_bytes: u64,
    pub closed_apps: Vec<String>,
    pub stopped_services: Vec<StoppedServiceRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RamOptimizeResult {
    pub ram_before: MemoryBreakdown,
    pub ram_after: MemoryBreakdown,
    pub freed_bytes: u64,
    pub standby_freed_bytes: u64,
    pub closed_apps: Vec<String>,
    pub failed_apps: Vec<String>,
    pub stopped_services: Vec<String>,
    pub failed_services: Vec<String>,
    pub trimmed_processes: usize,
    pub standby_flushed: bool,
    pub session: Option<RamOptimizerSession>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RamRestoreResult {
    pub restored_services: Vec<String>,
    pub failed_services: Vec<String>,
    pub session_cleared: bool,
}

// ============================================================================
// Constants & Safety Allowlists
// ============================================================================

const CORE_SPOOFABLE_NAMES: &[&str] = &[
    "svchost.exe",
    "csrss.exe",
    "lsass.exe",
    "services.exe",
    "winlogon.exe",
    "explorer.exe",
    "taskhostw.exe",
    "dwm.exe",
    "smss.exe",
    "spoolsv.exe",
];

const PROTECTED_PROCESS_NAMES: &[&str] = &[
    "system",
    "registry",
    "memory compression",
    "idle",
    "smss.exe",
    "csrss.exe",
    "wininit.exe",
    "winlogon.exe",
    "services.exe",
    "lsass.exe",
    "lsaiso.exe",
    "svchost.exe",
    "dwm.exe",
    "fontdrvhost.exe",
    "sihost.exe",
    "taskhostw.exe",
    "explorer.exe",
    "ctfmon.exe",
    "conhost.exe",
    "dllhost.exe",
    "runtimebroker.exe",
    "searchindexer.exe",
    "searchhost.exe",
    "startmenuexperiencehost.exe",
    "shellexperiencehost.exe",
    "applicationframehost.exe",
    "securityhealthservice.exe",
    "securityhealthsystray.exe",
    "msmpeng.exe",
    "nissrv.exe",
    "mpdefendercoreservice.exe",
    "audiodg.exe",
    "spoolsv.exe",
    "wudfhost.exe",
    "dashost.exe",
    "wlanext.exe",
    "vmmem",
    "vmmemwsl",
    "winmedic.exe",
];

const KNOWN_DEV_TOOLS: &[&str] = &[
    "node.exe",
    "python.exe",
    "pythonw.exe",
    "cargo.exe",
    "rustc.exe",
    "rust-analyzer.exe",
    "go.exe",
    "java.exe",
    "javaw.exe",
    "dotnet.exe",
    "git.exe",
    "ollama.exe",
    "ollama_llama_server.exe",
    "adb.exe",
];

const SAFE_BACKGROUND_BLOAT_EXACT: &[&str] = &[
    "googleupdate.exe",
    "googleupdater.exe",
    "microsoftedgeupdate.exe",
    "adobeipcbroker.exe",
    "adobedesktopservice.exe",
    "adobenotificationclient.exe",
    "adobeupdateservice.exe",
    "ccxprocess.exe",
    "cclibrary.exe",
    "armsvc.exe",
    "acrotray.exe",
    "jucheck.exe",
    "jusched.exe",
    "dropboxupdate.exe",
    "skypebackgroundhost.exe",
    "phoneexperiencehost.exe",
    "widgets.exe",
    "widgetservice.exe",
    "cortana.exe",
    "yourphone.exe",
    "crashpad_handler.exe",
    "googlecrashhandler.exe",
    "googlecrashhandler64.exe",
];

const SAFE_BACKGROUND_BLOAT_PREFIXES: &[&str] = &[
    "armourycrate",
    "icue",
    "lghub",
    "razer",
    "nahimic",
    "gamebar",
    "copilot",
];

const SAFE_WHEN_HEADLESS_APPS: &[&str] = &[
    "teams.exe",
    "ms-teams.exe",
    "steamwebhelper.exe",
    "steam.exe",
    "epicgameslauncher.exe",
    "riotclientservices.exe",
    "battle.net.exe",
    "spotify.exe",
    "discord.exe",
];

const PROTECTED_SERVICE_EXACT: &[&str] = &[
    "rpcss",
    "dcomlaunch",
    "lsm",
    "samss",
    "windefend",
    "securityhealthservice",
    "mpssvc",
    "bfe",
    "dhcp",
    "dnscache",
    "nlasvc",
    "netman",
    "lanmanworkstation",
    "lanmanserver",
    "eventlog",
    "plugplay",
    "power",
    "profsvc",
    "schedule",
    "themes",
    "audiosrv",
    "audioendpointbuilder",
    "wlansvc",
    "cryptsvc",
    "trustedinstaller",
    "wuauserv",
    "bits",
    "winmgmt",
    "usermanager",
    "brokerinfrastructure",
    "systemeventsbroker",
    "coremessagingregistrar",
    "staterepository",
    "appxsvc",
    "clipsvc",
    "usosvc",
    "waasmedicsvc",
    "storsvc",
    "sysmain",
    "sgrmbroker",
    "fontcache",
    "spooler",
    "termservice",
    "umrdpservice",
    "vaultsvc",
    "keyiso",
    "winhttpautoproxysvc",
    "nsi",
    "netprofm",
    "wcmsvc",
    "deviceassociationservice",
    "hidserv",
    "sens",
    "shellhwdetection",
    "wdnisdrv",
    "mdcoresvc",
    "dps",
    "timebrokersvc",
    "camsvc",
    "wpnservice",
    "winmedic",
];

const PROTECTED_SERVICE_PREFIXES: &[&str] = &[
    "wdi",
    "cbdhsvc",
    "cdpusersvc",
    "onesyncsvc",
    "pimindexmaintenancesvc",
    "unistorsvc",
    "userdatasvc",
    "wpnuserservice",
];

const OPTIONAL_WINDOWS_SERVICES: &[&str] = &[
    "diagtrack",
    "mapsbroker",
    "fax",
    "xblauthmanager",
    "xblgamesave",
    "xboxnetapisvc",
    "xboxgipsvc",
];

// ============================================================================
// Helpers
// ============================================================================

fn to_wide(s: &OsStr) -> Vec<u16> {
    s.encode_wide().chain(std::iter::once(0)).collect()
}

fn wide_ptr_to_string(ptr: PWSTR) -> String {
    if ptr.is_null() {
        return String::new();
    }
    unsafe {
        let mut len = 0usize;
        while *ptr.0.add(len) != 0 {
            len += 1;
        }
        String::from_utf16_lossy(std::slice::from_raw_parts(ptr.0, len))
    }
}

fn system_root_lower() -> String {
    std::env::var("SystemRoot")
        .or_else(|_| std::env::var("WINDIR"))
        .unwrap_or_else(|_| r"C:\Windows".to_string())
        .trim_end_matches('\\')
        .to_lowercase()
}

fn is_under_system_root(path_lower: &str, sys_root_lower: &str) -> bool {
    if path_lower.is_empty() {
        return false;
    }
    let normalized = path_lower.replace('/', "\\");
    let prefix = format!("{sys_root_lower}\\");
    normalized.starts_with(&prefix) || normalized == sys_root_lower
}

fn is_in_suspicious_dir(path_lower: &str) -> bool {
    let norm = path_lower.replace('/', "\\");
    if let Ok(t) = std::env::var("TEMP") {
        let tl = t.trim().trim_end_matches('\\').to_lowercase();
        if !tl.is_empty() && norm.starts_with(&tl) {
            return true;
        }
    }
    if let Ok(t) = std::env::var("TMP") {
        let tl = t.trim().trim_end_matches('\\').to_lowercase();
        if !tl.is_empty() && norm.starts_with(&tl) {
            return true;
        }
    }
    norm.contains("\\appdata\\local\\temp\\")
        || norm.contains("\\downloads\\")
        || norm.contains("\\$recycle.bin\\")
        || norm.contains("\\users\\public\\")
}

fn extract_binary_exe_path(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if let Some(rest) = trimmed.strip_prefix('"') {
        if let Some(end) = rest.find('"') {
            return rest[..end].trim().to_string();
        }
    }
    // Look for `.exe` boundary (case-insensitive)
    let low = trimmed.to_lowercase();
    if let Some(idx) = low.find(".exe") {
        return trimmed[..idx + 4].trim().to_string();
    }
    trimmed
        .split_whitespace()
        .next()
        .unwrap_or(trimmed)
        .to_string()
}

pub fn session_file_path() -> PathBuf {
    app_data_dir().join("ram_optimizer_session.json")
}

pub fn load_session_from(path: &Path) -> Option<RamOptimizerSession> {
    let text = fs::read_to_string(path).ok()?;
    let clean = text.trim_start_matches('\u{feff}');
    serde_json::from_str(clean).ok()
}

pub fn save_session_to(path: &Path, session: &RamOptimizerSession) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("Failed creating session dir: {e}"))?;
    }
    let json = serde_json::to_string_pretty(session)
        .map_err(|e| format!("Failed serializing RAM session: {e}"))?;
    let fname = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("ram_optimizer_session.json");
    let tmp = path.with_file_name(format!("{fname}.tmp.{}", Uuid::new_v4()));
    fs::write(&tmp, json).map_err(|e| format!("Failed writing temp RAM session: {e}"))?;
    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(format!("Failed committing RAM session atomically: {e}"));
    }
    Ok(())
}

pub fn load_saved_session() -> Option<RamOptimizerSession> {
    load_session_from(&session_file_path())
}

fn clear_saved_session() {
    let p = session_file_path();
    if p.exists() {
        let _ = fs::remove_file(p);
    }
}

// ============================================================================
// Layer 1: Real RAM Breakdown
// ============================================================================

pub fn query_memory_breakdown() -> MemoryBreakdown {
    let mut ms = MEMORYSTATUSEX {
        dwLength: std::mem::size_of::<MEMORYSTATUSEX>() as u32,
        ..Default::default()
    };
    let ms_ok = unsafe { GlobalMemoryStatusEx(&mut ms).is_ok() };

    let mut pi = PERFORMANCE_INFORMATION {
        cb: std::mem::size_of::<PERFORMANCE_INFORMATION>() as u32,
        ..Default::default()
    };
    let pi_ok = unsafe { GetPerformanceInfo(&mut pi, pi.cb).is_ok() };

    let page_size = if pi_ok && pi.PageSize > 0 {
        pi.PageSize as u64
    } else {
        4096
    };

    let total_bytes = if pi_ok && pi.PhysicalTotal > 0 {
        (pi.PhysicalTotal as u64).saturating_mul(page_size)
    } else if ms_ok {
        ms.ullTotalPhys
    } else {
        0
    };

    let available_bytes = if pi_ok {
        ((pi.PhysicalAvailable as u64).saturating_mul(page_size)).min(total_bytes)
    } else if ms_ok {
        ms.ullAvailPhys.min(total_bytes)
    } else {
        0
    };

    let in_use_total = total_bytes.saturating_sub(available_bytes);
    let kernel_paged_bytes = if pi_ok {
        (pi.KernelPaged as u64).saturating_mul(page_size)
    } else {
        0
    };
    let kernel_nonpaged_bytes = if pi_ok {
        (pi.KernelNonpaged as u64).saturating_mul(page_size)
    } else {
        0
    };
    let kernel_total = kernel_paged_bytes.saturating_add(kernel_nonpaged_bytes);

    let standby_cache_bytes = if pi_ok {
        ((pi.SystemCache as u64).saturating_mul(page_size)).min(available_bytes)
    } else {
        0
    };
    let free_bytes = available_bytes.saturating_sub(standby_cache_bytes);
    let active_bytes = in_use_total.saturating_sub(kernel_total);

    let commit_used_bytes = if pi_ok {
        (pi.CommitTotal as u64).saturating_mul(page_size)
    } else if ms_ok {
        ms.ullTotalPageFile.saturating_sub(ms.ullAvailPageFile)
    } else {
        0
    };
    let commit_limit_bytes = if pi_ok {
        (pi.CommitLimit as u64).saturating_mul(page_size)
    } else if ms_ok {
        ms.ullTotalPageFile
    } else {
        0
    };

    let used_percent = if total_bytes > 0 {
        ((in_use_total as f64 / total_bytes as f64) * 100.0).clamp(0.0, 100.0) as f32
    } else {
        0.0
    };

    MemoryBreakdown {
        total_bytes,
        available_bytes,
        active_bytes,
        standby_cache_bytes,
        kernel_paged_bytes,
        kernel_nonpaged_bytes,
        free_bytes,
        commit_used_bytes,
        commit_limit_bytes,
        used_percent,
    }
}

// ============================================================================
// Layer 2: Offline Authenticode Verification & Smart Process Classifier
// ============================================================================

type SigCacheKey = (String, u64, u64);

fn signature_cache() -> &'static Mutex<HashMap<SigCacheKey, SignatureStatus>> {
    static CACHE: OnceLock<Mutex<HashMap<SigCacheKey, SignatureStatus>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

pub fn verify_authenticode_offline(path: &Path) -> SignatureStatus {
    let Ok(meta) = fs::metadata(path) else {
        return SignatureStatus::Unknown;
    };
    if !meta.is_file() {
        return SignatureStatus::Unknown;
    }
    let size = meta.len();
    let mtime_secs = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let key = (path.to_string_lossy().to_lowercase(), size, mtime_secs);

    if let Ok(cache) = signature_cache().lock() {
        if let Some(&status) = cache.get(&key) {
            return status;
        }
    }

    let wide = to_wide(path.as_os_str());
    let mut file_info = WINTRUST_FILE_INFO {
        cbStruct: std::mem::size_of::<WINTRUST_FILE_INFO>() as u32,
        pcwszFilePath: PCWSTR(wide.as_ptr()),
        hFile: HANDLE::default(),
        pgKnownSubject: std::ptr::null_mut(),
    };

    let mut trust_data = WINTRUST_DATA {
        cbStruct: std::mem::size_of::<WINTRUST_DATA>() as u32,
        pPolicyCallbackData: std::ptr::null_mut(),
        pSIPClientData: std::ptr::null_mut(),
        dwUIChoice: WTD_UI_NONE,
        fdwRevocationChecks: WTD_REVOKE_NONE,
        dwUnionChoice: WTD_CHOICE_FILE,
        Anonymous: WINTRUST_DATA_0 {
            pFile: &mut file_info,
        },
        dwStateAction: WTD_STATEACTION_VERIFY,
        hWVTStateData: HANDLE::default(),
        pwszURLReference: PWSTR::null(),
        // Strictly offline: never touch the network for CRL/OCSP/AIA fetches.
        dwProvFlags: WTD_REVOCATION_CHECK_NONE | WTD_CACHE_ONLY_URL_RETRIEVAL,
        dwUIContext: windows::Win32::Security::WinTrust::WINTRUST_DATA_UICONTEXT(0),
        pSignatureSettings: std::ptr::null_mut(),
    };

    let mut policy_guid = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    let verify_code = unsafe {
        WinVerifyTrust(
            HWND::default(),
            &mut policy_guid,
            (&mut trust_data as *mut WINTRUST_DATA).cast(),
        )
    };

    // Always close the WinVerifyTrust state handle to prevent leaks.
    trust_data.dwStateAction = WTD_STATEACTION_CLOSE;
    unsafe {
        let _ = WinVerifyTrust(
            HWND::default(),
            &mut policy_guid,
            (&mut trust_data as *mut WINTRUST_DATA).cast(),
        );
    }

    // TRUST_E_NOSIGNATURE = 0x800B0100 (-2146762496)
    // TRUST_E_EXPLICIT_DISTRUST = 0x800B0111, CRYPT_E_SECURITY_SETTINGS = 0x80092026
    // TRUST_E_BAD_DIGEST = 0x80096010, TRUST_E_SUBJECT_NOT_TRUSTED = 0x800B0004
    let status = match verify_code as u32 {
        0 => SignatureStatus::Signed,
        0x800B_0100 => SignatureStatus::Unsigned,
        0x800B_0111 | 0x8009_6010 | 0x800B_0004 | 0x800B_0101 | 0x800B_0109 | 0x8009_2026 => {
            SignatureStatus::Invalid
        }
        _ => SignatureStatus::Unsigned,
    };

    if let Ok(mut cache) = signature_cache().lock() {
        cache.insert(key, status);
    }
    status
}

fn collect_visible_window_pids() -> HashSet<u32> {
    unsafe extern "system" fn enum_proc(hwnd: HWND, lparam: LPARAM) -> BOOL {
        if IsWindowVisible(hwnd).as_bool() {
            let mut pid = 0u32;
            GetWindowThreadProcessId(hwnd, Some(&mut pid));
            if pid != 0 {
                let set = &mut *(lparam.0 as *mut HashSet<u32>);
                set.insert(pid);
            }
        }
        BOOL(1)
    }

    let mut set = HashSet::new();
    unsafe {
        let _ = EnumWindows(Some(enum_proc), LPARAM(&mut set as *mut HashSet<u32> as isize));
    }
    set
}

fn is_spoofed_system_binary(exe_lower: &str, exe_path_lower: &str, sys_root_lower: &str) -> bool {
    if !CORE_SPOOFABLE_NAMES.contains(&exe_lower) {
        return false;
    }
    if exe_path_lower.is_empty() {
        return false;
    }
    !is_under_system_root(exe_path_lower, sys_root_lower)
}

pub fn is_protected_process_name(exe_name: &str, exe_path: &str, pid: u32) -> bool {
    if pid == 0 || pid == 4 || pid == std::process::id() {
        return true;
    }
    let exe_low = exe_name.trim().to_lowercase();
    let path_low = exe_path.trim().to_lowercase();
    let sys_root = system_root_lower();
    if is_spoofed_system_binary(&exe_low, &path_low, &sys_root) {
        return false;
    }
    PROTECTED_PROCESS_NAMES.contains(&exe_low.as_str())
}

pub fn matches_keep_running(app_name: &str, exe_name: &str, keep_running: &[String]) -> bool {
    let app_low = app_name.trim().to_lowercase();
    let exe_low = exe_name.trim().to_lowercase();
    keep_running.iter().any(|entry| {
        let k = entry.trim().to_lowercase();
        !k.is_empty() && (k == exe_low || k == app_low)
    })
}

pub fn classify_process_candidate(
    exe_name: &str,
    exe_path: &str,
    pid: u32,
    has_visible_window: bool,
    signature_status: SignatureStatus,
    sys_root_lower: &str,
) -> (RamSafetyTier, &'static str, &'static str) {
    let exe_low = exe_name.trim().to_lowercase();
    let path_low = exe_path.trim().to_lowercase();

    if pid == 0 || pid == 4 || pid == std::process::id() {
        return (
            RamSafetyTier::Protected,
            "Core Windows or WinMedic host process (locked for stability).",
            "پردازش هسته ویندوز یا خود WinMedic (برای پایداری قفل شده است).",
        );
    }

    // 1. Check spoofing BEFORE allowlist so a fake svchost.exe in %TEMP% is NEVER treated as protected.
    if is_spoofed_system_binary(&exe_low, &path_low, sys_root_lower) {
        return (
            RamSafetyTier::Suspicious,
            "System binary name running outside Windows directory — possible spoofing.",
            "نام فایل سیستمی خارج از پوشه ویندوز در حال اجراست — احتمال جعل یا بدافزار.",
        );
    }

    // 2. Protected core Windows processes.
    if PROTECTED_PROCESS_NAMES.contains(&exe_low.as_str()) {
        return (
            RamSafetyTier::Protected,
            "Critical Windows operating system process (locked).",
            "پردازش حیاتی سیستم‌عامل ویندوز (قفل‌شده).",
        );
    }

    // 3. Invalid signature is always suspicious.
    if signature_status == SignatureStatus::Invalid {
        return (
            RamSafetyTier::Suspicious,
            "Digital signature failed offline verification.",
            "امضای دیجیتال فایل در بررسی آفلاین نامعتبر بود.",
        );
    }

    // 4. Unsigned binary launched from temporary/downloads/public/recycle directories.
    if !path_low.is_empty()
        && is_in_suspicious_dir(&path_low)
        && signature_status != SignatureStatus::Signed
    {
        return (
            RamSafetyTier::Suspicious,
            "Unsigned executable launched from Temp, Downloads, Public, or Recycle Bin.",
            "فایل بدون امضا از پوشه موقت، دانلودها، Public یا سطل بازیافت اجرا شده است.",
        );
    }

    // 5. Known always-safe background updaters / telemetry / OEM bloat.
    let stem_low = exe_low.strip_suffix(".exe").unwrap_or(&exe_low);
    if SAFE_BACKGROUND_BLOAT_EXACT.contains(&exe_low.as_str())
        || (!has_visible_window
            && SAFE_BACKGROUND_BLOAT_PREFIXES
                .iter()
                .any(|p| stem_low.starts_with(p)))
    {
        return (
            RamSafetyTier::Safe,
            "Known background updater, telemetry, or OEM helper — safe to close.",
            "اپدیت‌کننده، تله‌متری یا ابزار پس‌زمینه شناخته‌شده — بستن آن امن است.",
        );
    }

    // 6. Tray-resident launchers & chat/media apps when no visible window is open.
    if !has_visible_window && SAFE_WHEN_HEADLESS_APPS.contains(&exe_low.as_str()) {
        return (
            RamSafetyTier::Safe,
            "Running silently in the background/tray with no open window.",
            "بدون پنجره باز در پس‌زمینه/Tray در حال اجراست — بستن آن امن است.",
        );
    }

    // 7. Unsigned background executables (excluding known dev/build runtimes).
    if !has_visible_window
        && signature_status == SignatureStatus::Unsigned
        && !KNOWN_DEV_TOOLS.contains(&exe_low.as_str())
    {
        return (
            RamSafetyTier::Suspicious,
            "Unsigned background executable — verify before closing.",
            "فایل اجرایی پس‌زمینه بدون امضای دیجیتال — پیش از بستن بررسی کنید.",
        );
    }

    // 8. Everything else is user/active software requiring conscious choice.
    if has_visible_window {
        (
            RamSafetyTier::CheckFirst,
            "Active desktop app with an open window — save work before closing.",
            "برنامه فعال دارای پنجره باز — پیش از بستن، کارهای خود را ذخیره کنید.",
        )
    } else {
        (
            RamSafetyTier::CheckFirst,
            "Background app or helper process — review before closing.",
            "برنامه یا پردازش کمکی پس‌زمینه — پیش از بستن بررسی کنید.",
        )
    }
}

pub fn select_focus_mode_app_ids(apps: &[RamAppCandidate]) -> Vec<String> {
    select_profile_app_ids(RamProfile::MinimalRam, apps)
}

const GAME_MODE_KEEP_APPS: &[&str] = &[
    "steam",
    "steamwebhelper",
    "epicgameslauncher",
    "discord",
    "riotclient",
    "riotclientservices",
    "battle.net",
    "obs64",
    "obs32",
    "gog galaxy",
    "galaxyclient",
    "playnite",
];

const GAME_MODE_CLOSE_APPS: &[&str] = &[
    "chrome",
    "msedge",
    "brave",
    "firefox",
    "opera",
    "vivaldi",
    "code",
    "cursor",
    "windsurf",
    "teams",
    "ms-teams",
    "slack",
    "adobe",
    "onedrive",
    "winword",
    "excel",
    "powerpnt",
    "outlook",
];

const AI_CODING_KEEP_APPS: &[&str] = &[
    "code",
    "cursor",
    "windsurf",
    "devenv",
    "idea64",
    "pycharm64",
    "rustrover64",
    "webstorm64",
    "rider64",
    "windowsterminal",
    "wt",
    "ollama",
    "ollama app",
    "ollama_llama_server",
    "lm studio",
    "docker desktop",
    "docker",
    "node",
    "cargo",
    "rustc",
    "rust-analyzer",
    "python",
    "pythonw",
    "go",
    "git",
];

const AI_CODING_CLOSE_APPS: &[&str] = &[
    "steam",
    "steamwebhelper",
    "epicgameslauncher",
    "riotclient",
    "battle.net",
    "galaxyclient",
    "spotify",
    "discord",
    "slack",
    "teams",
    "ms-teams",
    "telegram",
    "armourycrate",
    "icue",
    "lghub",
    "razer",
];

const BATTERY_BLOAT_APPS: &[&str] = &[
    "teams",
    "ms-teams",
    "slack",
    "discord",
    "steam",
    "steamwebhelper",
    "epicgameslauncher",
    "spotify",
    "chrome",
    "msedge",
    "brave",
    "widgets",
];

fn app_matches_any_token(app: &RamAppCandidate, tokens: &[&str]) -> bool {
    let exe_low = app.exe_name.to_lowercase();
    let stem = exe_low.strip_suffix(".exe").unwrap_or(&exe_low);
    let name_low = app.app_name.to_lowercase();
    tokens.iter().any(|t| {
        if t.len() <= 3 {
            stem == *t || name_low == *t
        } else {
            stem == *t || name_low == *t || stem.starts_with(t) || name_low.contains(t)
        }
    })
}

pub fn select_profile_app_ids(profile: RamProfile, apps: &[RamAppCandidate]) -> Vec<String> {
    let mut ids = Vec::new();
    for app in apps {
        if !app.can_close || app.is_keep_running || app.safety_tier == RamSafetyTier::Protected {
            continue;
        }
        let select = match profile {
            RamProfile::MinimalRam => {
                app.safety_tier == RamSafetyTier::Safe
                    || (app.safety_tier == RamSafetyTier::CheckFirst
                        && !app.has_visible_window
                        && !KNOWN_DEV_TOOLS.contains(&app.exe_name.to_lowercase().as_str()))
            }
            RamProfile::GameMode => {
                if app_matches_any_token(app, GAME_MODE_KEEP_APPS) {
                    false
                } else {
                    app.safety_tier == RamSafetyTier::Safe
                        || app_matches_any_token(app, GAME_MODE_CLOSE_APPS)
                }
            }
            RamProfile::AiCoding => {
                if app_matches_any_token(app, AI_CODING_KEEP_APPS) {
                    false
                } else {
                    app.safety_tier == RamSafetyTier::Safe
                        || (!app.has_visible_window
                            && app_matches_any_token(app, AI_CODING_CLOSE_APPS))
                        || app_matches_any_token(app, AI_CODING_CLOSE_APPS)
                }
            }
            RamProfile::BatterySaver => {
                app.safety_tier == RamSafetyTier::Safe
                    || app.cpu_percent >= 2.0
                    || (!app.has_visible_window && app_matches_any_token(app, BATTERY_BLOAT_APPS))
            }
        };
        if select {
            ids.push(app.id.clone());
        }
    }
    ids
}

/// Returns `(stop_linked_services, force_close_headless, flush_standby_cache, trim_background_working_sets)`.
pub fn profile_recommended_options(profile: RamProfile, is_admin: bool) -> (bool, bool, bool, bool) {
    match profile {
        RamProfile::MinimalRam => (true, true, is_admin, true),
        RamProfile::GameMode => (true, true, is_admin, true),
        RamProfile::AiCoding => (true, true, false, true),
        RamProfile::BatterySaver => (true, true, false, true),
    }
}

// ============================================================================
// Layer 2B: Live Per-Process TCP/UDP Network Inspector (Win32 IP Helper)
// ============================================================================

pub fn is_external_ipv4(ip: Ipv4Addr) -> bool {
    let oct = ip.octets();
    if ip.is_unspecified()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_multicast()
        || ip.is_broadcast()
    {
        return false;
    }
    // RFC1918 private ranges + CGNAT 100.64.0.0/10
    if oct[0] == 10
        || (oct[0] == 172 && (16..=31).contains(&oct[1]))
        || (oct[0] == 192 && oct[1] == 168)
        || (oct[0] == 100 && (64..=127).contains(&oct[1]))
    {
        return false;
    }
    true
}

pub fn is_external_ipv6(ip: Ipv6Addr) -> bool {
    if ip.is_unspecified() || ip.is_loopback() || ip.is_multicast() {
        return false;
    }
    let seg0 = ip.segments()[0];
    // Unique local fc00::/7 or link-local fe80::/10
    if (seg0 & 0xfe00) == 0xfc00 || (seg0 & 0xffc0) == 0xfe80 {
        return false;
    }
    if let Some(mapped) = ip.to_ipv4_mapped() {
        return is_external_ipv4(mapped);
    }
    true
}

fn tcp_state_label(state: u32) -> &'static str {
    match state {
        1 => "CLOSED",
        2 => "LISTEN",
        3 => "SYN_SENT",
        4 => "SYN_RCVD",
        5 => "ESTABLISHED",
        6 => "FIN_WAIT1",
        7 => "FIN_WAIT2",
        8 => "CLOSE_WAIT",
        9 => "CLOSING",
        10 => "LAST_ACK",
        11 => "TIME_WAIT",
        12 => "DELETE_TCB",
        _ => "UNKNOWN",
    }
}

fn decode_win32_port(raw: u32) -> u16 {
    u16::from_be((raw & 0xFFFF) as u16)
}

fn ipv4_from_win32(raw: u32) -> Ipv4Addr {
    Ipv4Addr::from(raw.to_ne_bytes())
}

pub fn enumerate_process_network_endpoints() -> HashMap<u32, Vec<ProcessNetworkEndpoint>> {
    let mut map: HashMap<u32, Vec<ProcessNetworkEndpoint>> = HashMap::new();

    // TCP IPv4
    let mut size = 0u32;
    let res = unsafe {
        GetExtendedTcpTable(None, &mut size, false, AF_INET.0 as u32, TCP_TABLE_OWNER_PID_ALL, 0)
    };
    if res == ERROR_INSUFFICIENT_BUFFER.0 && size > 0 {
        let mut buf = vec![0u8; size as usize];
        let ok = unsafe {
            GetExtendedTcpTable(
                Some(buf.as_mut_ptr().cast()),
                &mut size,
                false,
                AF_INET.0 as u32,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            )
        };
        if ok == NO_ERROR.0 && buf.len() >= std::mem::size_of::<u32>() {
            let table = unsafe { &*buf.as_ptr().cast::<MIB_TCPTABLE_OWNER_PID>() };
            let count = table.dwNumEntries as usize;
            let base = table.table.as_ptr();
            let max_fit = (buf.len()
                .saturating_sub(std::mem::size_of::<u32>()))
                / std::mem::size_of::<windows::Win32::NetworkManagement::IpHelper::MIB_TCPROW_OWNER_PID>();
            for i in 0..count.min(max_fit) {
                let row = unsafe { &*base.add(i) };
                let pid = row.dwOwningPid;
                if pid == 0 {
                    continue;
                }
                let local_ip = ipv4_from_win32(row.dwLocalAddr);
                let remote_ip = ipv4_from_win32(row.dwRemoteAddr);
                let state = tcp_state_label(row.dwState).to_string();
                let is_ext = row.dwState != 2 && is_external_ipv4(remote_ip);
                map.entry(pid).or_default().push(ProcessNetworkEndpoint {
                    protocol: "TCP".to_string(),
                    local_addr: local_ip.to_string(),
                    local_port: decode_win32_port(row.dwLocalPort),
                    remote_addr: remote_ip.to_string(),
                    remote_port: decode_win32_port(row.dwRemotePort),
                    state,
                    is_external: is_ext,
                });
            }
        }
    }

    // TCP IPv6
    let mut size6 = 0u32;
    let res6 = unsafe {
        GetExtendedTcpTable(None, &mut size6, false, AF_INET6.0 as u32, TCP_TABLE_OWNER_PID_ALL, 0)
    };
    if res6 == ERROR_INSUFFICIENT_BUFFER.0 && size6 > 0 {
        let mut buf = vec![0u8; size6 as usize];
        let ok = unsafe {
            GetExtendedTcpTable(
                Some(buf.as_mut_ptr().cast()),
                &mut size6,
                false,
                AF_INET6.0 as u32,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            )
        };
        if ok == NO_ERROR.0 && buf.len() >= std::mem::size_of::<u32>() {
            let table = unsafe { &*buf.as_ptr().cast::<MIB_TCP6TABLE_OWNER_PID>() };
            let count = table.dwNumEntries as usize;
            let base = table.table.as_ptr();
            let max_fit = (buf.len()
                .saturating_sub(std::mem::size_of::<u32>()))
                / std::mem::size_of::<windows::Win32::NetworkManagement::IpHelper::MIB_TCP6ROW_OWNER_PID>();
            for i in 0..count.min(max_fit) {
                let row = unsafe { &*base.add(i) };
                let pid = row.dwOwningPid;
                if pid == 0 {
                    continue;
                }
                let local_ip = Ipv6Addr::from(row.ucLocalAddr);
                let remote_ip = Ipv6Addr::from(row.ucRemoteAddr);
                let state = tcp_state_label(row.dwState).to_string();
                let is_ext = row.dwState != 2 && is_external_ipv6(remote_ip);
                map.entry(pid).or_default().push(ProcessNetworkEndpoint {
                    protocol: "TCP6".to_string(),
                    local_addr: local_ip.to_string(),
                    local_port: decode_win32_port(row.dwLocalPort),
                    remote_addr: remote_ip.to_string(),
                    remote_port: decode_win32_port(row.dwRemotePort),
                    state,
                    is_external: is_ext,
                });
            }
        }
    }

    // UDP IPv4
    let mut usize4 = 0u32;
    let ures4 = unsafe {
        GetExtendedUdpTable(None, &mut usize4, false, AF_INET.0 as u32, UDP_TABLE_OWNER_PID, 0)
    };
    if ures4 == ERROR_INSUFFICIENT_BUFFER.0 && usize4 > 0 {
        let mut buf = vec![0u8; usize4 as usize];
        let ok = unsafe {
            GetExtendedUdpTable(
                Some(buf.as_mut_ptr().cast()),
                &mut usize4,
                false,
                AF_INET.0 as u32,
                UDP_TABLE_OWNER_PID,
                0,
            )
        };
        if ok == NO_ERROR.0 && buf.len() >= std::mem::size_of::<u32>() {
            let table = unsafe { &*buf.as_ptr().cast::<MIB_UDPTABLE_OWNER_PID>() };
            let count = table.dwNumEntries as usize;
            let base = table.table.as_ptr();
            let max_fit = (buf.len()
                .saturating_sub(std::mem::size_of::<u32>()))
                / std::mem::size_of::<windows::Win32::NetworkManagement::IpHelper::MIB_UDPROW_OWNER_PID>();
            for i in 0..count.min(max_fit) {
                let row = unsafe { &*base.add(i) };
                let pid = row.dwOwningPid;
                if pid == 0 {
                    continue;
                }
                let local_ip = ipv4_from_win32(row.dwLocalAddr);
                map.entry(pid).or_default().push(ProcessNetworkEndpoint {
                    protocol: "UDP".to_string(),
                    local_addr: local_ip.to_string(),
                    local_port: decode_win32_port(row.dwLocalPort),
                    remote_addr: "*".to_string(),
                    remote_port: 0,
                    state: "BOUND".to_string(),
                    is_external: false,
                });
            }
        }
    }

    // UDP IPv6
    let mut usize6 = 0u32;
    let ures6 = unsafe {
        GetExtendedUdpTable(None, &mut usize6, false, AF_INET6.0 as u32, UDP_TABLE_OWNER_PID, 0)
    };
    if ures6 == ERROR_INSUFFICIENT_BUFFER.0 && usize6 > 0 {
        let mut buf = vec![0u8; usize6 as usize];
        let ok = unsafe {
            GetExtendedUdpTable(
                Some(buf.as_mut_ptr().cast()),
                &mut usize6,
                false,
                AF_INET6.0 as u32,
                UDP_TABLE_OWNER_PID,
                0,
            )
        };
        if ok == NO_ERROR.0 && buf.len() >= std::mem::size_of::<u32>() {
            let table = unsafe { &*buf.as_ptr().cast::<MIB_UDP6TABLE_OWNER_PID>() };
            let count = table.dwNumEntries as usize;
            let base = table.table.as_ptr();
            let max_fit = (buf.len()
                .saturating_sub(std::mem::size_of::<u32>()))
                / std::mem::size_of::<windows::Win32::NetworkManagement::IpHelper::MIB_UDP6ROW_OWNER_PID>();
            for i in 0..count.min(max_fit) {
                let row = unsafe { &*base.add(i) };
                let pid = row.dwOwningPid;
                if pid == 0 {
                    continue;
                }
                let local_ip = Ipv6Addr::from(row.ucLocalAddr);
                map.entry(pid).or_default().push(ProcessNetworkEndpoint {
                    protocol: "UDP6".to_string(),
                    local_addr: local_ip.to_string(),
                    local_port: decode_win32_port(row.dwLocalPort),
                    remote_addr: "*".to_string(),
                    remote_port: 0,
                    state: "BOUND".to_string(),
                    is_external: false,
                });
            }
        }
    }

    map
}

// ============================================================================
// Layer 2C: Memory Leak Watcher (Ring Buffer & Monotonic Growth Detector)
// ============================================================================

const MAX_LEAK_SAMPLES: usize = 24;
const LEAK_MIN_SAMPLES: usize = 3;
const LEAK_MIN_SPAN_SECS: u64 = 30;
const LEAK_MIN_DELTA_BYTES: i64 = 32 * 1024 * 1024;
const LEAK_MIN_RATE_MB_PER_MIN: f32 = 2.0;
const LEAK_MIN_UPWARD_RATIO: f32 = 0.70;

type LeakHistoryMap = HashMap<String, VecDeque<(Instant, u64)>>;

static RAM_LEAK_HISTORY: OnceLock<Mutex<LeakHistoryMap>> = OnceLock::new();

fn leak_history() -> &'static Mutex<LeakHistoryMap> {
    RAM_LEAK_HISTORY.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Analyzes `(elapsed_secs, memory_bytes)` samples ordered oldest -> newest.
/// Returns `(is_potential_leak, delta_bytes, rate_mb_per_min)`.
pub fn analyze_leak_samples(samples: &[(u64, u64)]) -> (bool, i64, f32) {
    if samples.len() < 2 {
        return (false, 0, 0.0);
    }
    let first = samples[0];
    let last = samples[samples.len() - 1];
    let span_secs = last.0.saturating_sub(first.0);
    let delta = last.1 as i64 - first.1 as i64;
    if span_secs == 0 {
        return (false, delta, 0.0);
    }
    let rate_mb_per_min = (delta as f64 / (1024.0 * 1024.0)) / (span_secs as f64 / 60.0);
    let mut non_decreasing_steps = 0usize;
    let total_steps = samples.len() - 1;
    for pair in samples.windows(2) {
        if pair[1].1 >= pair[0].1 {
            non_decreasing_steps += 1;
        }
    }
    let upward_ratio = non_decreasing_steps as f32 / total_steps as f32;
    let is_leak = samples.len() >= LEAK_MIN_SAMPLES
        && span_secs >= LEAK_MIN_SPAN_SECS
        && delta >= LEAK_MIN_DELTA_BYTES
        && upward_ratio >= LEAK_MIN_UPWARD_RATIO
        && (rate_mb_per_min as f32) >= LEAK_MIN_RATE_MB_PER_MIN;
    (is_leak, delta, rate_mb_per_min as f32)
}

fn record_and_analyze_leak(app_id: &str, mem_bytes: u64, now: Instant) -> (bool, i64, f32, usize) {
    let Ok(mut map) = leak_history().lock() else {
        return (false, 0, 0.0, 1);
    };
    let dq = map.entry(app_id.to_string()).or_default();
    let should_push = dq
        .back()
        .map(|(t, _)| now.duration_since(*t).as_secs() >= 5)
        .unwrap_or(true);
    if should_push {
        dq.push_back((now, mem_bytes));
        while dq.len() > MAX_LEAK_SAMPLES {
            dq.pop_front();
        }
    }
    let count = dq.len();
    let Some((t0, _)) = dq.front().copied() else {
        return (false, 0, 0.0, count);
    };
    let normalized: Vec<(u64, u64)> = dq
        .iter()
        .map(|(t, m)| (t.duration_since(t0).as_secs(), *m))
        .collect();
    let (is_leak, delta, rate) = analyze_leak_samples(&normalized);
    (is_leak, delta, rate, count)
}

// ============================================================================
// Layer 3: Process-to-Service Mapper (Win32 SCM)
// ============================================================================

struct ScHandleGuard(SC_HANDLE);

impl Drop for ScHandleGuard {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            unsafe {
                let _ = CloseServiceHandle(self.0);
            }
        }
    }
}

fn start_type_label(raw: u32) -> &'static str {
    match raw {
        x if x == SERVICE_BOOT_START.0 => "Boot",
        x if x == SERVICE_SYSTEM_START.0 => "System",
        x if x == SERVICE_AUTO_START.0 => "Auto",
        x if x == SERVICE_DEMAND_START.0 => "Manual",
        x if x == SERVICE_DISABLED.0 => "Disabled",
        _ => "Unknown",
    }
}

pub fn is_protected_windows_service(service_name: &str, binary_path: &str) -> bool {
    let svc_low = service_name.trim().to_lowercase();
    if svc_low.is_empty() {
        return true;
    }
    if OPTIONAL_WINDOWS_SERVICES.contains(&svc_low.as_str()) {
        return false;
    }
    if PROTECTED_SERVICE_EXACT.contains(&svc_low.as_str()) {
        return true;
    }
    if PROTECTED_SERVICE_PREFIXES
        .iter()
        .any(|p| svc_low.starts_with(p))
    {
        return true;
    }
    let exe = extract_binary_exe_path(binary_path).to_lowercase();
    if exe.is_empty() {
        return true;
    }
    if exe.ends_with("\\svchost.exe") || exe == "svchost.exe" {
        return true;
    }
    let sys_root = system_root_lower();
    is_under_system_root(&exe, &sys_root)
}

fn classify_service(
    service_name: &str,
    binary_path: &str,
) -> (bool, RamSafetyTier, &'static str, &'static str) {
    let svc_low = service_name.trim().to_lowercase();
    if is_protected_windows_service(&svc_low, binary_path) {
        return (
            true,
            RamSafetyTier::Protected,
            "Protected Windows system service (locked).",
            "سرویس حیاتی ویندوز (قفل‌شده).",
        );
    }
    if OPTIONAL_WINDOWS_SERVICES.contains(&svc_low.as_str()) {
        return (
            false,
            RamSafetyTier::CheckFirst,
            "Optional Windows telemetry/Xbox/fax service — safe to stop manually.",
            "سرویس اختیاری ویندوز (تله‌متری/Xbox/فکس) — امکان توقف دستی دارد.",
        );
    }
    if svc_low.contains("update")
        || svc_low.contains("telemetry")
        || svc_low.contains("crash")
        || svc_low.contains("armoury")
        || svc_low.contains("razer")
        || svc_low.contains("icue")
        || svc_low.contains("lghub")
        || svc_low.contains("adobe")
    {
        (
            false,
            RamSafetyTier::Safe,
            "Third-party updater, telemetry, or vendor helper service.",
            "سرویس آپدیت، تله‌متری یا کمکی نرم‌افزار جانبی.",
        )
    } else {
        (
            false,
            RamSafetyTier::CheckFirst,
            "Third-party background service — verify before stopping.",
            "سرویس پس‌زمینه نرم‌افزار جانبی — پیش از توقف بررسی کنید.",
        )
    }
}

fn query_service_config_details(scm: SC_HANDLE, svc_name: &str) -> (String, u32) {
    let wide = to_wide(OsStr::new(svc_name));
    let Ok(raw_handle) = (unsafe { OpenServiceW(scm, PCWSTR(wide.as_ptr()), SERVICE_QUERY_CONFIG) })
    else {
        return (String::new(), SERVICE_NO_CHANGE);
    };
    let svc = ScHandleGuard(raw_handle);

    let mut needed = 0u32;
    let _ = unsafe { QueryServiceConfigW(svc.0, None, 0, &mut needed) };
    if needed == 0 {
        return (String::new(), SERVICE_NO_CHANGE);
    }

    let mut buf = vec![0u8; needed as usize];
    let ok = unsafe {
        QueryServiceConfigW(
            svc.0,
            Some(buf.as_mut_ptr().cast::<QUERY_SERVICE_CONFIGW>()),
            needed,
            &mut needed,
        )
    };
    if ok.is_err() {
        return (String::new(), SERVICE_NO_CHANGE);
    }

    let cfg = unsafe { &*buf.as_ptr().cast::<QUERY_SERVICE_CONFIGW>() };
    let bin = wide_ptr_to_string(cfg.lpBinaryPathName);
    let start_raw = cfg.dwStartType.0;
    (bin, start_raw)
}

pub fn enumerate_running_services() -> Vec<LinkedServiceInfo> {
    let Ok(raw_scm) = (unsafe { OpenSCManagerW(None, None, SC_MANAGER_ENUMERATE_SERVICE) }) else {
        return Vec::new();
    };
    let scm = ScHandleGuard(raw_scm);

    let mut bytes_needed = 0u32;
    let mut services_returned = 0u32;
    let mut resume_handle = 0u32;

    let _ = unsafe {
        EnumServicesStatusExW(
            scm.0,
            SC_ENUM_PROCESS_INFO,
            SERVICE_WIN32,
            SERVICE_ACTIVE,
            None,
            &mut bytes_needed,
            &mut services_returned,
            Some(&mut resume_handle),
            None,
        )
    };

    if bytes_needed == 0 {
        return Vec::new();
    }

    let mut buf = vec![0u8; bytes_needed as usize];
    resume_handle = 0;
    let res = unsafe {
        EnumServicesStatusExW(
            scm.0,
            SC_ENUM_PROCESS_INFO,
            SERVICE_WIN32,
            SERVICE_ACTIVE,
            Some(&mut buf),
            &mut bytes_needed,
            &mut services_returned,
            Some(&mut resume_handle),
            None,
        )
    };
    if res.is_err() || services_returned == 0 {
        return Vec::new();
    }

    let slice = unsafe {
        std::slice::from_raw_parts(
            buf.as_ptr().cast::<ENUM_SERVICE_STATUS_PROCESSW>(),
            services_returned as usize,
        )
    };

    let mut out = Vec::with_capacity(slice.len());
    for entry in slice {
        let service_name = wide_ptr_to_string(entry.lpServiceName);
        if service_name.is_empty() {
            continue;
        }
        let display_name = wide_ptr_to_string(entry.lpDisplayName);
        let pid_val = entry.ServiceStatusProcess.dwProcessId;
        let pid = if pid_val > 0 { Some(pid_val) } else { None };
        let (binary_path, start_type_raw) = query_service_config_details(scm.0, &service_name);
        let (is_protected, safety_tier, reason_en, reason_fa) =
            classify_service(&service_name, &binary_path);

        out.push(LinkedServiceInfo {
            service_name,
            display_name: if display_name.is_empty() {
                "Windows Service".to_string()
            } else {
                display_name
            },
            pid,
            state: "Running".to_string(),
            start_type: start_type_label(start_type_raw).to_string(),
            start_type_raw,
            binary_path,
            is_protected,
            safety_tier,
            reason_en: reason_en.to_string(),
            reason_fa: reason_fa.to_string(),
        });
    }

    out.sort_by_key(|a| a.display_name.to_lowercase());
    out
}

// ============================================================================
// Full Scan Pipeline
// ============================================================================

fn parse_gpu_perf_pid(name: &str) -> Option<u32> {
    let idx = name.find("pid_")?;
    let rest = &name[idx + 4..];
    let end = rest.find('_').unwrap_or(rest.len());
    rest[..end].parse::<u32>().ok()
}

fn collect_gpu_memory_by_pid() -> HashMap<u32, u64> {
    let mut map: HashMap<u32, u64> = HashMap::new();
    let Ok(wmi_con) = wmi::WMIConnection::new() else {
        return map;
    };
    let Ok(rows) = wmi_con.raw_query::<HashMap<String, wmi::Variant>>(
        "SELECT Name, DedicatedUsage, SharedUsage FROM Win32_PerfFormattedData_GPUPerformanceCounters_GPUProcessMemory",
    ) else {
        return map;
    };
    let to_u64 = |v: Option<&wmi::Variant>| -> u64 {
        match v {
            Some(wmi::Variant::UI8(n)) => *n,
            Some(wmi::Variant::I8(n)) if *n > 0 => *n as u64,
            Some(wmi::Variant::UI4(n)) => *n as u64,
            Some(wmi::Variant::I4(n)) if *n > 0 => *n as u64,
            Some(wmi::Variant::String(s)) => s.trim().parse::<u64>().unwrap_or(0),
            _ => 0,
        }
    };
    for row in rows {
        let Some(wmi::Variant::String(name)) = row.get("Name") else {
            continue;
        };
        let Some(pid) = parse_gpu_perf_pid(name) else {
            continue;
        };
        let bytes = to_u64(row.get("DedicatedUsage")).saturating_add(to_u64(row.get("SharedUsage")));
        if bytes > 0 {
            *map.entry(pid).or_insert(0) = map.get(&pid).copied().unwrap_or(0).saturating_add(bytes);
        }
    }
    map
}

fn fmt_mb_compact(bytes: u64) -> String {
    let mb = bytes as f64 / (1024.0 * 1024.0);
    if mb >= 1024.0 {
        format!("{:.2} GB", mb / 1024.0)
    } else if mb >= 1.0 {
        format!("{:.1} MB", mb)
    } else {
        format!("{:.0} KB", bytes as f64 / 1024.0)
    }
}

fn build_resource_hog_lists(
    apps: &[RamAppCandidate],
) -> (Vec<ResourceHogEntry>, Vec<ResourceHogEntry>, Vec<ResourceHogEntry>) {
    let mut cpu_list: Vec<&RamAppCandidate> = apps
        .iter()
        .filter(|a| a.cpu_percent >= 2.0)
        .collect();
    cpu_list.sort_by(|a, b| b.cpu_percent.partial_cmp(&a.cpu_percent).unwrap_or(std::cmp::Ordering::Equal));
    let top_cpu = cpu_list
        .into_iter()
        .take(5)
        .map(|a| ResourceHogEntry {
            app_id: a.id.clone(),
            display_name: a.app_name.clone(),
            value_bytes_or_pct: a.cpu_percent.round().max(0.0) as u64,
            detail_en: format!("{:.1}% CPU ({} proc)", a.cpu_percent, a.process_count),
            detail_fa: format!("{:.1}% پردازنده ({} پردازش)", a.cpu_percent, a.process_count),
        })
        .collect();

    let mut disk_list: Vec<&RamAppCandidate> = apps
        .iter()
        .filter(|a| a.disk_read_bytes.saturating_add(a.disk_write_bytes) >= 256 * 1024)
        .collect();
    disk_list.sort_by_key(|a| std::cmp::Reverse(a.disk_read_bytes.saturating_add(a.disk_write_bytes)));
    let top_disk = disk_list
        .into_iter()
        .take(5)
        .map(|a| {
            let total = a.disk_read_bytes.saturating_add(a.disk_write_bytes);
            ResourceHogEntry {
                app_id: a.id.clone(),
                display_name: a.app_name.clone(),
                value_bytes_or_pct: total,
                detail_en: format!(
                    "R: {} / W: {}",
                    fmt_mb_compact(a.disk_read_bytes),
                    fmt_mb_compact(a.disk_write_bytes)
                ),
                detail_fa: format!(
                    "خواندن: {} / نوشتن: {}",
                    fmt_mb_compact(a.disk_read_bytes),
                    fmt_mb_compact(a.disk_write_bytes)
                ),
            }
        })
        .collect();

    let mut gpu_list: Vec<&RamAppCandidate> = apps
        .iter()
        .filter(|a| a.gpu_memory_bytes >= 32 * 1024 * 1024)
        .collect();
    gpu_list.sort_by_key(|a| std::cmp::Reverse(a.gpu_memory_bytes));
    let top_gpu = gpu_list
        .into_iter()
        .take(5)
        .map(|a| ResourceHogEntry {
            app_id: a.id.clone(),
            display_name: a.app_name.clone(),
            value_bytes_or_pct: a.gpu_memory_bytes,
            detail_en: format!("{} GPU memory", fmt_mb_compact(a.gpu_memory_bytes)),
            detail_fa: format!("{} حافظه GPU", fmt_mb_compact(a.gpu_memory_bytes)),
        })
        .collect();

    (top_cpu, top_disk, top_gpu)
}

struct RawAppAccum {
    app_name: String,
    exe_name: String,
    exe_path: String,
    pids: Vec<u32>,
    memory_bytes: u64,
    cpu_percent: f32,
    disk_read_bytes: u64,
    disk_write_bytes: u64,
    has_visible_window: bool,
    signature_status: SignatureStatus,
    safety_tier: RamSafetyTier,
    reason_en: String,
    reason_fa: String,
}

fn tier_priority(t: RamSafetyTier) -> u8 {
    match t {
        RamSafetyTier::Suspicious => 4,
        RamSafetyTier::Protected => 3,
        RamSafetyTier::Safe => 2,
        RamSafetyTier::CheckFirst => 1,
    }
}

pub fn scan_ram_optimizer(keep_running: &[String]) -> RamScanReport {
    let started = Instant::now();
    let memory = query_memory_breakdown();
    let visible_pids = collect_visible_window_pids();
    let sys_root = system_root_lower();
    let admin = is_elevated();

    let mut sys = System::new();
    sys.refresh_processes_specifics(
        ProcessesToUpdate::All,
        true,
        ProcessRefreshKind::nothing()
            .with_memory()
            .with_cpu()
            .with_disk_usage()
            .with_exe(UpdateKind::OnlyIfNotSet),
    );

    let mut groups: HashMap<(String, bool), RawAppAccum> = HashMap::new();
    for (pid_obj, proc_) in sys.processes() {
        let pid = pid_obj.as_u32();
        let exe_name = proc_.name().to_string_lossy().to_string();
        if exe_name.is_empty() {
            continue;
        }
        let exe_path = proc_
            .exe()
            .map(|p| p.to_string_lossy().to_string())
            .unwrap_or_default();
        let has_win = visible_pids.contains(&pid);
        let sig = if !exe_path.is_empty() {
            let exe_low = exe_name.to_lowercase();
            if is_protected_process_name(&exe_name, &exe_path, pid)
                && !is_spoofed_system_binary(&exe_low, &exe_path.to_lowercase(), &sys_root)
            {
                SignatureStatus::Signed
            } else {
                verify_authenticode_offline(Path::new(&exe_path))
            }
        } else {
            SignatureStatus::Unknown
        };

        let (tier, reason_en, reason_fa) =
            classify_process_candidate(&exe_name, &exe_path, pid, has_win, sig, &sys_root);
        let app_name = friendly_app_name(&exe_name);
        let suspicious_flag = tier == RamSafetyTier::Suspicious;
        let group_key = (app_name.to_lowercase(), suspicious_flag);

        let entry = groups.entry(group_key).or_insert_with(|| RawAppAccum {
            app_name: app_name.clone(),
            exe_name: exe_name.clone(),
            exe_path: exe_path.clone(),
            pids: Vec::new(),
            memory_bytes: 0,
            cpu_percent: 0.0,
            disk_read_bytes: 0,
            disk_write_bytes: 0,
            has_visible_window: false,
            signature_status: sig,
            safety_tier: tier,
            reason_en: reason_en.to_string(),
            reason_fa: reason_fa.to_string(),
        });

        entry.pids.push(pid);
        entry.memory_bytes = entry.memory_bytes.saturating_add(proc_.memory());
        entry.cpu_percent += proc_.cpu_usage();
        let dio = proc_.disk_usage();
        entry.disk_read_bytes = entry.disk_read_bytes.saturating_add(dio.read_bytes);
        entry.disk_write_bytes = entry.disk_write_bytes.saturating_add(dio.written_bytes);
        entry.has_visible_window |= has_win;
        if entry.exe_path.is_empty() && !exe_path.is_empty() {
            entry.exe_path = exe_path;
        }
        if tier_priority(tier) > tier_priority(entry.safety_tier) {
            entry.safety_tier = tier;
            entry.reason_en = reason_en.to_string();
            entry.reason_fa = reason_fa.to_string();
        }
        if sig == SignatureStatus::Invalid {
            entry.signature_status = SignatureStatus::Invalid;
        } else if sig == SignatureStatus::Unsigned && entry.signature_status == SignatureStatus::Signed
        {
            entry.signature_status = SignatureStatus::Unsigned;
        }
    }

    let now_instant = Instant::now();
    let net_by_pid = enumerate_process_network_endpoints();
    let gpu_by_pid = collect_gpu_memory_by_pid();

    // Re-evaluate grouped tier when one subprocess owns a visible window for a tray/launcher app.
    let mut apps: Vec<RamAppCandidate> = groups
        .into_iter()
        .map(|((gkey, susp), acc)| {
            let mut tier = acc.safety_tier;
            let mut reason_en = acc.reason_en;
            let mut reason_fa = acc.reason_fa;
            if !susp && acc.has_visible_window && tier == RamSafetyTier::Safe {
                let exe_low = acc.exe_name.to_lowercase();
                if SAFE_WHEN_HEADLESS_APPS.contains(&exe_low.as_str()) {
                    tier = RamSafetyTier::CheckFirst;
                    reason_en = "Active desktop app with an open window — save work before closing."
                        .to_string();
                    reason_fa = "برنامه فعال دارای پنجره باز — پیش از بستن، کارهای خود را ذخیره کنید."
                        .to_string();
                }
            }
            let keep = matches_keep_running(&acc.app_name, &acc.exe_name, keep_running);
            let can_close = tier != RamSafetyTier::Protected && !keep;
            let mut pids = acc.pids;
            pids.sort_unstable();
            let id = format!(
                "{}_{}",
                gkey.replace(' ', "_"),
                if susp { "susp" } else { "std" }
            );

            // Gather live TCP/UDP endpoints across all PIDs of this app (external ESTABLISHED first)
            let mut endpoints: Vec<ProcessNetworkEndpoint> = Vec::new();
            for pid in &pids {
                if let Some(list) = net_by_pid.get(pid) {
                    endpoints.extend(list.iter().cloned());
                }
            }
            let external_connections_count = endpoints.iter().filter(|e| e.is_external).count();
            endpoints.sort_by(|a, b| {
                b.is_external
                    .cmp(&a.is_external)
                    .then_with(|| (b.state == "ESTABLISHED").cmp(&(a.state == "ESTABLISHED")))
                    .then_with(|| a.protocol.cmp(&b.protocol))
                    .then_with(|| a.local_port.cmp(&b.local_port))
            });
            endpoints.truncate(24);

            let (is_potential_leak, leak_delta_bytes, leak_rate_mb_per_min, sample_count) =
                record_and_analyze_leak(&id, acc.memory_bytes, now_instant);

            let gpu_memory_bytes: u64 = pids
                .iter()
                .filter_map(|pid| gpu_by_pid.get(pid))
                .copied()
                .sum();

            RamAppCandidate {
                id,
                app_name: acc.app_name,
                exe_name: acc.exe_name,
                exe_path: acc.exe_path,
                process_count: pids.len(),
                pids,
                memory_bytes: acc.memory_bytes,
                cpu_percent: acc.cpu_percent,
                has_visible_window: acc.has_visible_window,
                signature_status: acc.signature_status,
                safety_tier: tier,
                is_keep_running: keep,
                can_close,
                reason_en,
                reason_fa,
                linked_services: Vec::new(),
                network_endpoints: endpoints,
                external_connections_count,
                leak_delta_bytes,
                leak_rate_mb_per_min,
                is_potential_leak,
                sample_count,
                disk_read_bytes: acc.disk_read_bytes,
                disk_write_bytes: acc.disk_write_bytes,
                gpu_memory_bytes,
            }
        })
        .collect();

    // Layer 3: Enumerate running Win32 services and link them to parent apps.
    let services = enumerate_running_services();
    let running_services_count = services.len();
    let stoppable_services_count = services.iter().filter(|s| !s.is_protected).count();

    let mut standalone_services = Vec::new();
    for svc in services {
        let svc_exe_low = extract_binary_exe_path(&svc.binary_path).to_lowercase();
        let svc_dir_low = if !svc_exe_low.is_empty() && !is_under_system_root(&svc_exe_low, &sys_root)
        {
            Path::new(&svc_exe_low)
                .parent()
                .map(|p| p.to_string_lossy().to_lowercase())
                .unwrap_or_default()
        } else {
            String::new()
        };

        let mut matched_idx: Option<usize> = None;
        if let Some(spid) = svc.pid {
            matched_idx = apps.iter().position(|a| {
                a.safety_tier != RamSafetyTier::Protected && a.pids.contains(&spid)
            });
        }
        if matched_idx.is_none() && !svc_dir_low.is_empty() {
            matched_idx = apps.iter().position(|a| {
                if a.safety_tier == RamSafetyTier::Protected || a.exe_path.is_empty() {
                    return false;
                }
                let ap = a.exe_path.to_lowercase();
                let adir = Path::new(&ap)
                    .parent()
                    .map(|p| p.to_string_lossy().to_lowercase())
                    .unwrap_or_default();
                !adir.is_empty() && (adir == svc_dir_low || ap == svc_exe_low)
            });
        }

        if let Some(idx) = matched_idx {
            apps[idx].linked_services.push(svc);
        } else {
            standalone_services.push(svc);
        }
    }

    apps.sort_by(|a, b| {
        let rank = |tier: RamSafetyTier| match tier {
            RamSafetyTier::Suspicious => 0,
            RamSafetyTier::Safe => 1,
            RamSafetyTier::CheckFirst => 2,
            RamSafetyTier::Protected => 3,
        };
        rank(a.safety_tier)
            .cmp(&rank(b.safety_tier))
            .then_with(|| b.memory_bytes.cmp(&a.memory_bytes))
    });

    // Show non-protected standalone services first, then protected ones.
    standalone_services.sort_by(|a, b| {
        a.is_protected
            .cmp(&b.is_protected)
            .then_with(|| a.display_name.to_lowercase().cmp(&b.display_name.to_lowercase()))
    });

    let safe_reclaimable_bytes = apps
        .iter()
        .filter(|a| a.safety_tier == RamSafetyTier::Safe && !a.is_keep_running)
        .map(|a| a.memory_bytes)
        .sum();
    let suspicious_count = apps
        .iter()
        .filter(|a| a.safety_tier == RamSafetyTier::Suspicious)
        .count();
    let external_network_apps_count = apps
        .iter()
        .filter(|a| a.external_connections_count > 0)
        .count();
    let leaking_count = apps.iter().filter(|a| a.is_potential_leak).count();
    let (top_cpu_hogs, top_disk_hogs, top_gpu_hogs) = build_resource_hog_lists(&apps);

    RamScanReport {
        timestamp: Utc::now().to_rfc3339(),
        memory,
        apps,
        standalone_services,
        safe_reclaimable_bytes,
        suspicious_count,
        running_services_count,
        stoppable_services_count,
        external_network_apps_count,
        leaking_count,
        top_cpu_hogs,
        top_disk_hogs,
        top_gpu_hogs,
        is_admin: admin,
        duration_ms: started.elapsed().as_millis() as u64,
    }
}

// ============================================================================
// Layer 4: Service Control, Standby Cache Flush, Background Trim & Restore
// ============================================================================

fn stop_windows_service_internal(
    service_name: &str,
    set_manual: bool,
) -> Result<StoppedServiceRecord, String> {
    let Ok(raw_scm) = (unsafe { OpenSCManagerW(None, None, SC_MANAGER_ENUMERATE_SERVICE) }) else {
        return Err("Failed to open Service Control Manager (Administrator required).".to_string());
    };
    let scm = ScHandleGuard(raw_scm);
    let (bin_path, prev_start) = query_service_config_details(scm.0, service_name);
    if is_protected_windows_service(service_name, &bin_path) {
        return Err(format!("Refusing to stop protected system service `{service_name}`."));
    }

    let wide = to_wide(OsStr::new(service_name));
    let access = SERVICE_STOP
        | SERVICE_QUERY_STATUS
        | SERVICE_QUERY_CONFIG
        | if set_manual {
            SERVICE_CHANGE_CONFIG
        } else {
            0
        };
    let Ok(raw_svc) = (unsafe { OpenServiceW(scm.0, PCWSTR(wide.as_ptr()), access) }) else {
        return Err(format!("Cannot open service `{service_name}` with control rights."));
    };
    let svc = ScHandleGuard(raw_svc);

    let mut status = SERVICE_STATUS::default();
    let _ = unsafe { ControlService(svc.0, SERVICE_CONTROL_STOP, &mut status) };

    let deadline = Instant::now() + Duration::from_secs(4);
    let mut stopped = false;
    loop {
        let mut ssp = SERVICE_STATUS_PROCESS::default();
        let mut needed = 0u32;
        if unsafe {
            QueryServiceStatusEx(
                svc.0,
                SC_STATUS_PROCESS_INFO,
                Some(std::slice::from_raw_parts_mut(
                    (&mut ssp as *mut SERVICE_STATUS_PROCESS).cast::<u8>(),
                    std::mem::size_of::<SERVICE_STATUS_PROCESS>(),
                )),
                &mut needed,
            )
        }
        .is_ok()
            && ssp.dwCurrentState == SERVICE_STOPPED
        {
            stopped = true;
            break;
        }
        if Instant::now() >= deadline {
            break;
        }
        std::thread::sleep(Duration::from_millis(150));
    }

    if !stopped {
        return Err(format!("Service `{service_name}` did not reach STOPPED state in time."));
    }

    let mut changed_to_manual = false;
    if set_manual && prev_start == SERVICE_AUTO_START.0 {
        let cfg_res = unsafe {
            ChangeServiceConfigW(
                svc.0,
                SERVICE_ENUM_TYPE_NO_CHANGE,
                SERVICE_DEMAND_START,
                SERVICE_ERROR(SERVICE_NO_CHANGE),
                None,
                None,
                None,
                None,
                None,
                None,
                None,
            )
        };
        if cfg_res.is_ok() {
            changed_to_manual = true;
        }
    }

    Ok(StoppedServiceRecord {
        service_name: service_name.to_string(),
        display_name: service_name.to_string(),
        previous_start_type: prev_start,
        was_running: true,
        changed_to_manual,
    })
}

const SERVICE_ENUM_TYPE_NO_CHANGE: windows::Win32::System::Services::ENUM_SERVICE_TYPE =
    windows::Win32::System::Services::ENUM_SERVICE_TYPE(SERVICE_NO_CHANGE);

fn start_windows_service_internal(
    service_name: &str,
    restore_start_type: Option<u32>,
) -> Result<(), String> {
    let Ok(raw_scm) = (unsafe { OpenSCManagerW(None, None, SC_MANAGER_ENUMERATE_SERVICE) }) else {
        return Err("Failed to open Service Control Manager (Administrator required).".to_string());
    };
    let scm = ScHandleGuard(raw_scm);
    let wide = to_wide(OsStr::new(service_name));
    let access = SERVICE_START
        | SERVICE_QUERY_STATUS
        | if restore_start_type.is_some() {
            SERVICE_CHANGE_CONFIG
        } else {
            0
        };
    let Ok(raw_svc) = (unsafe { OpenServiceW(scm.0, PCWSTR(wide.as_ptr()), access) }) else {
        return Err(format!("Cannot open service `{service_name}` for start."));
    };
    let svc = ScHandleGuard(raw_svc);

    if let Some(prev) = restore_start_type {
        if prev != SERVICE_NO_CHANGE {
            let _ = unsafe {
                ChangeServiceConfigW(
                    svc.0,
                    SERVICE_ENUM_TYPE_NO_CHANGE,
                    SERVICE_START_TYPE(prev),
                    SERVICE_ERROR(SERVICE_NO_CHANGE),
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                )
            };
        }
    }

    unsafe { StartServiceW(svc.0, None) }
        .map_err(|e| format!("Failed starting service `{service_name}`: {e}"))
}

fn set_service_manual_internal(service_name: &str) -> Result<(), String> {
    let Ok(raw_scm) = (unsafe { OpenSCManagerW(None, None, SC_MANAGER_ENUMERATE_SERVICE) }) else {
        return Err("Failed to open Service Control Manager (Administrator required).".to_string());
    };
    let scm = ScHandleGuard(raw_scm);
    let (bin_path, _) = query_service_config_details(scm.0, service_name);
    if is_protected_windows_service(service_name, &bin_path) {
        return Err(format!("Refusing to modify protected system service `{service_name}`."));
    }
    let wide = to_wide(OsStr::new(service_name));
    let Ok(raw_svc) = (unsafe { OpenServiceW(scm.0, PCWSTR(wide.as_ptr()), SERVICE_CHANGE_CONFIG) })
    else {
        return Err(format!("Cannot open service `{service_name}` to change startup type."));
    };
    let svc = ScHandleGuard(raw_svc);
    unsafe {
        ChangeServiceConfigW(
            svc.0,
            SERVICE_ENUM_TYPE_NO_CHANGE,
            SERVICE_DEMAND_START,
            SERVICE_ERROR(SERVICE_NO_CHANGE),
            None,
            None,
            None,
            None,
            None,
            None,
            None,
        )
    }
    .map_err(|e| format!("Failed setting `{service_name}` to Manual: {e}"))
}

pub fn control_single_service(service_name: &str, action: &str) -> Result<String, String> {
    if !is_elevated() {
        return Err("Administrator privileges are required to control Windows services.".to_string());
    }
    let trimmed = service_name.trim();
    if trimmed.is_empty() {
        return Err("Empty service name.".to_string());
    }
    match action.trim().to_lowercase().as_str() {
        "stop" => {
            let _ = stop_windows_service_internal(trimmed, false)?;
            Ok(format!("Service `{trimmed}` stopped."))
        }
        "manual" => {
            set_service_manual_internal(trimmed)?;
            Ok(format!("Service `{trimmed}` startup type set to Manual."))
        }
        "start" => {
            start_windows_service_internal(trimmed, None)?;
            Ok(format!("Service `{trimmed}` started."))
        }
        other => Err(format!("Unsupported service action: `{other}`")),
    }
}

fn enable_profile_single_process_privilege() -> Result<(), String> {
    let mut token = HANDLE::default();
    let cur = unsafe { windows::Win32::System::Threading::GetCurrentProcess() };
    unsafe {
        OpenProcessToken(cur, TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &mut token)
            .map_err(|e| format!("OpenProcessToken failed: {e}"))?;
    }

    let priv_name = to_wide(OsStr::new("SeProfileSingleProcessPrivilege"));
    let mut luid = LUID::default();
    let lookup_res = unsafe { LookupPrivilegeValueW(None, PCWSTR(priv_name.as_ptr()), &mut luid) };
    if let Err(e) = lookup_res {
        let _ = unsafe { CloseHandle(token) };
        return Err(format!("LookupPrivilegeValueW failed: {e}"));
    }

    let tp = TOKEN_PRIVILEGES {
        PrivilegeCount: 1,
        Privileges: [LUID_AND_ATTRIBUTES {
            Luid: luid,
            Attributes: SE_PRIVILEGE_ENABLED,
        }],
    };
    let adj_res = unsafe { AdjustTokenPrivileges(token, false, Some(&tp), 0, None, None) };
    let _ = unsafe { CloseHandle(token) };
    adj_res.map_err(|e| format!("AdjustTokenPrivileges failed: {e}"))
}

fn flush_standby_and_modified_lists() -> Result<(), String> {
    if !is_elevated() {
        return Err("Administrator privileges are required to flush Standby Cache.".to_string());
    }
    enable_profile_single_process_privilege()?;

    type NtSetSystemInfoFn = unsafe extern "system" fn(i32, *mut u32, u32) -> i32;
    let ntdll_name = to_wide(OsStr::new("ntdll.dll"));
    let hmod = unsafe { GetModuleHandleW(PCWSTR(ntdll_name.as_ptr())) }
        .map_err(|e| format!("GetModuleHandleW(ntdll.dll) failed: {e}"))?;
    let proc_ptr = unsafe { GetProcAddress(hmod, windows::core::s!("NtSetSystemInformation")) }
        .ok_or_else(|| "NtSetSystemInformation export not found in ntdll.dll.".to_string())?;
    let nt_set: NtSetSystemInfoFn = unsafe { std::mem::transmute(proc_ptr) };

    const SYSTEM_MEMORY_LIST_INFORMATION: i32 = 80;
    let mut flush_modified: u32 = 3; // MemoryFlushModifiedList
    let mut purge_standby: u32 = 4; // MemoryPurgeStandbyList

    let st_mod = unsafe {
        nt_set(
            SYSTEM_MEMORY_LIST_INFORMATION,
            &mut flush_modified,
            std::mem::size_of::<u32>() as u32,
        )
    };
    let st_sb = unsafe {
        nt_set(
            SYSTEM_MEMORY_LIST_INFORMATION,
            &mut purge_standby,
            std::mem::size_of::<u32>() as u32,
        )
    };

    if st_mod != 0 && st_sb != 0 {
        return Err(format!(
            "NtSetSystemInformation failed (modified=0x{st_mod:08X}, standby=0x{st_sb:08X})."
        ));
    }
    Ok(())
}

fn trim_background_working_sets(protected_pids: &HashSet<u32>) -> usize {
    let mut fg_pid = 0u32;
    let fg_hwnd = unsafe { GetForegroundWindow() };
    if !fg_hwnd.0.is_null() {
        unsafe {
            GetWindowThreadProcessId(fg_hwnd, Some(&mut fg_pid));
        }
    }
    let self_pid = std::process::id();

    let mut sys = System::new();
    sys.refresh_processes_specifics(
        ProcessesToUpdate::All,
        true,
        ProcessRefreshKind::nothing(),
    );

    let mut trimmed = 0usize;
    for pid_obj in sys.processes().keys() {
        let pid = pid_obj.as_u32();
        if pid <= 4 || pid == self_pid || pid == fg_pid || protected_pids.contains(&pid) {
            continue;
        }
        if let Ok(handle) = unsafe {
            OpenProcess(PROCESS_SET_QUOTA | PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
        } {
            if unsafe { EmptyWorkingSet(handle) }.is_ok() {
                trimmed += 1;
            }
            let _ = unsafe { CloseHandle(handle) };
        }
    }
    trimmed
}

fn terminate_pid_safely(pid: u32) -> bool {
    if pid <= 4 || pid == std::process::id() {
        return false;
    }
    let Ok(handle) = (unsafe { OpenProcess(PROCESS_TERMINATE, false, pid) }) else {
        return false;
    };
    let ok = unsafe { TerminateProcess(handle, 1) }.is_ok();
    let _ = unsafe { CloseHandle(handle) };
    ok
}

pub fn optimize_ram(req: RamOptimizeRequest, keep_running: &[String]) -> RamOptimizeResult {
    let ram_before = query_memory_breakdown();
    let fresh = scan_ram_optimizer(keep_running);
    let admin = fresh.is_admin;

    let app_id_set: HashSet<String> = req.app_ids.iter().cloned().collect();
    let mut service_targets: HashSet<String> = req.service_names.iter().cloned().collect();

    let protected_pids: HashSet<u32> = fresh
        .apps
        .iter()
        .filter(|a| a.safety_tier == RamSafetyTier::Protected)
        .flat_map(|a| a.pids.iter().copied())
        .collect();

    let mut closed_apps = Vec::new();
    let mut failed_apps = Vec::new();
    let mut warnings = Vec::new();

    // 1. Close selected non-protected apps cleanly (TOCTOU safe: matched against fresh scan).
    for app in &fresh.apps {
        if !app_id_set.contains(&app.id) {
            continue;
        }
        if app.safety_tier == RamSafetyTier::Protected || !app.can_close {
            failed_apps.push(format!("{} (protected or pinned)", app.app_name));
            continue;
        }
        if req.stop_linked_services {
            for svc in &app.linked_services {
                if !svc.is_protected {
                    service_targets.insert(svc.service_name.clone());
                }
            }
        }

        let mut remaining_pids = app.pids.clone();
        if app.has_visible_window {
            let names = vec![app.exe_name.clone()];
            let res = request_graceful_quit(&app.app_name, &names, &app.pids);
            if res.closed {
                closed_apps.push(app.app_name.clone());
                continue;
            }
            remaining_pids = res.remaining_pids;
        }

        if !app.has_visible_window && req.force_close_headless || req.force_close_headless {
            let mut killed_any = false;
            for pid in remaining_pids {
                if !protected_pids.contains(&pid) && terminate_pid_safely(pid) {
                    killed_any = true;
                }
            }
            if killed_any {
                closed_apps.push(app.app_name.clone());
            } else {
                failed_apps.push(app.app_name.clone());
            }
        } else {
            failed_apps.push(format!("{} (still running)", app.app_name));
        }
    }

    // 2. Stop selected / linked non-protected Windows services.
    let mut stopped_services = Vec::new();
    let mut failed_services = Vec::new();
    let mut stopped_records = Vec::new();

    if !service_targets.is_empty() {
        if !admin {
            warnings.push(
                "Administrator privileges required to stop Windows services.".to_string(),
            );
        } else {
            for svc_name in service_targets {
                match stop_windows_service_internal(&svc_name, req.set_services_manual) {
                    Ok(rec) => {
                        stopped_services.push(svc_name);
                        stopped_records.push(rec);
                    }
                    Err(e) => {
                        failed_services.push(format!("{svc_name}: {e}"));
                    }
                }
            }
        }
    }

    // 3. Flush Standby & Modified lists (Admin only).
    let mut standby_flushed = false;
    if req.flush_standby_cache {
        if !admin {
            warnings.push(
                "Administrator privileges required to flush Standby Cache.".to_string(),
            );
        } else {
            match flush_standby_and_modified_lists() {
                Ok(()) => standby_flushed = true,
                Err(e) => warnings.push(e),
            }
        }
    }

    // 4. Trim background working sets (never trims foreground window or protected processes).
    let trimmed_processes = if req.trim_background_working_sets {
        trim_background_working_sets(&protected_pids)
    } else {
        0
    };

    std::thread::sleep(Duration::from_millis(350));
    let ram_after = query_memory_breakdown();

    let used_before = ram_before.total_bytes.saturating_sub(ram_before.available_bytes);
    let used_after = ram_after.total_bytes.saturating_sub(ram_after.available_bytes);
    let freed_bytes = used_before.saturating_sub(used_after);
    let standby_freed_bytes = ram_before
        .standby_cache_bytes
        .saturating_sub(ram_after.standby_cache_bytes);

    let session = if !stopped_records.is_empty() || !closed_apps.is_empty() {
        let sess = RamOptimizerSession {
            session_id: Uuid::new_v4().to_string(),
            timestamp: Utc::now().to_rfc3339(),
            ram_before_bytes: used_before,
            ram_after_bytes: used_after,
            freed_bytes,
            closed_apps: closed_apps.clone(),
            stopped_services: stopped_records,
        };
        if let Err(e) = save_session_to(&session_file_path(), &sess) {
            warnings.push(e);
        }
        Some(sess)
    } else {
        None
    };

    append_action_log(ActionLogEntry {
        id: Uuid::new_v4().to_string(),
        timestamp: Utc::now().to_rfc3339(),
        action_type: "ram_optimize".to_string(),
        summary_en: format!(
            "RAM optimized: closed {} app(s), stopped {} service(s), trimmed {} background process(es).",
            closed_apps.len(),
            stopped_services.len(),
            trimmed_processes
        ),
        summary_fa: format!(
            "بهینه‌سازی رم: {} برنامه بسته شد، {} سرویس متوقف شد، {} پردازش پس‌زمینه فشرده شد.",
            closed_apps.len(),
            stopped_services.len(),
            trimmed_processes
        ),
        success: failed_apps.is_empty() && failed_services.is_empty(),
        freed_bytes,
        items_affected: closed_apps.len() + stopped_services.len() + trimmed_processes,
        details: format!(
            "standby_flushed={standby_flushed}; standby_freed_bytes={standby_freed_bytes}; warnings={}",
            warnings.join(" | ")
        ),
    });

    RamOptimizeResult {
        ram_before,
        ram_after,
        freed_bytes,
        standby_freed_bytes,
        closed_apps,
        failed_apps,
        stopped_services,
        failed_services,
        trimmed_processes,
        standby_flushed,
        session,
        warnings,
    }
}

/// Safe-only background RAM Guard pass: trims background working sets (and optionally
/// flushes Standby Cache when elevated) ONLY when RAM usage exceeds `threshold_pct`.
/// Never terminates any user application or Windows service.
pub fn run_auto_ram_guard_pass(threshold_pct: u8, flush_standby: bool) -> Option<RamOptimizeResult> {
    let mem = query_memory_breakdown();
    let threshold = threshold_pct.clamp(60, 95) as f32;
    if mem.used_percent < threshold {
        return None;
    }
    let req = RamOptimizeRequest {
        app_ids: Vec::new(),
        service_names: Vec::new(),
        stop_linked_services: false,
        set_services_manual: false,
        force_close_headless: false,
        flush_standby_cache: flush_standby && is_elevated(),
        trim_background_working_sets: true,
    };
    Some(optimize_ram(req, &[]))
}

pub fn restore_ram_session() -> Result<RamRestoreResult, String> {
    let Some(session) = load_saved_session() else {
        return Ok(RamRestoreResult {
            restored_services: vec![],
            failed_services: vec![],
            session_cleared: true,
        });
    };
    if !session.stopped_services.is_empty() && !is_elevated() {
        return Err("Administrator privileges are required to restore stopped Windows services.".to_string());
    }

    let mut restored_services = Vec::new();
    let mut failed_services = Vec::new();
    for rec in &session.stopped_services {
        let restore_start = if rec.changed_to_manual {
            Some(rec.previous_start_type)
        } else {
            None
        };
        match start_windows_service_internal(&rec.service_name, restore_start) {
            Ok(()) => restored_services.push(rec.service_name.clone()),
            Err(e) => failed_services.push(format!("{}: {e}", rec.service_name)),
        }
    }

    let session_cleared = failed_services.is_empty();
    if session_cleared {
        clear_saved_session();
    }

    append_action_log(ActionLogEntry {
        id: Uuid::new_v4().to_string(),
        timestamp: Utc::now().to_rfc3339(),
        action_type: "ram_restore".to_string(),
        summary_en: format!("Restored {} service(s) from RAM optimizer session.", restored_services.len()),
        summary_fa: format!("{} سرویس از نشست بهینه‌سازی رم بازیابی شد.", restored_services.len()),
        success: session_cleared,
        freed_bytes: 0,
        items_affected: restored_services.len(),
        details: failed_services.join(" | "),
    });

    Ok(RamRestoreResult {
        restored_services,
        failed_services,
        session_cleared,
    })
}

// ============================================================================
// Unit Tests (zero live service mutation & zero %LOCALAPPDATA%\WinMedic writes)
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_protected_process_and_service_detection() {
        let sys_root = r"c:\windows";
        let (tier, _, _) = classify_process_candidate(
            "svchost.exe",
            r"C:\Windows\System32\svchost.exe",
            1000,
            false,
            SignatureStatus::Signed,
            sys_root,
        );
        assert_eq!(tier, RamSafetyTier::Protected);
        assert!(is_protected_process_name(
            "svchost.exe",
            r"C:\Windows\System32\svchost.exe",
            1000
        ));
        assert!(is_protected_windows_service(
            "RpcSs",
            r"C:\Windows\system32\svchost.exe -k rpcss -p"
        ));
        assert!(is_protected_windows_service(
            "WinDefend",
            r"C:\ProgramData\Microsoft\Windows Defender\Platform\MsMpEng.exe"
        ));
        assert!(!is_protected_windows_service(
            "MyVendorUpdaterSvc",
            r"C:\Program Files\MyVendor\updater.exe"
        ));
    }

    #[test]
    fn test_system_binary_spoofing_flagged_suspicious() {
        let sys_root = r"c:\windows";
        let (tier, _, _) = classify_process_candidate(
            "svchost.exe",
            r"C:\Users\alice\AppData\Local\Temp\svchost.exe",
            5555,
            false,
            SignatureStatus::Unsigned,
            sys_root,
        );
        assert_eq!(tier, RamSafetyTier::Suspicious);
        assert!(!is_protected_process_name(
            "svchost.exe",
            r"C:\Users\alice\AppData\Local\Temp\svchost.exe",
            5555
        ));
    }

    #[test]
    fn test_unsigned_downloads_executable_flagged_suspicious() {
        let sys_root = r"c:\windows";
        let (tier, _, _) = classify_process_candidate(
            "random_helper.exe",
            r"C:\Users\alice\Downloads\random_helper.exe",
            7777,
            true,
            SignatureStatus::Unsigned,
            sys_root,
        );
        assert_eq!(tier, RamSafetyTier::Suspicious);
    }

    #[test]
    fn test_known_background_updater_classified_safe() {
        let sys_root = r"c:\windows";
        let (tier, _, _) = classify_process_candidate(
            "GoogleUpdater.exe",
            r"C:\Program Files (x86)\Google\GoogleUpdater\GoogleUpdater.exe",
            8888,
            false,
            SignatureStatus::Signed,
            sys_root,
        );
        assert_eq!(tier, RamSafetyTier::Safe);
    }

    #[test]
    fn test_keep_running_whitelist_excludes_from_focus_mode() {
        let keep = vec!["discord.exe".to_string()];
        assert!(matches_keep_running("Discord", "Discord.exe", &keep));
        assert!(!matches_keep_running("Steam", "steam.exe", &keep));

        let apps = vec![
            RamAppCandidate {
                id: "discord_std".to_string(),
                app_name: "Discord".to_string(),
                exe_name: "Discord.exe".to_string(),
                exe_path: String::new(),
                pids: vec![101],
                process_count: 1,
                memory_bytes: 200_000_000,
                cpu_percent: 0.5,
                has_visible_window: false,
                signature_status: SignatureStatus::Signed,
                safety_tier: RamSafetyTier::Safe,
                is_keep_running: true,
                can_close: false,
                reason_en: String::new(),
                reason_fa: String::new(),
                linked_services: vec![],
                network_endpoints: vec![],
                external_connections_count: 0,
                leak_delta_bytes: 0,
                leak_rate_mb_per_min: 0.0,
                is_potential_leak: false,
                sample_count: 0,
                disk_read_bytes: 0,
                disk_write_bytes: 0,
                gpu_memory_bytes: 0,
            },
            RamAppCandidate {
                id: "steam_std".to_string(),
                app_name: "Steam".to_string(),
                exe_name: "steam.exe".to_string(),
                exe_path: String::new(),
                pids: vec![202],
                process_count: 1,
                memory_bytes: 300_000_000,
                cpu_percent: 0.2,
                has_visible_window: false,
                signature_status: SignatureStatus::Signed,
                safety_tier: RamSafetyTier::Safe,
                is_keep_running: false,
                can_close: true,
                reason_en: String::new(),
                reason_fa: String::new(),
                linked_services: vec![],
                network_endpoints: vec![],
                external_connections_count: 0,
                leak_delta_bytes: 0,
                leak_rate_mb_per_min: 0.0,
                is_potential_leak: false,
                sample_count: 0,
                disk_read_bytes: 0,
                disk_write_bytes: 0,
                gpu_memory_bytes: 0,
            },
        ];
        assert_eq!(select_focus_mode_app_ids(&apps), vec!["steam_std".to_string()]);
    }

    #[test]
    fn test_external_ip_classification() {
        assert!(!is_external_ipv4(Ipv4Addr::new(0, 0, 0, 0)));
        assert!(!is_external_ipv4(Ipv4Addr::new(127, 0, 0, 1)));
        assert!(!is_external_ipv4(Ipv4Addr::new(10, 0, 0, 5)));
        assert!(!is_external_ipv4(Ipv4Addr::new(172, 16, 4, 2)));
        assert!(!is_external_ipv4(Ipv4Addr::new(192, 168, 1, 10)));
        assert!(!is_external_ipv4(Ipv4Addr::new(169, 254, 1, 1)));
        assert!(!is_external_ipv4(Ipv4Addr::new(100, 64, 0, 1)));
        assert!(is_external_ipv4(Ipv4Addr::new(1, 1, 1, 1)));
        assert!(is_external_ipv4(Ipv4Addr::new(142, 250, 185, 78)));

        assert!(!is_external_ipv6(Ipv6Addr::LOCALHOST));
        assert!(!is_external_ipv6(Ipv6Addr::UNSPECIFIED));
        assert!(!is_external_ipv6("fe80::1".parse().unwrap()));
        assert!(!is_external_ipv6("fc00::1".parse().unwrap()));
        assert!(is_external_ipv6("2606:4700:4700::1111".parse().unwrap()));
    }

    #[test]
    fn test_smart_ram_profiles_selection() {
        let mk = |id: &str, name: &str, exe: &str, tier: RamSafetyTier, cpu: f32, win: bool, keep: bool| {
            RamAppCandidate {
                id: id.to_string(),
                app_name: name.to_string(),
                exe_name: exe.to_string(),
                exe_path: String::new(),
                pids: vec![1],
                process_count: 1,
                memory_bytes: 100_000_000,
                cpu_percent: cpu,
                has_visible_window: win,
                signature_status: SignatureStatus::Signed,
                safety_tier: tier,
                is_keep_running: keep,
                can_close: tier != RamSafetyTier::Protected && !keep,
                reason_en: String::new(),
                reason_fa: String::new(),
                linked_services: vec![],
                network_endpoints: vec![],
                external_connections_count: 0,
                leak_delta_bytes: 0,
                leak_rate_mb_per_min: 0.0,
                is_potential_leak: false,
                sample_count: 0,
                disk_read_bytes: 0,
                disk_write_bytes: 0,
                gpu_memory_bytes: 0,
            }
        };

        let apps = vec![
            mk("steam", "Steam", "steam.exe", RamSafetyTier::Safe, 0.1, false, false),
            mk("discord", "Discord", "Discord.exe", RamSafetyTier::CheckFirst, 0.5, true, false),
            mk("code", "VS Code", "Code.exe", RamSafetyTier::CheckFirst, 0.4, true, false),
            mk("chrome", "Google Chrome", "chrome.exe", RamSafetyTier::CheckFirst, 3.5, true, false),
            mk("updater", "GoogleUpdater", "GoogleUpdater.exe", RamSafetyTier::Safe, 0.0, false, false),
            mk("pinned", "PinnedApp", "pinned.exe", RamSafetyTier::Safe, 5.0, false, true),
        ];

        let game = select_profile_app_ids(RamProfile::GameMode, &apps);
        assert!(game.contains(&"code".to_string()));
        assert!(game.contains(&"chrome".to_string()));
        assert!(game.contains(&"updater".to_string()));
        assert!(!game.contains(&"steam".to_string()));
        assert!(!game.contains(&"discord".to_string()));
        assert!(!game.contains(&"pinned".to_string()));

        let coding = select_profile_app_ids(RamProfile::AiCoding, &apps);
        assert!(coding.contains(&"steam".to_string()));
        assert!(coding.contains(&"discord".to_string()));
        assert!(coding.contains(&"updater".to_string()));
        assert!(!coding.contains(&"code".to_string()));

        let battery = select_profile_app_ids(RamProfile::BatterySaver, &apps);
        assert!(battery.contains(&"chrome".to_string()));
        assert!(battery.contains(&"updater".to_string()));
        assert!(!battery.contains(&"code".to_string()));
        assert!(!battery.contains(&"pinned".to_string()));
    }

    #[test]
    fn test_analyze_leak_samples() {
        let mb = 1024 * 1024u64;
        // True monotonic leak: +60 MB over 120s (30 MB/min)
        let leak_series = [(0, 100 * mb), (40, 120 * mb), (80, 140 * mb), (120, 160 * mb)];
        let (is_leak, delta, rate) = analyze_leak_samples(&leak_series);
        assert!(is_leak);
        assert_eq!(delta, 60 * mb as i64);
        assert!((29.0..=31.0).contains(&rate));

        // Flat series: no leak
        let flat = [(0, 100 * mb), (40, 101 * mb), (80, 100 * mb), (120, 102 * mb)];
        assert!(!analyze_leak_samples(&flat).0);

        // Short span: not enough time elapsed
        let short = [(0, 100 * mb), (10, 130 * mb), (20, 160 * mb)];
        assert!(!analyze_leak_samples(&short).0);
    }

    #[test]
    fn test_auto_ram_guard_below_threshold_is_noop() {
        // 99% clamped to 95%; on healthy machine skip safely
        let mem = query_memory_breakdown();
        if mem.used_percent < 95.0 {
            assert!(run_auto_ram_guard_pass(99, false).is_none());
        }
    }

    #[test]
    fn test_session_roundtrip_in_temp_dir() {
        let tmp = std::env::temp_dir().join(format!("winmedic_ram_sess_{}", Uuid::new_v4()));
        let file = tmp.join("ram_optimizer_session.json");
        let sess = RamOptimizerSession {
            session_id: "sess-1".to_string(),
            timestamp: Utc::now().to_rfc3339(),
            ram_before_bytes: 12_000_000_000,
            ram_after_bytes: 8_000_000_000,
            freed_bytes: 4_000_000_000,
            closed_apps: vec!["Steam".to_string()],
            stopped_services: vec![StoppedServiceRecord {
                service_name: "DemoSvc".to_string(),
                display_name: "Demo Service".to_string(),
                previous_start_type: SERVICE_AUTO_START.0,
                was_running: true,
                changed_to_manual: true,
            }],
        };
        save_session_to(&file, &sess).unwrap();
        let loaded = load_session_from(&file).unwrap();
        assert_eq!(loaded, sess);
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_parse_gpu_perf_pid_and_hog_ranking() {
        assert_eq!(
            parse_gpu_perf_pid("pid_12345_luid_0x00000000_0x0000c201_phys_0"),
            Some(12345)
        );
        assert_eq!(parse_gpu_perf_pid("invalid_instance"), None);

        let apps = vec![
            RamAppCandidate {
                id: "a1".into(),
                app_name: "HeavyCPU".into(),
                exe_name: "heavy.exe".into(),
                exe_path: String::new(),
                pids: vec![10],
                process_count: 1,
                memory_bytes: 500_000_000,
                cpu_percent: 42.5,
                has_visible_window: true,
                signature_status: SignatureStatus::Signed,
                safety_tier: RamSafetyTier::CheckFirst,
                is_keep_running: false,
                can_close: true,
                reason_en: String::new(),
                reason_fa: String::new(),
                linked_services: vec![],
                network_endpoints: vec![],
                external_connections_count: 0,
                leak_delta_bytes: 0,
                leak_rate_mb_per_min: 0.0,
                is_potential_leak: false,
                sample_count: 1,
                disk_read_bytes: 10 * 1024 * 1024,
                disk_write_bytes: 5 * 1024 * 1024,
                gpu_memory_bytes: 512 * 1024 * 1024,
            },
        ];
        let (cpu, disk, gpu) = build_resource_hog_lists(&apps);
        assert_eq!(cpu.len(), 1);
        assert_eq!(cpu[0].app_id, "a1");
        assert_eq!(disk.len(), 1);
        assert_eq!(gpu.len(), 1);
    }

    #[test]
    fn test_query_memory_breakdown_invariants() {
        let mem = query_memory_breakdown();
        assert!(mem.total_bytes > 0);
        assert!(mem.available_bytes <= mem.total_bytes);
        assert!(mem.standby_cache_bytes <= mem.available_bytes);
        assert_eq!(mem.free_bytes, mem.available_bytes - mem.standby_cache_bytes);
        assert!(mem.used_percent >= 0.0 && mem.used_percent <= 100.0);
    }
}
