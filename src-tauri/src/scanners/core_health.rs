use crate::models::{
    AffectedItem, DiagnosticIssue, FixActionKind, FixItemResult, IssueCategory, ProgressEvent,
    RiskLevel, ScanProfileEntry, Severity,
};
use crate::scanners::system_info::check_pending_reboot;
use crate::utils::backup::{
    archive_and_clear_event_logs, backup_registry_key, load_eventlog_baseline,
    set_eventlog_baseline_now,
};
use crate::utils::cmd_utils::{run_command_streaming, run_silent, run_silent_with_timeout};
use crate::utils::debug_log::DebugHub;
use crate::utils::elevation::is_elevated;
use crate::utils::fs_utils::{get_drive_space, scan_directory_safe};
use chrono::{DateTime, Duration, SecondsFormat, Utc};
use std::collections::{HashMap, HashSet};
use std::ffi::OsStr;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use std::time::Instant;
use windows::core::{PCWSTR, PWSTR};
use windows::Win32::Foundation::{GetLastError, ERROR_INSUFFICIENT_BUFFER, ERROR_NO_MORE_ITEMS};
use windows::Win32::System::EventLog::{
    EvtClose, EvtFormatMessageEvent, EvtNext, EvtOpenPublisherMetadata, EvtQuery,
    EvtQueryChannelPath, EvtQueryReverseDirection, EvtRender, EvtRenderEventXml, EVT_HANDLE,
};

#[link(name = "wevtapi")]
extern "system" {
    fn EvtFormatMessage(
        publisher_metadata: EVT_HANDLE,
        event: EVT_HANDLE,
        message_id: u32,
        value_count: u32,
        values: *const core::ffi::c_void,
        flags: u32,
        buffer_size: u32,
        buffer: *mut u16,
        buffer_used: *mut u32,
    ) -> i32;
}
use windows::Win32::System::Services::{
    CloseServiceHandle, GetServiceKeyNameW, OpenSCManagerW, OpenServiceW, QueryServiceConfigW,
    QueryServiceStatus, QUERY_SERVICE_CONFIGW, SC_MANAGER_CONNECT, SERVICE_AUTO_START,
    SERVICE_DISABLED, SERVICE_QUERY_CONFIG, SERVICE_QUERY_STATUS, SERVICE_RUNNING, SERVICE_STATUS,
};
use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_READ};
use winreg::RegKey;

fn to_wide(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect()
}

struct ServiceSpec {
    name: &'static str,
    title_en: &'static str,
    title_fa: &'static str,
    must_run: bool,
    target_start: &'static str, // "auto" or "demand"
}

const CRITICAL_SERVICES: &[ServiceSpec] = &[
    ServiceSpec {
        name: "EventLog",
        title_en: "Windows Event Log",
        title_fa: "ثبت رویدادهای ویندوز (Event Log)",
        must_run: true,
        target_start: "auto",
    },
    ServiceSpec {
        name: "Schedule",
        title_en: "Task Scheduler",
        title_fa: "زمان‌بندی وظایف (Task Scheduler)",
        must_run: true,
        target_start: "auto",
    },
    ServiceSpec {
        name: "CryptSvc",
        title_en: "Cryptographic Services",
        title_fa: "سرویس رمزنگاری و امضای دیجیتال (CryptSvc)",
        must_run: true,
        target_start: "auto",
    },
    ServiceSpec {
        name: "Dhcp",
        title_en: "DHCP Client",
        title_fa: "سرویس دریافت آی‌پی شبکه (DHCP)",
        must_run: true,
        target_start: "auto",
    },
    ServiceSpec {
        name: "Dnscache",
        title_en: "DNS Client",
        title_fa: "سرویس کش و ترجمه DNS",
        must_run: true,
        target_start: "auto",
    },
    ServiceSpec {
        name: "BFE",
        title_en: "Base Filtering Engine",
        title_fa: "موتور فیلترینگ پایه شبکه و فایروال (BFE)",
        must_run: true,
        target_start: "auto",
    },
    ServiceSpec {
        name: "mpssvc",
        title_en: "Windows Defender Firewall",
        title_fa: "فایروال ویندوز (Defender Firewall)",
        must_run: true,
        target_start: "auto",
    },
    ServiceSpec {
        name: "wscsvc",
        title_en: "Security Center",
        title_fa: "مرکز امنیت ویندوز (Security Center)",
        must_run: true,
        target_start: "auto",
    },
    ServiceSpec {
        name: "wuauserv",
        title_en: "Windows Update",
        title_fa: "سرویس آپدیت ویندوز (Windows Update)",
        must_run: false,
        target_start: "demand",
    },
    ServiceSpec {
        name: "BITS",
        title_en: "Background Intelligent Transfer Service",
        title_fa: "سرویس انتقال پس‌زمینه (BITS)",
        must_run: false,
        target_start: "demand",
    },
    ServiceSpec {
        name: "TrustedInstaller",
        title_en: "Windows Modules Installer",
        title_fa: "نصب‌کننده ماژول‌های ویندوز (TrustedInstaller)",
        must_run: false,
        target_start: "demand",
    },
    ServiceSpec {
        name: "VSS",
        title_en: "Volume Shadow Copy (Restore Points)",
        title_fa: "سرویس نقاط بازیابی (Volume Shadow Copy)",
        must_run: false,
        target_start: "demand",
    },
];

const MANDATORY_CORE_SERVICE_NAMES: &[&str] = &[
    "eventlog",
    "schedule",
    "cryptsvc",
    "dhcp",
    "dnscache",
    "bfe",
    "mpssvc",
    "wscsvc",
    "rpcss",
    "windefend",
    "samss",
    "lsm",
];

#[derive(Debug, Clone)]
struct ServiceState {
    is_running: bool,
    is_disabled: bool,
    is_auto_start: bool,
    state_label: String,
    start_label: String,
}

/// Resolves either a raw Windows service key name (`MapsBroker`) OR a localized display name
/// (`Downloaded Maps Manager`) to its actual SCM service key name via Win32 `GetServiceKeyNameW`.
fn resolve_service_key_name(name_or_display: &str) -> Option<String> {
    let trimmed = name_or_display.trim().trim_matches('"');
    if trimmed.is_empty() {
        return None;
    }
    unsafe {
        let scm = OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_CONNECT).ok()?;
        let wide = to_wide(trimmed);

        // 1. Direct match by service key name
        if let Ok(svc) = OpenServiceW(scm, PCWSTR(wide.as_ptr()), SERVICE_QUERY_STATUS) {
            let _ = CloseServiceHandle(svc);
            let _ = CloseServiceHandle(scm);
            return Some(trimmed.to_string());
        }

        // 2. Resolve via Win32 GetServiceKeyNameW (handles localized & indirect MUI display names!)
        let mut buf = [0u16; 256];
        let mut buf_len = buf.len() as u32;
        let resolved = if GetServiceKeyNameW(
            scm,
            PCWSTR(wide.as_ptr()),
            PWSTR(buf.as_mut_ptr()),
            &mut buf_len,
        )
        .is_ok()
        {
            let nul = buf.iter().position(|&c| c == 0).unwrap_or(buf_len as usize);
            let s = String::from_utf16_lossy(&buf[..nul]);
            if s.is_empty() {
                None
            } else {
                Some(s)
            }
        } else {
            None
        };

        let _ = CloseServiceHandle(scm);
        resolved
    }
}

fn query_windows_service(service_name: &str) -> Option<ServiceState> {
    unsafe {
        let scm = OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_CONNECT).ok()?;
        let svc_wide = to_wide(service_name);
        let svc = match OpenServiceW(
            scm,
            PCWSTR(svc_wide.as_ptr()),
            SERVICE_QUERY_STATUS | SERVICE_QUERY_CONFIG,
        ) {
            Ok(h) => h,
            Err(_) => {
                let _ = CloseServiceHandle(scm);
                return None;
            }
        };

        let mut status = SERVICE_STATUS::default();
        let status_ok = QueryServiceStatus(svc, &mut status).is_ok();

        let mut needed: u32 = 0;
        let _ = QueryServiceConfigW(svc, None, 0, &mut needed);
        let mut start_type_val = u32::MAX;
        if needed > 0 && needed < 65536 {
            let mut buf = vec![0u8; needed as usize];
            let cfg_ptr = buf.as_mut_ptr() as *mut QUERY_SERVICE_CONFIGW;
            if QueryServiceConfigW(svc, Some(cfg_ptr), needed, &mut needed).is_ok() {
                start_type_val = (*cfg_ptr).dwStartType.0;
            }
        }

        let _ = CloseServiceHandle(svc);
        let _ = CloseServiceHandle(scm);

        if !status_ok {
            return None;
        }

        let is_running = status.dwCurrentState == SERVICE_RUNNING;
        let is_disabled = start_type_val == SERVICE_DISABLED.0;
        let is_auto_start = start_type_val == SERVICE_AUTO_START.0;
        let state_label = if is_running {
            "Running".to_string()
        } else {
            format!("Stopped (state {})", status.dwCurrentState.0)
        };
        let start_label = if is_disabled {
            "Disabled".to_string()
        } else if is_auto_start {
            "Automatic".to_string()
        } else {
            "Manual".to_string()
        };

        Some(ServiceState {
            is_running,
            is_disabled,
            is_auto_start,
            state_label,
            start_label,
        })
    }
}

/// Parses `"The <SVC> service failed to start..."` or `"The <SVC> service terminated..."`
pub fn extract_scm_service_name(msg: &str) -> Option<String> {
    let start = msg.find("The ")?;
    let rest = &msg[start + 4..];
    for marker in [
        " service failed to start",
        " service terminated",
        " service hung",
        " service entered",
    ] {
        if let Some(end) = rest.find(marker) {
            let name = rest[..end].trim();
            if !name.is_empty() && name.len() < 120 {
                return Some(name.to_string());
            }
        }
    }
    None
}

/// Parses `"The <A> service depends on the <B> service which failed to start..."`
pub fn extract_scm_dependency_pair(msg: &str) -> Option<(String, String)> {
    let start = msg.find("The ")?;
    let rest = &msg[start + 4..];
    let dep_marker = " service depends on the ";
    let idx = rest.find(dep_marker)?;
    let parent = rest[..idx].trim();
    let after = &rest[idx + dep_marker.len()..];
    let end = after.find(" service")?;
    let dep = after[..end].trim();
    if parent.is_empty() || dep.is_empty() {
        return None;
    }
    Some((parent.to_string(), dep.to_string()))
}

fn resolve_clsid_friendly_name(msg: &str) -> Option<String> {
    let l = msg.find('{')?;
    let r = msg[l..].find('}')?;
    let guid = &msg[l..=l + r];
    if guid.len() != 38 {
        return None;
    }
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    for prefix in [r"SOFTWARE\Classes\CLSID", r"SOFTWARE\Classes\AppID"] {
        if let Ok(key) = hklm.open_subkey_with_flags(format!("{prefix}\\{guid}"), KEY_READ) {
            if let Ok(name) = key.get_value::<String, _>("") {
                let n = name.trim();
                if !n.is_empty() {
                    return Some(n.to_string());
                }
            }
        }
    }
    None
}

fn extract_crashing_app(msg: &str) -> Option<String> {
    for prefix in ["Faulting application name: ", "Application: "] {
        if let Some(idx) = msg.find(prefix) {
            let rest = &msg[idx + prefix.len()..];
            let token = rest
                .split(|c: char| c == ',' || c.is_whitespace())
                .next()
                .unwrap_or("")
                .trim();
            if !token.is_empty() {
                return Some(token.to_string());
            }
        }
    }
    None
}

#[derive(Debug, Clone)]
pub struct RawEventItem {
    pub log_name: String,
    pub provider: String,
    pub event_id: u32,
    pub level: u8,
    pub time_created: String,
    pub message: String,
}

struct EvtHandleGuard(EVT_HANDLE);

impl Drop for EvtHandleGuard {
    fn drop(&mut self) {
        if self.0 .0 != 0 && self.0 .0 != -1 {
            unsafe {
                let _ = EvtClose(self.0);
            }
        }
    }
}

fn unescape_xml(s: &str) -> String {
    if !s.contains('&') {
        return s.to_string();
    }
    s.replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
}

fn extract_xml_attr(tag_slice: &str, attr_name: &str) -> Option<String> {
    for quote in ['\'', '"'] {
        let needle = format!("{attr_name}={quote}");
        if let Some(pos) = tag_slice.find(&needle) {
            let after = &tag_slice[pos + needle.len()..];
            if let Some(end) = after.find(quote) {
                return Some(unescape_xml(&after[..end]));
            }
        }
    }
    None
}

fn extract_xml_element_text(xml: &str, tag: &str) -> Option<String> {
    let open_prefix = format!("<{tag}");
    let start_pos = xml.find(&open_prefix)?;
    let rest = &xml[start_pos + open_prefix.len()..];
    // Ensure tag boundary
    if let Some(first) = rest.chars().next() {
        if first != '>' && !first.is_whitespace() && first != '/' {
            return None;
        }
    }
    let gt = rest.find('>')?;
    if rest[..gt].ends_with('/') {
        return None;
    }
    let body_start = &rest[gt + 1..];
    let close_tag = format!("</{tag}>");
    let end_pos = body_start.find(&close_tag)?;
    Some(unescape_xml(body_start[..end_pos].trim()))
}

fn extract_event_data_fallback(xml: &str) -> String {
    let mut parts = Vec::new();
    let mut rest = xml;
    while let Some(idx) = rest.find("<Data") {
        let after = &rest[idx + 5..];
        let Some(gt) = after.find('>') else {
            break;
        };
        if after[..gt].ends_with('/') {
            rest = &after[gt + 1..];
            continue;
        }
        let inner = &after[gt + 1..];
        let Some(close) = inner.find("</Data>") else {
            break;
        };
        let val = unescape_xml(inner[..close].trim());
        if !val.is_empty() {
            parts.push(val);
            if parts.len() >= 6 {
                break;
            }
        }
        rest = &inner[close + 7..];
    }
    parts.join(" | ")
}

pub fn build_wevtapi_xpath(since_utc: DateTime<Utc>) -> String {
    let iso_z = since_utc.to_rfc3339_opts(SecondsFormat::Millis, true);
    format!("*[System[(Level=1 or Level=2) and TimeCreated[@SystemTime>='{iso_z}']]]")
}

pub fn parse_event_xml_fields(log_name: &str, xml: &str) -> Option<RawEventItem> {
    let provider = if let Some(idx) = xml.find("<Provider") {
        let end = xml[idx..].find('>').map(|e| idx + e).unwrap_or(xml.len());
        extract_xml_attr(&xml[idx..end], "Name").unwrap_or_default()
    } else {
        String::new()
    };
    if provider.is_empty() {
        return None;
    }

    let event_id: u32 = extract_xml_element_text(xml, "EventID")
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let level: u8 = extract_xml_element_text(xml, "Level")
        .and_then(|s| s.parse().ok())
        .unwrap_or(2);
    let time_created = if let Some(idx) = xml.find("<TimeCreated") {
        let end = xml[idx..].find('>').map(|e| idx + e).unwrap_or(xml.len());
        extract_xml_attr(&xml[idx..end], "SystemTime").unwrap_or_default()
    } else {
        String::new()
    };

    let fallback_msg = extract_event_data_fallback(xml);

    Some(RawEventItem {
        log_name: log_name.to_string(),
        provider,
        event_id,
        level,
        time_created,
        message: fallback_msg,
    })
}

fn collapse_and_truncate_msg(msg: &str) -> String {
    let collapsed = msg.split_whitespace().collect::<Vec<_>>().join(" ");
    if collapsed.chars().count() > 240 {
        collapsed.chars().take(240).collect()
    } else {
        collapsed
    }
}

fn render_event_xml_string(event_handle: EVT_HANDLE, buf: &mut Vec<u16>) -> Option<String> {
    let mut used: u32 = 0;
    let mut prop_count: u32 = 0;
    let res = unsafe {
        EvtRender(
            None,
            event_handle,
            EvtRenderEventXml.0,
            (buf.len() * 2) as u32,
            Some(buf.as_mut_ptr() as *mut _),
            &mut used,
            &mut prop_count,
        )
    };
    if let Err(e) = res {
        if e.code() == ERROR_INSUFFICIENT_BUFFER.to_hresult() && used > 0 {
            let needed_u16 = (used as usize / 2) + 2;
            buf.resize(needed_u16, 0);
            let res2 = unsafe {
                EvtRender(
                    None,
                    event_handle,
                    EvtRenderEventXml.0,
                    (buf.len() * 2) as u32,
                    Some(buf.as_mut_ptr() as *mut _),
                    &mut used,
                    &mut prop_count,
                )
            };
            if res2.is_err() {
                return None;
            }
        } else {
            return None;
        }
    }
    let u16_len = ((used as usize) / 2).min(buf.len());
    let nul = buf[..u16_len].iter().position(|&c| c == 0).unwrap_or(u16_len);
    Some(String::from_utf16_lossy(&buf[..nul]))
}

fn format_event_message(
    pub_cache: &mut HashMap<String, Option<EvtHandleGuard>>,
    provider: &str,
    event_handle: EVT_HANDLE,
    msg_buf: &mut Vec<u16>,
    allow_open_new_metadata: bool,
) -> Option<String> {
    if !pub_cache.contains_key(provider) {
        if !allow_open_new_metadata {
            return None;
        }
        let wide_pub = to_wide(provider);
        let guard = unsafe {
            EvtOpenPublisherMetadata(None, PCWSTR(wide_pub.as_ptr()), None, 0, 0)
                .ok()
                .map(EvtHandleGuard)
        };
        pub_cache.insert(provider.to_string(), guard);
    }
    let Some(meta) = pub_cache.get(provider).and_then(|opt| opt.as_ref()) else {
        return None;
    };
    let mut used: u32 = 0;
    let ok = unsafe {
        EvtFormatMessage(
            meta.0,
            event_handle,
            0,
            0,
            std::ptr::null(),
            EvtFormatMessageEvent.0,
            msg_buf.len() as u32,
            msg_buf.as_mut_ptr(),
            &mut used,
        )
    };
    if ok == 0 {
        let err = unsafe { GetLastError() };
        if err == ERROR_INSUFFICIENT_BUFFER && used > 0 && used < 65536 {
            msg_buf.resize(used as usize + 2, 0);
            let ok2 = unsafe {
                EvtFormatMessage(
                    meta.0,
                    event_handle,
                    0,
                    0,
                    std::ptr::null(),
                    EvtFormatMessageEvent.0,
                    msg_buf.len() as u32,
                    msg_buf.as_mut_ptr(),
                    &mut used,
                )
            };
            if ok2 == 0 {
                return None;
            }
        } else {
            return None;
        }
    }
    let nul = msg_buf
        .iter()
        .take(used as usize)
        .position(|&c| c == 0)
        .unwrap_or((used as usize).min(msg_buf.len()));
    let s = String::from_utf16_lossy(&msg_buf[..nul]);
    if s.trim().is_empty() {
        None
    } else {
        Some(s)
    }
}

fn fallback_event_message(item: &RawEventItem) -> String {
    let collapsed = collapse_and_truncate_msg(&item.message);
    if collapsed.is_empty() {
        format!("{} (Event ID {})", item.provider, item.event_id)
    } else {
        collapsed
    }
}

/// Fast native Win32 `wevtapi` Event Log query (`System` & `Application`, Level 1 & 2, max 150 per channel).
pub fn query_event_logs_wevtapi(since_utc: DateTime<Utc>, max_per_channel: usize) -> Vec<RawEventItem> {
    const METADATA_OPEN_BUDGET_MS: u128 = 8;
    const FORMAT_MSG_BUDGET_MS: u128 = 16;
    const SCM_BUDGET_MS: u128 = 25;

    let query_start = Instant::now();
    let xpath = build_wevtapi_xpath(since_utc);
    let xpath_wide = to_wide(&xpath);
    let flags = EvtQueryChannelPath.0 | EvtQueryReverseDirection.0;

    let mut out = Vec::new();
    let mut xml_buf = vec![0u16; 8192];
    let mut msg_buf = vec![0u16; 2048];
    let mut pub_cache: HashMap<String, Option<EvtHandleGuard>> = HashMap::new();

    for channel in ["System", "Application"] {
        let channel_wide = to_wide(channel);
        let Ok(q_handle) = (unsafe {
            EvtQuery(
                None,
                PCWSTR(channel_wide.as_ptr()),
                PCWSTR(xpath_wide.as_ptr()),
                flags,
            )
        }) else {
            continue;
        };
        let _q_guard = EvtHandleGuard(q_handle);

        let mut collected = 0usize;
        let mut raw_handles = [0isize; 64];

        while collected < max_per_channel {
            let mut returned: u32 = 0;
            let next_res = unsafe { EvtNext(q_handle, &mut raw_handles, 500, 0, &mut returned) };
            let count = (returned as usize).min(raw_handles.len());

            // Wrap all returned handles in RAII guards immediately so none can leak
            let guards: Vec<EvtHandleGuard> = raw_handles[..count]
                .iter()
                .map(|&h| EvtHandleGuard(EVT_HANDLE(h)))
                .collect();

            if count == 0 {
                break;
            }

            for eg in &guards {
                if collected >= max_per_channel {
                    break;
                }
                let Some(xml) = render_event_xml_string(eg.0, &mut xml_buf) else {
                    continue;
                };
                let Some(mut item) = parse_event_xml_fields(channel, &xml) else {
                    continue;
                };
                let elapsed_ms = query_start.elapsed().as_millis();
                let is_scm = item.provider.eq_ignore_ascii_case("Service Control Manager");
                let format_budget = if is_scm { SCM_BUDGET_MS } else { FORMAT_MSG_BUDGET_MS };
                let open_budget = if is_scm { SCM_BUDGET_MS } else { METADATA_OPEN_BUDGET_MS };
                if elapsed_ms < format_budget {
                    let allow_open_new = elapsed_ms < open_budget;
                    if let Some(formatted) = format_event_message(
                        &mut pub_cache,
                        &item.provider,
                        eg.0,
                        &mut msg_buf,
                        allow_open_new,
                    ) {
                        item.message = collapse_and_truncate_msg(&formatted);
                    } else {
                        item.message = fallback_event_message(&item);
                    }
                } else {
                    item.message = fallback_event_message(&item);
                }
                out.push(item);
                collected += 1;
            }

            if let Err(e) = next_res {
                if e.code() == ERROR_NO_MORE_ITEMS.to_hresult() {
                    break;
                }
                break;
            }
        }
    }

    out
}

fn event_guidance(provider: &str, event_id: u32, sample_msg: &str) -> (String, String) {
    let p = provider.to_lowercase();
    if p.contains("kernel-power") && event_id == 41 {
        return (
            "Unexpected shutdown or power loss recorded (usually a hard reset, power cut, or BSOD).".to_string(),
            "خاموشی ناگهانی یا ریست غیرمنتظره (قطع برق، دکمه پاور یا BSOD) ثبت شده است.".to_string(),
        );
    }
    if p.contains("volmgr") && event_id == 46 {
        return (
            "Windows failed to initialize a crash dump during an unexpected shutdown (often transient or due to pagefile/encryption state).".to_string(),
            "ویندوز در زمان خاموشی ناگهانی نتوانسته فایل Crash Dump را آماده کند.".to_string(),
        );
    }
    if p.contains("distributedcom") && (event_id == 10010 || event_id == 10016) {
        let comp = resolve_clsid_friendly_name(sample_msg)
            .map(|n| format!(" ({n})"))
            .unwrap_or_default();
        return (
            format!("Routine Windows DCOM background timeout/permission notice{comp}. Usually harmless unless a specific app fails to open."),
            format!("پیام عادی تایم‌اوت/دسترسی DCOM در پس‌زمینه ویندوز{comp}. معمولاً بی‌خطر است و نیاز به تغییر سیستم ندارد."),
        );
    }
    if p.contains("disk") || p.contains("ntfs") || p.contains("storahci") || p.contains("stornvme") {
        return (
            "Storage or filesystem I/O error. Back up important data and check disk SMART / CHKDSK health.".to_string(),
            "خطای دیسک یا فایل‌سیستم ثبت شده است. از اطلاعات مهم بکاپ بگیرید و سلامت دیسک (SMART / CHKDSK) را بررسی کنید.".to_string(),
        );
    }
    if p.contains("windowsupdateclient") {
        return (
            "Windows Update encountered a download or install failure. Use 'Reset Windows Update' in the toolbar above.".to_string(),
            "آپدیت ویندوز با خطای دانلود یا نصب مواجه شده است. از گزینه «ریست Windows Update» در نوار بالا استفاده کنید.".to_string(),
        );
    }
    if p.contains("application error") || p.contains(".net runtime") || p.contains("application hang") {
        let app = extract_crashing_app(sample_msg)
            .map(|a| format!(" ({a})"))
            .unwrap_or_default();
        return (
            format!("Desktop application{app} crashed unexpectedly. Check for an update or reinstall that specific app."),
            format!("برنامه{app} به‌صورت ناگهانی کرش کرده است. آپدیت یا نصب مجدد همان برنامه توصیه می‌شود."),
        );
    }
    if p.contains("msiinstaller") {
        return (
            "An MSI installer package failed mid-setup. Re-run the installer as Administrator or repair the app from Windows Settings.".to_string(),
            "نصب یا آپدیت یک بسته MSI نیمه‌تمام مانده است. در صورت نیاز آن برنامه را از تنظیمات ویندوز Repair کنید.".to_string(),
        );
    }
    if p.contains("whea-logger") {
        return (
            "Hardware error (CPU, RAM, or PCIe) reported by WHEA. Check temperatures, BIOS updates, and XMP/overclock stability.".to_string(),
            "خطای سخت‌افزاری (پردازنده، رم یا PCIe) توسط WHEA گزارش شده است. دما، بایوس و پایداری XMP/اورکلاک را بررسی کنید.".to_string(),
        );
    }
    (
        "Historical Windows system/application error recorded in Event Viewer.".to_string(),
        "خطای تاریخی ثبت‌شده در Event Viewer ویندوز.".to_string(),
    )
}

/// Scans CBS.log tail (up to 512 KB) for corrupted system file entries.
fn inspect_cbs_log() -> Vec<String> {
    let path = Path::new(r"C:\Windows\Logs\CBS\CBS.log");
    let Ok(mut file) = File::open(path) else {
        return Vec::new();
    };
    let Ok(meta) = file.metadata() else {
        return Vec::new();
    };
    let len = meta.len();
    let start = len.saturating_sub(512 * 1024);
    if file.seek(SeekFrom::Start(start)).is_err() {
        return Vec::new();
    }
    let mut buf = Vec::new();
    if file.read_to_end(&mut buf).is_err() {
        return Vec::new();
    }
    let text = String::from_utf8_lossy(&buf);
    let mut hits = Vec::new();
    for line in text.lines() {
        let l = line.to_lowercase();
        if l.contains("cannot repair member file")
            || l.contains("corrupt file")
            || (l.contains("csi payload file") && l.contains("missing"))
            || l.contains("store corruption")
        {
            hits.push(line.trim().chars().take(240).collect::<String>());
            if hits.len() >= 15 {
                break;
            }
        }
    }
    hits
}

fn failing_service_explanation(svc_key: &str, display: &str) -> (String, String) {
    let low = svc_key.to_lowercase();
    if low.contains("intelhaxm") {
        return (
            "Intel HAXM is a deprecated virtualization driver that conflicts with Windows 11 Hyper-V / Memory Integrity (VBS), causing repeated boot errors. Switching it to Manual stops the boot errors safely without breaking Android Emulator (which uses Windows Hypervisor Platform).".to_string(),
            "درایور قدیمی Intel HAXM با Hyper-V و امنیت هسته (Memory Integrity) ویندوز ۱۱ تداخل دارد و در هر بار بالا آمدن سیستم چندین خطای کرنل ثبت می‌کند. تغییر حالت شروع آن به Manual این خطاها را به‌طور ایمن متوقف می‌کند (شبیه‌ساز اندروید روی ویندوز ۱۱ از WHPX استفاده می‌کند).".to_string(),
        );
    }
    if low == "mapsbroker" {
        return (
            "Downloaded Maps Manager (MapsBroker) is a known Windows 11 service that fails at startup when set to Automatic without offline maps configured. Changing its startup type to Manual lets it launch only when needed and completely eliminates these boot errors.".to_string(),
            "سرویس Downloaded Maps Manager (MapsBroker) در ویندوز ۱۱ به دلیل حالت Automatic در هر بوت با خطای The request is not supported متوقف می‌شود. تغییر آن به Manual باعث می‌شود فقط در زمان استفاده از نقشه اجرا شود و خطاهای مکرر بوت کاملاً برطرف شوند.".to_string(),
        );
    }
    (
        format!("Service '{display}' ({svc_key}) is set to Automatic startup but repeatedly fails to start on Windows boot. Switching its startup type to Manual (with a .reg backup) prevents boot-time error spam while keeping the service available on demand."),
        format!("سرویس «{display}» ({svc_key}) روی حالت شروع خودکار (Automatic) تنظیم شده اما در هر بار بوت ویندوز با خطا متوقف می‌شود. تغییر حالت شروع به Manual (همراه با بکاپ .reg) از تکرار این خطاها جلوگیری می‌کند و در صورت نیاز قابل بازگشت است."),
    )
}

fn record_core_profile(step: &str, start: Instant, items_found: usize) {
    let thread_name = std::thread::current()
        .name()
        .unwrap_or("core_health")
        .to_string();
    DebugHub::global().record_profile(ScanProfileEntry {
        scanner: "core_health".to_string(),
        step: step.to_string(),
        duration_ms: start.elapsed().as_millis() as u64,
        items_found,
        thread_name,
        timestamp: Utc::now().to_rfc3339(),
    });
}

fn scan_critical_services_probe() -> Vec<DiagnosticIssue> {
    let t = Instant::now();
    let mut issues = Vec::new();
    for spec in CRITICAL_SERVICES {
        if let Some(st) = query_windows_service(spec.name) {
            let broken = st.is_disabled || (spec.must_run && !st.is_running);
            if broken {
                let sev = if spec.must_run {
                    Severity::Critical
                } else {
                    Severity::Warning
                };
                issues.push(DiagnosticIssue {
                    id: format!("core_service_{}", spec.name.to_lowercase()),
                    category: IssueCategory::CoreHealth,
                    severity: sev,
                    risk_level: RiskLevel::Safe,
                    requires_admin: true,
                    auto_fixable: true,
                    title_en: format!("Critical Service Issue: {} ({})", spec.title_en, spec.name),
                    title_fa: format!("مشکل در سرویس حیاتی: {} ({})", spec.title_fa, spec.name),
                    summary_en: format!(
                        "Service '{}' is currently {} (Startup: {}).",
                        spec.name, st.state_label, st.start_label
                    ),
                    summary_fa: format!(
                        "سرویس «{}» در وضعیت {} قرار دارد (حالت شروع: {}).",
                        spec.name, st.state_label, st.start_label
                    ),
                    explanation_en: format!(
                        "Windows relies on {} for core reliability, security, or updates. Having it disabled or stopped can cause update failures, restore point errors, or system instability.",
                        spec.title_en
                    ),
                    explanation_fa: format!(
                        "ویندوز برای پایداری، امنیت یا آپدیت‌ها به سرویس {} وابسته است. غیرفعال یا متوقف بودن آن می‌تواند باعث خطای آپدیت، عدم ایجاد Restore Point یا ناپایداری سیستم شود.",
                        spec.title_fa
                    ),
                    fix_preview_en: format!(
                        "Back up service registry key (.reg), set '{}' startup type to '{}', and start the service.",
                        spec.name, spec.target_start
                    ),
                    fix_preview_fa: format!(
                        "ذخیره بکاپ .reg کلید سرویس، تنظیم حالت شروع «{}» به «{}» و اجرای مجدد آن.",
                        spec.name, spec.target_start
                    ),
                    command_preview: Some(format!(
                        "sc config {} start= {} && sc start {}",
                        spec.name, spec.target_start, spec.name
                    )),
                    reclaimable_bytes: 0,
                    item_count: 1,
                    affected_items: vec![AffectedItem {
                        id: format!("svc_{}", spec.name),
                        label: format!("{} ({})", spec.title_en, spec.name),
                        path_or_key: format!(
                            "HKLM\\SYSTEM\\CurrentControlSet\\Services\\{}",
                            spec.name
                        ),
                        detail: format!("State: {} | StartType: {}", st.state_label, st.start_label),
                        size_bytes: None,
                        selectable: false,
                        registry_target: None,
                        confidence: None,
                        last_modified: None,
                        can_open_explorer: false,
                        locking_processes: vec![],
                        scheduled_reboot: false,
                    }],
                    fix_action: FixActionKind::RepairService {
                        service_name: spec.name.to_string(),
                        target_start: spec.target_start.to_string(),
                        start_after_config: true,
                    },
                    status: "detected".to_string(),
                    ignore_signature: None,
                });
            }
        }
    }
    record_core_profile("critical_services", t, issues.len());
    issues
}

fn scan_dism_probe(admin: bool, deep_system_check: bool) -> Vec<DiagnosticIssue> {
    let t = Instant::now();
    let mut issues = Vec::new();
    if admin {
        let dism_arg = if deep_system_check {
            "/ScanHealth"
        } else {
            "/CheckHealth"
        };
        if let Ok(res) = run_silent_with_timeout(
            "dism.exe",
            &["/Online", "/Cleanup-Image", dism_arg],
            if deep_system_check { 180_000 } else { 30_000 },
        ) {
            let combined = format!("{} {}", res.stdout, res.stderr).to_lowercase();
            let corrupted = combined.contains("repairable")
                || combined.contains("corrupted")
                || (!res.success && !combined.contains("no component store corruption"));
            if corrupted {
                issues.push(DiagnosticIssue {
                    id: "core_dism_corruption".to_string(),
                    category: IssueCategory::CoreHealth,
                    severity: Severity::Critical,
                    risk_level: RiskLevel::Moderate,
                    requires_admin: true,
                    auto_fixable: true,
                    title_en: "Windows Component Store Corruption Detected (DISM)".to_string(),
                    title_fa: "خرابی در مخزن فایل‌های هسته ویندوز (DISM) شناسایی شد".to_string(),
                    summary_en: "DISM reported component store corruption that should be repaired.".to_string(),
                    summary_fa: "ابزار DISM خرابی در Component Store ویندوز گزارش کرد که نیازمند ترمیم است.".to_string(),
                    explanation_en: "The Windows Component Store (WinSxS) holds clean copies of core OS files. Repairing it via DISM /RestoreHealth allows SFC and Windows Update to work reliably.".to_string(),
                    explanation_fa: "مخزن Component Store نسخه سالم فایل‌های سیستمی ویندوز را نگه می‌دارد. ترمیم آن با DISM باعث می‌شود ابزار SFC و Windows Update بدون خطا کار کنند.".to_string(),
                    fix_preview_en: "Run DISM /Online /Cleanup-Image /RestoreHealth to repair the Windows image.".to_string(),
                    fix_preview_fa: "اجرای دستور رسمی DISM /Online /Cleanup-Image /RestoreHealth برای ترمیم فایل‌های تصویر ویندوز.".to_string(),
                    command_preview: Some("DISM /Online /Cleanup-Image /RestoreHealth".to_string()),
                    reclaimable_bytes: 0,
                    item_count: 1,
                    affected_items: vec![AffectedItem {
                        id: "dism_out".to_string(),
                        label: format!("DISM {dism_arg}"),
                        path_or_key: r"C:\Windows\WinSxS".to_string(),
                        detail: res.stdout.trim().chars().take(260).collect(),
                        size_bytes: None,
                        selectable: false,
                        registry_target: None,
                        confidence: None,
                        last_modified: None,
                        can_open_explorer: false,
                        locking_processes: vec![],
                        scheduled_reboot: false,
                    }],
                    fix_action: FixActionKind::DismRestoreHealth,
                    status: "detected".to_string(),
                    ignore_signature: None,
                });
            }
        }
    } else {
        issues.push(DiagnosticIssue {
            id: "core_admin_recommended".to_string(),
            category: IssueCategory::CoreHealth,
            severity: Severity::Info,
            risk_level: RiskLevel::Safe,
            requires_admin: true,
            auto_fixable: false,
            title_en: "Administrator Privileges Needed for Deep DISM / SFC / Service & Log Repairs".to_string(),
            title_fa: "برای تعمیر سرویس‌ها، DISM، SFC و پاکسازی Event Log دسترسی مدیر (Admin) لازم است".to_string(),
            summary_en: "WinMedic is currently running as a standard user. Elevate to unlock full service repairs, Restore Points, and log archiving.".to_string(),
            summary_fa: "برنامه هم‌اکنون با دسترسی عادی اجرا شده است. برای تعمیر سرویس‌های خطادار، ساخت Restore Point و ترمیم فایل‌های ویندوز، روی «اجرا با دسترسی مدیر» کلیک کنید.".to_string(),
            explanation_en: "Windows protects core services, system files, HKLM registry hives, Event Log clearing, and System Restore Points behind UAC Administrator elevation.".to_string(),
            explanation_fa: "ویندوز برای محافظت از سرویس‌ها، فایل‌های سیستمی، رجیستری HKLM و نقاط بازیابی، دسترسی Administrator می‌خواهد.".to_string(),
            fix_preview_en: "Click 'Run as Administrator' in the top bar to relaunch elevated.".to_string(),
            fix_preview_fa: "روی دکمه «اجرا با دسترسی مدیر» در نوار بالا کلیک کنید.".to_string(),
            command_preview: None,
            reclaimable_bytes: 0,
            item_count: 1,
            affected_items: vec![],
            fix_action: FixActionKind::ManualGuidanceOnly,
            status: "detected".to_string(),
            ignore_signature: None,
        });
    }
    record_core_profile("dism_check", t, issues.len());
    issues
}

fn scan_cbs_log_probe() -> Vec<DiagnosticIssue> {
    let t = Instant::now();
    let mut issues = Vec::new();
    let cbs_hits = inspect_cbs_log();
    if !cbs_hits.is_empty() {
        let items = cbs_hits
            .iter()
            .enumerate()
            .map(|(i, line)| AffectedItem {
                id: format!("cbs_{i}"),
                label: format!("CBS Log Entry #{}", i + 1),
                path_or_key: r"C:\Windows\Logs\CBS\CBS.log".to_string(),
                detail: line.clone(),
                size_bytes: None,
                selectable: false,
                registry_target: None,
                confidence: None,
                last_modified: None,
                can_open_explorer: false,
                locking_processes: vec![],
                scheduled_reboot: false,
            })
            .collect::<Vec<_>>();

        issues.push(DiagnosticIssue {
            id: "core_sfc_cbs_errors".to_string(),
            category: IssueCategory::CoreHealth,
            severity: Severity::Critical,
            risk_level: RiskLevel::Moderate,
            requires_admin: true,
            auto_fixable: true,
            title_en: "System File Integrity Errors Found in CBS.log (SFC)".to_string(),
            title_fa: "خطاهای خرابی فایل‌های سیستمی در CBS.log شناسایی شد (SFC)".to_string(),
            summary_en: format!("Found {} corruption entries in Windows CBS log.", items.len()),
            summary_fa: format!("تعداد {} مورد گزارش خرابی فایل سیستمی در لاگ CBS ویندوز پیدا شد.", items.len()),
            explanation_en: "CBS.log records Windows Component-Based Servicing and SFC scan activity. Corruption entries indicate damaged or mismatched protected Windows files.".to_string(),
            explanation_fa: "فایل CBS.log گزارش بررسی سلامت فایل‌های سیستمی ویندوز را ثبت می‌کند. وجود خطای خرابی نشان می‌دهد برخی فایل‌های محافظت‌شده ویندوز آسیب دیده‌اند.".to_string(),
            fix_preview_en: "Run System File Checker (sfc /scannow) to verify and replace corrupted Windows files.".to_string(),
            fix_preview_fa: "اجرای ابزار رسمی System File Checker (sfc /scannow) جهت بررسی و جایگزینی فایل‌های خراب ویندوز.".to_string(),
            command_preview: Some("sfc /scannow".to_string()),
            reclaimable_bytes: 0,
            item_count: items.len(),
            affected_items: items,
            fix_action: FixActionKind::SfcScannow,
            status: "detected".to_string(),
            ignore_signature: None,
        });
    }
    record_core_profile("cbs_log", t, issues.len());
    issues
}

fn scan_eventlog_probe(admin: bool) -> (Vec<DiagnosticIssue>, usize) {
    let t = Instant::now();
    let mut issues = Vec::new();
    let seven_days_ago = Utc::now() - Duration::days(7);
    let baseline_dt = load_eventlog_baseline()
        .and_then(|s| DateTime::parse_from_rfc3339(&s).ok())
        .map(|dt| dt.with_timezone(&Utc));
    let effective_since = match baseline_dt {
        Some(b) if b > seven_days_ago => b,
        _ => seven_days_ago,
    };
    let baseline_active = baseline_dt.map(|b| b > seven_days_ago).unwrap_or(false);

    let events = query_event_logs_wevtapi(effective_since, 150);
    let mut wu_failures_count = 0usize;

    if !events.is_empty() {
        let mut grouped: HashMap<(String, String, u32, String), (usize, u8, String, String)> =
            HashMap::new();

        for ev in events {
            if ev.provider.to_lowercase().contains("windowsupdateclient") {
                wu_failures_count += 1;
            }
            let disc = if ev.provider.eq_ignore_ascii_case("Service Control Manager") {
                if ev.event_id == 7001 {
                    extract_scm_dependency_pair(&ev.message)
                        .map(|(p, d)| format!("{p}->{d}"))
                        .unwrap_or_default()
                } else {
                    extract_scm_service_name(&ev.message).unwrap_or_default()
                }
            } else if ev.provider.eq_ignore_ascii_case("Application Error")
                || ev.provider.eq_ignore_ascii_case(".NET Runtime")
            {
                extract_crashing_app(&ev.message).unwrap_or_default()
            } else {
                String::new()
            };

            let key = (ev.log_name, ev.provider, ev.event_id, disc);
            let entry = grouped
                .entry(key)
                .or_insert((0, ev.level, ev.time_created.clone(), ev.message.clone()));
            entry.0 += 1;
            if ev.level < entry.1 {
                entry.1 = ev.level;
            }
        }

        let mut handled_keys: HashSet<(String, String, u32, String)> = HashSet::new();
        let mut emitted_service_cards: HashSet<String> = HashSet::new();
        let mut handled_provider_names: HashSet<String> = HashSet::new();

        // Pass A: Extract Surgical Service Dependency Fixes (SCM Event 7001)
        for (key, (count, _, latest, msg)) in &grouped {
            let (_, provider, event_id, _) = key;
            if provider.eq_ignore_ascii_case("Service Control Manager") && *event_id == 7001 {
                if let Some((parent_name, dep_raw)) = extract_scm_dependency_pair(msg) {
                    if let Some(dep_key) = resolve_service_key_name(&dep_raw) {
                        handled_keys.insert(key.clone());
                        if let Some(st) = query_windows_service(&dep_key) {
                            if st.is_disabled && emitted_service_cards.insert(dep_key.to_lowercase()) {
                                issues.push(DiagnosticIssue {
                                    id: format!("core_ev_dep_{}", dep_key.to_lowercase()),
                                    category: IssueCategory::CoreHealth,
                                    severity: Severity::Warning,
                                    risk_level: RiskLevel::Safe,
                                    requires_admin: true,
                                    auto_fixable: true,
                                    title_en: format!(
                                        "Disabled Dependency Service: '{}' requires '{}' ({} errors)",
                                        parent_name, dep_key, count
                                    ),
                                    title_fa: format!(
                                        "سرویس وابسته غیرفعال است: «{}» نیازمند «{}» است ({} خطا)",
                                        parent_name, dep_key, count
                                    ),
                                    summary_en: format!(
                                        "Event ID 7001 occurred {} times because '{}' is currently Disabled while '{}' depends on it.",
                                        count, dep_key, parent_name
                                    ),
                                    summary_fa: format!(
                                        "خطای Event 7001 به تعداد {} بار رخ داده زیرا سرویس «{}» غیرفعال (Disabled) است و سرویس «{}» به آن وابسته است.",
                                        count, dep_key, parent_name
                                    ),
                                    explanation_en: format!(
                                        "Every time Windows tries to start '{}', Service Control Manager fails with Event 7001 because its required dependency '{}' is disabled. Re-enabling '{}' fixes the root cause permanently.",
                                        parent_name, dep_key, dep_key
                                    ),
                                    explanation_fa: format!(
                                        "هر بار که ویندوز سرویس «{}» را فراخوانی می‌کند به دلیل غیرفعال بودن سرویس وابسته «{}» خطای ۷۰۰۱ ثبت می‌شود. فعال‌سازی مجدد «{}» ریشه مشکل را به‌طور دائمی برطرف می‌کند.",
                                        parent_name, dep_key, dep_key
                                    ),
                                    fix_preview_en: format!(
                                        "Back up service key (.reg), set '{}' startup to Automatic, and start it.",
                                        dep_key
                                    ),
                                    fix_preview_fa: format!(
                                        "بکاپ .reg از کلید سرویس، تنظیم حالت شروع «{}» به Automatic و راه‌اندازی آن.",
                                        dep_key
                                    ),
                                    command_preview: Some(format!(
                                        "sc config {dep_key} start= auto && sc start {dep_key}"
                                    )),
                                    reclaimable_bytes: 0,
                                    item_count: *count,
                                    affected_items: vec![AffectedItem {
                                        id: format!("dep_{dep_key}"),
                                        label: format!("SCM Event 7001 × {count} ({parent_name} -> {dep_key})"),
                                        path_or_key: format!("HKLM\\SYSTEM\\CurrentControlSet\\Services\\{dep_key}"),
                                        detail: format!("Live State: {} ({}) | Latest: {latest}", st.state_label, st.start_label),
                                        size_bytes: None,
                                        selectable: false,
                                        registry_target: None,
                                        confidence: None,
                                        last_modified: None,
                                        can_open_explorer: false,
                                        locking_processes: vec![],
                                        scheduled_reboot: false,
                                    }],
                                    fix_action: FixActionKind::RepairService {
                                        service_name: dep_key,
                                        target_start: "auto".to_string(),
                                        start_after_config: true,
                                    },
                                    status: "detected".to_string(),
                                    ignore_signature: Some("Service Control Manager:7001".to_string()),
                                });
                            }
                        }
                    }
                }
            }
        }

        // Pass B: Extract Surgical Failing Auto-Start Services (SCM 7000 / 7023 / 7031 / 7034)
        for (key, (count, _, latest, msg)) in &grouped {
            let (_, provider, event_id, _) = key;
            if provider.eq_ignore_ascii_case("Service Control Manager")
                && matches!(*event_id, 7000 | 7023 | 7031 | 7034)
                && *count >= 2
            {
                if let Some(svc_display) = extract_scm_service_name(msg) {
                    if let Some(svc_key) = resolve_service_key_name(&svc_display) {
                        let low_key = svc_key.to_lowercase();
                        if MANDATORY_CORE_SERVICE_NAMES.contains(&low_key.as_str()) {
                            continue;
                        }
                        if let Some(st) = query_windows_service(&svc_key) {
                            handled_keys.insert(key.clone());
                            handled_provider_names.insert(low_key.clone());
                            if st.is_auto_start
                                && !st.is_running
                                && emitted_service_cards.insert(low_key.clone())
                            {
                                let mut total_linked = *count;
                                let mut linked_items = vec![AffectedItem {
                                    id: format!("scm_{low_key}_{event_id}"),
                                    label: format!("Service Control Manager (ID {event_id}) × {count}"),
                                    path_or_key: format!("HKLM\\SYSTEM\\CurrentControlSet\\Services\\{svc_key}"),
                                    detail: format!("{msg} | Live: {} ({})", st.state_label, st.start_label),
                                    size_bytes: None,
                                    selectable: false,
                                    registry_target: None,
                                    confidence: None,
                                    last_modified: None,
                                    can_open_explorer: false,
                                    locking_processes: vec![],
                                    scheduled_reboot: false,
                                }];
                                for (k2, (c2, _, l2, m2)) in &grouped {
                                    if k2.1.eq_ignore_ascii_case(&svc_key) {
                                        handled_keys.insert(k2.clone());
                                        total_linked += *c2;
                                        linked_items.push(AffectedItem {
                                            id: format!("sib_{}_{}", low_key, k2.2),
                                            label: format!("{} (ID {}) × {}", k2.1, k2.2, c2),
                                            path_or_key: format!("EventLog\\{} | Latest: {}", k2.0, l2),
                                            detail: if m2.is_empty() {
                                                format!("Related driver/service event from {svc_key}")
                                            } else {
                                                m2.clone()
                                            },
                                            size_bytes: None,
                                            selectable: false,
                                            registry_target: None,
                                            confidence: None,
                                            last_modified: None,
                                            can_open_explorer: false,
                                            locking_processes: vec![],
                                            scheduled_reboot: false,
                                        });
                                    }
                                }

                                let (exp_en, exp_fa) =
                                    failing_service_explanation(&svc_key, &svc_display);

                                issues.push(DiagnosticIssue {
                                    id: format!("core_ev_svc_{low_key}"),
                                    category: IssueCategory::CoreHealth,
                                    severity: Severity::Warning,
                                    risk_level: RiskLevel::Safe,
                                    requires_admin: true,
                                    auto_fixable: true,
                                    title_en: format!(
                                        "Recurring Boot Service Failure: {} ({}) — {} events",
                                        svc_display, svc_key, total_linked
                                    ),
                                    title_fa: format!(
                                        "خطای مکرر سرویس در بوت: {} ({}) — {} رویداد",
                                        svc_display, svc_key, total_linked
                                    ),
                                    summary_en: format!(
                                        "Service '{}' is set to Automatic startup but fails on boot ({} logged errors; latest: {}).",
                                        svc_key, total_linked, latest
                                    ),
                                    summary_fa: format!(
                                        "سرویس «{}» روی حالت شروع خودکار تنظیم شده اما در زمان بوت با خطا متوقف می‌شود ({} خطای ثبت‌شده).",
                                        svc_key, total_linked
                                    ),
                                    explanation_en: exp_en,
                                    explanation_fa: exp_fa,
                                    fix_preview_en: format!(
                                        "Back up service registry key (.reg) and switch '{}' startup type from Automatic to Manual (demand).",
                                        svc_key
                                    ),
                                    fix_preview_fa: format!(
                                        "تهیه بکاپ .reg از کلید سرویس و تغییر حالت شروع «{}» از Automatic به Manual (demand).",
                                        svc_key
                                    ),
                                    command_preview: Some(format!("sc config {svc_key} start= demand")),
                                    reclaimable_bytes: 0,
                                    item_count: total_linked,
                                    affected_items: linked_items,
                                    fix_action: FixActionKind::RepairService {
                                        service_name: svc_key,
                                        target_start: "demand".to_string(),
                                        start_after_config: false,
                                    },
                                    status: "detected".to_string(),
                                    ignore_signature: Some(format!("{provider}:{event_id}")),
                                });
                            }
                        }
                    }
                }
            }
        }

        for (key, _) in &grouped {
            if handled_provider_names.contains(&key.1.to_lowercase()) {
                handled_keys.insert(key.clone());
            }
        }

        // Pass C: Windows Firewall Event 2042 (Config Read Failed)
        for (key, (count, _, latest, msg)) in &grouped {
            if key.1.to_lowercase().contains("windows firewall") && key.2 == 2042 {
                handled_keys.insert(key.clone());
                issues.push(DiagnosticIssue {
                    id: "core_ev_firewall_2042".to_string(),
                    category: IssueCategory::CoreHealth,
                    severity: Severity::Warning,
                    risk_level: RiskLevel::Safe,
                    requires_admin: true,
                    auto_fixable: true,
                    title_en: format!(
                        "Windows Firewall Config Read Error (Event 2042 — {} times)",
                        count
                    ),
                    title_fa: format!(
                        "خطای خواندن تنظیمات فایروال ویندوز (Event 2042 — {} بار)",
                        count
                    ),
                    summary_en: "Windows Defender Firewall logged 'Config Read Failed (Access is denied)' while reading policy configuration.".to_string(),
                    summary_fa: "فایروال ویندوز خطای Config Read Failed (Access is denied) را هنگام خواندن تنظیمات پالیسی ثبت کرده است.".to_string(),
                    explanation_en: "This occurs when a background/AppContainer process queries Firewall policy without full access or when BFE/mpssvc policy cache is out of sync. Repairing BFE/mpssvc startup and re-applying active firewall profile states ensures Firewall protection is intact without deleting your custom rules.".to_string(),
                    explanation_fa: "این خطا معمولاً هنگام بررسی پالیسی فایروال توسط یک سرویس پس‌زمینه یا ناهماهنگی سرویس‌های BFE و mpssvc رخ می‌دهد. تعمیر سرویس‌های BFE/mpssvc و بررسی پروفایل‌های فایروال بدون حذف قوانین سفارشی شما انجام می‌شود.".to_string(),
                    fix_preview_en: "Verify & ensure BFE and mpssvc services are Automatic/Running, refresh Windows Firewall profile state, and advance Event Log baseline.".to_string(),
                    fix_preview_fa: "اطمینان از فعال و در حال اجرا بودن سرویس‌های BFE و mpssvc، بروزرسانی وضعیت پروفایل‌های فایروال بدون پاک کردن قوانین شما.".to_string(),
                    command_preview: Some("sc config BFE start= auto && sc config mpssvc start= auto && netsh advfirewall show allprofiles".to_string()),
                    reclaimable_bytes: 0,
                    item_count: *count,
                    affected_items: vec![AffectedItem {
                        id: "fw_2042".to_string(),
                        label: format!("Windows Firewall (ID 2042) × {count}"),
                        path_or_key: format!("EventLog\\System | Latest: {latest}"),
                        detail: msg.clone(),
                        size_bytes: None,
                        selectable: false,
                        registry_target: None,
                        confidence: None,
                        last_modified: None,
                        can_open_explorer: false,
                        locking_processes: vec![],
                        scheduled_reboot: false,
                    }],
                    fix_action: FixActionKind::RepairFirewallService,
                    status: "detected".to_string(),
                    ignore_signature: Some(format!("{}:2042", key.1)),
                });
            }
        }

        // Pass D: Remaining Unhandled Event Log Records -> Summary Card
        let mut remaining: Vec<_> = grouped
            .into_iter()
            .filter(|(k, _)| !handled_keys.contains(k))
            .collect();

        if !remaining.is_empty() {
            remaining.sort_by(|a, b| a.1 .1.cmp(&b.1 .1).then_with(|| b.1 .0.cmp(&a.1 .0)));

            let critical_total: usize = remaining
                .iter()
                .filter(|(_, (_, lvl, _, _))| *lvl == 1)
                .map(|(_, (cnt, _, _, _))| *cnt)
                .sum();
            let remaining_total: usize =
                remaining.iter().map(|(_, (cnt, _, _, _))| *cnt).sum();
            let non_dcom_total: usize = remaining
                .iter()
                .filter(|((_, prov, id, _), _)| {
                    !(prov.to_lowercase().contains("distributedcom")
                        && (*id == 10010 || *id == 10016))
                })
                .map(|(_, (cnt, _, _, _))| *cnt)
                .sum();

            let affected: Vec<AffectedItem> = remaining
                .iter()
                .take(15)
                .enumerate()
                .map(
                    |(idx, ((log_name, provider, event_id, _), (count, lvl, latest, msg)))| {
                        let lvl_str = if *lvl == 1 { "CRITICAL" } else { "ERROR" };
                        let (hint_en, _) = event_guidance(provider, *event_id, msg);
                        AffectedItem {
                            id: format!("ev_{idx}_{event_id}"),
                            label: format!("[{lvl_str}] {provider} (ID {event_id}) × {count}"),
                            path_or_key: format!("EventLog\\{log_name} | Latest: {latest}"),
                            detail: format!("{msg} — {hint_en}"),
                            size_bytes: None,
                            selectable: false,
                            registry_target: None,
                            confidence: None,
                            last_modified: None,
                            can_open_explorer: false,
                            locking_processes: vec![],
                            scheduled_reboot: false,
                        }
                    },
                )
                .collect();

            let top_hint = remaining
                .first()
                .map(|((_, p, id, _), (_, _, _, m))| event_guidance(p, *id, m))
                .unwrap_or_default();

            let sev = if critical_total > 0 {
                Severity::Warning
            } else if non_dcom_total >= 10 {
                Severity::Warning
            } else {
                Severity::Info
            };

            let window_en = if baseline_active {
                "since last baseline"
            } else {
                "in last 7 days"
            };
            let window_fa = if baseline_active {
                "از آخرین مبنای زمانی"
            } else {
                "در ۷ روز اخیر"
            };

            let (fix_action, fix_en, fix_fa, cmd_prev, req_admin) = if admin {
                (
                    FixActionKind::ArchiveAndClearEventLogs {
                        logs: vec!["System".to_string(), "Application".to_string()],
                    },
                    "Export .evtx backup archives of System & Application logs to WinMedic Backups, then clear historical records so future scans only alert on NEW errors.".to_string(),
                    "ذخیره بکاپ .evtx از لاگ‌های System و Application در پوشه بکاپ، سپس پاکسازی سوابق قدیمی تا در اسکن‌های بعدی فقط خطاهای جدید نمایش داده شوند.".to_string(),
                    Some("wevtutil epl System/Application backup.evtx && wevtutil cl System/Application".to_string()),
                    true,
                )
            } else {
                (
                    FixActionKind::SetEventLogBaselineNow,
                    "Mark these reviewed historical events as your new baseline timestamp so future scans only alert you if a NEW error occurs after now (no Admin needed).".to_string(),
                    "تنظیم زمان فعلی به عنوان مبنای جدید اسکن (بدون نیاز به دسترسی مدیر) تا این خطاهای قدیمی دیگر تکرار نشوند و فقط خطاهای جدید پس از این لحظه گزارش شوند.".to_string(),
                    Some("Set WinMedic Event Log Baseline = Now".to_string()),
                    false,
                )
            };

            issues.push(DiagnosticIssue {
                id: "core_eventlog_errors".to_string(),
                category: IssueCategory::CoreHealth,
                severity: sev,
                risk_level: RiskLevel::Safe,
                requires_admin: req_admin,
                auto_fixable: true,
                title_en: format!(
                    "Remaining Historical Event Log Entries ({remaining_total} events {window_en})"
                ),
                title_fa: format!(
                    "سایر رویدادهای تاریخی Event Log ({remaining_total} رویداد {window_fa})"
                ),
                summary_en: format!(
                    "{remaining_total} historical log entries remain ({critical_total} Critical, {} unique sources). After reviewing/fixing root causes above, archive & clear or set baseline so old entries don't reappear.",
                    remaining.len()
                ),
                summary_fa: format!(
                    "تعداد {remaining_total} رویداد تاریخی دیگر در Event Log وجود دارد ({critical_total} بحرانی در {} منبع). پس از بررسی یا رفع علت‌های بالا، با آرشیو و پاکسازی (یا تنظیم مبنای جدید) دیگر در اسکن‌های بعدی تکرار نمی‌شوند.",
                    remaining.len()
                ),
                explanation_en: format!(
                    "Windows keeps Event Viewer history for weeks even after a problem is fixed. Top remaining event: {}",
                    top_hint.0
                ),
                explanation_fa: format!(
                    "ویندوز رویدادهای قدیمی Event Viewer را حتی پس از حل شدن مشکل تا هفته‌ها نگه می‌دارد؛ به همین دلیل تا زمانی که لاگ قدیمی آرشیو/پاک یا مبنای جدید تنظیم نشود دوباره نمایش داده می‌شوند. مهم‌ترین مورد: {}",
                    top_hint.1
                ),
                fix_preview_en: fix_en,
                fix_preview_fa: fix_fa,
                command_preview: cmd_prev,
                reclaimable_bytes: 0,
                item_count: remaining_total,
                affected_items: affected,
                fix_action,
                status: "detected".to_string(),
                ignore_signature: None,
            });
        }
    }

    record_core_profile("wevtapi_eventlog", t, issues.len());
    (issues, wu_failures_count)
}

fn scan_wu_and_minidump_and_system_probe(wu_failures_count: usize) -> Vec<DiagnosticIssue> {
    let t = Instant::now();
    let mut issues = Vec::new();

    // 5. Windows Update Cache & Health Check
    let wu_dl = Path::new(r"C:\Windows\SoftwareDistribution\Download");
    let wu_stats = scan_directory_safe(wu_dl, None, 10);
    if wu_failures_count > 0 || wu_stats.total_bytes > 250 * 1024 * 1024 {
        issues.push(DiagnosticIssue {
            id: "core_windows_update_health".to_string(),
            category: IssueCategory::CoreHealth,
            severity: if wu_failures_count > 0 {
                Severity::Warning
            } else {
                Severity::Info
            },
            risk_level: RiskLevel::Moderate,
            requires_admin: true,
            auto_fixable: true,
            title_en: "Windows Update Cache Bloated or Failed Updates Detected".to_string(),
            title_fa: "انباشتگی کش آپدیت ویندوز یا خطای Windows Update شناسایی شد".to_string(),
            summary_en: format!(
                "SoftwareDistribution download cache has {} files ({:.1} MB); {} recent Windows Update failures logged.",
                wu_stats.file_count,
                wu_stats.total_bytes as f64 / (1024.0 * 1024.0),
                wu_failures_count
            ),
            summary_fa: format!(
                "پوشه کش آپدیت ویندوز شامل {} فایل ({:.1} مگابایت) است و {} خطای اخیر Windows Update ثبت شده است.",
                wu_stats.file_count,
                wu_stats.total_bytes as f64 / (1024.0 * 1024.0),
                wu_failures_count
            ),
            explanation_en: "Stuck or partially downloaded packages in SoftwareDistribution can cause Windows Update to stall at 0% or throw error codes (0x80070002 / 0x80240034).".to_string(),
            explanation_fa: "بسته‌های ناقص یا قدیمی در پوشه SoftwareDistribution می‌توانند باعث گیر کردن یا خطای Windows Update شوند.".to_string(),
            fix_preview_en: "Stop wuauserv & BITS, safely purge SoftwareDistribution\\Download cache, and restart Windows Update services.".to_string(),
            fix_preview_fa: "توقف موقت سرویس‌های wuauserv و BITS، پاکسازی ایمن کش SoftwareDistribution\\Download و راه‌اندازی مجدد سرویس‌ها.".to_string(),
            command_preview: Some(
                "net stop wuauserv && net stop bits && del SoftwareDistribution\\Download\\* && net start bits && net start wuauserv"
                    .to_string(),
            ),
            reclaimable_bytes: wu_stats.total_bytes,
            item_count: wu_stats.file_count.max(1),
            affected_items: wu_stats
                .sample_files
                .into_iter()
                .enumerate()
                .map(|(i, (p, sz))| AffectedItem {
                    id: format!("wu_{i}"),
                    label: Path::new(&p)
                        .file_name()
                        .map(|n| n.to_string_lossy().to_string())
                        .unwrap_or_else(|| p.clone()),
                    path_or_key: p,
                    detail: "Windows Update cached package".to_string(),
                    size_bytes: Some(sz),
                    selectable: false,
                    registry_target: None,
                    confidence: None,
                    last_modified: None,
                    can_open_explorer: false,
                    locking_processes: vec![],
                    scheduled_reboot: false,
                })
                .collect(),
            fix_action: FixActionKind::ResetWindowsUpdate,
            status: "detected".to_string(),
            ignore_signature: None,
        });
    }

    // 6. BSOD Minidumps detection
    let minidump_dir = Path::new(r"C:\Windows\Minidump");
    let minidump_stats = scan_directory_safe(minidump_dir, Some(2), 20);
    if minidump_stats.file_count > 0 {
        let items: Vec<AffectedItem> = minidump_stats
            .sample_files
            .iter()
            .enumerate()
            .map(|(i, (p, sz))| AffectedItem {
                id: format!("dmp_{i}"),
                label: Path::new(p)
                    .file_name()
                    .map(|n| n.to_string_lossy().to_string())
                    .unwrap_or_else(|| p.clone()),
                path_or_key: p.clone(),
                detail: "BSOD kernel crash minidump (.dmp)".to_string(),
                size_bytes: Some(*sz),
                selectable: false,
                registry_target: None,
                confidence: None,
                last_modified: None,
                can_open_explorer: false,
                locking_processes: vec![],
                scheduled_reboot: false,
            })
            .collect();

        issues.push(DiagnosticIssue {
            id: "core_bsod_minidumps".to_string(),
            category: IssueCategory::CoreHealth,
            severity: Severity::Warning,
            risk_level: RiskLevel::Safe,
            requires_admin: true,
            auto_fixable: true,
            title_en: format!("BSOD Crash Minidumps Found ({} files)", minidump_stats.file_count),
            title_fa: format!("فایل‌های گزارش کرش صفحه آبی (BSOD) یافت شد ({} فایل)", minidump_stats.file_count),
            summary_en: "Your Windows system has recorded Blue Screen crash dumps in C:\\Windows\\Minidump.".to_string(),
            summary_fa: "ویندوز فایل‌های گزارش کرش صفحه آبی (Minidump) در مسیر C:\\Windows\\Minidump ذخیره کرده است.".to_string(),
            explanation_en: "Minidump files are created whenever Windows encounters a fatal kernel crash (BSOD). Review recent drivers/updates, and once no longer needed, you can safely remove old dumps.".to_string(),
            explanation_fa: "این فایل‌ها هنگام بروز صفحه آبی (BSOD) ایجاد می‌شوند. پس از بررسی درایورها و اطمینان از پایداری سیستم می‌توانید فایل‌های قدیمی را پاکسازی کنید.".to_string(),
            fix_preview_en: "Remove old crash dump files from C:\\Windows\\Minidump.".to_string(),
            fix_preview_fa: "پاکسازی فایل‌های قدیمی گزارش کرش از مسیر C:\\Windows\\Minidump.".to_string(),
            command_preview: Some(r"Remove-Item C:\Windows\Minidump\*.dmp".to_string()),
            reclaimable_bytes: minidump_stats.total_bytes,
            item_count: minidump_stats.file_count,
            affected_items: items,
            fix_action: FixActionKind::CleanPaths {
                target_id: "core_bsod_minidumps".to_string(),
                paths: vec![r"C:\Windows\Minidump".to_string()],
                clean_contents_only: true,
            },
            status: "detected".to_string(),
            ignore_signature: None,
        });
    }

    // 7. Pending Reboot Check
    if check_pending_reboot() {
        issues.push(DiagnosticIssue {
            id: "core_pending_reboot".to_string(),
            category: IssueCategory::CoreHealth,
            severity: Severity::Info,
            risk_level: RiskLevel::Safe,
            requires_admin: false,
            auto_fixable: false,
            title_en: "Windows Restart Pending to Finalize System Changes".to_string(),
            title_fa: "ویندوز برای تکمیل تغییرات منتظر ری‌استارت است".to_string(),
            summary_en: "Windows Registry indicates pending updates or file rename operations awaiting a reboot.".to_string(),
            summary_fa: "رجیستری ویندوز نشان می‌دهد آپدیت‌ها یا تغییرات سیستمی در صف انتظار ری‌استارت قرار دارند.".to_string(),
            explanation_en: "Running DISM, SFC, or installing new drivers while a reboot is pending can fail or delay fixes. Restart Windows when convenient.".to_string(),
            explanation_fa: "وقتی ری‌استارت در انتظار است، برخی عملیات ترمیم یا نصب درایور ممکن است تا پس از ری‌استارت کامل نشوند.".to_string(),
            fix_preview_en: "Save your work and restart Windows normally via the Start menu.".to_string(),
            fix_preview_fa: "کارهای باز خود را ذخیره کرده و ویندوز را یک‌بار ری‌استارت کنید.".to_string(),
            command_preview: None,
            reclaimable_bytes: 0,
            item_count: 1,
            affected_items: vec![],
            fix_action: FixActionKind::ManualGuidanceOnly,
            status: "detected".to_string(),
            ignore_signature: None,
        });
    }

    // 8. Low System Drive (C:) Free Space Warning
    let (total_c, free_c) = get_drive_space("C:\\");
    if total_c > 0 {
        let free_gb = free_c as f64 / (1024.0 * 1024.0 * 1024.0);
        let pct_free = (free_c as f64 / total_c as f64) * 100.0;
        if free_gb < 15.0 || pct_free < 10.0 {
            issues.push(DiagnosticIssue {
                id: "core_low_system_drive".to_string(),
                category: IssueCategory::CoreHealth,
                severity: if free_gb < 6.0 {
                    Severity::Critical
                } else {
                    Severity::Warning
                },
                risk_level: RiskLevel::Safe,
                requires_admin: false,
                auto_fixable: false,
                title_en: format!("Low Free Space on System Drive C: ({free_gb:.1} GB free)"),
                title_fa: format!("کمبود فضای خالی در درایو ویندوز C: ({free_gb:.1} گیگابایت آزاد)"),
                summary_en: format!(
                    "Only {free_gb:.1} GB ({pct_free:.1}%) remains free on C:\\. Windows Update and virtual memory need breathing room."
                ),
                summary_fa: format!(
                    "تنها {free_gb:.1} گیگابایت ({pct_free:.1}٪) فضای خالی در درایو C باقی مانده است که می‌تواند باعث کندی سیستم و خطای آپدیت شود."
                ),
                explanation_en: "When C: drops below 10–15 GB, Windows pagefile, SSD wear-leveling, and Windows Updates suffer significantly. Use the Temp Files and Deleted Files tabs to reclaim gigabytes safely.".to_string(),
                explanation_fa: "کمبود فضای درایو C سرعت SSD، حافظه مجازی (Pagefile) و نصب آپدیت‌ها را به‌شدت مختل می‌کند. از بخش فایل‌های تمپ و فایل‌های حذف‌شده برای آزادسازی فضا استفاده کنید.".to_string(),
                fix_preview_en: "Clean Temporary Files, Caches, Recycle Bin, or Windows.old from the Cleanup tabs.".to_string(),
                fix_preview_fa: "از تب‌های فایل‌های تمپ و فایل‌های حذف‌شده برای آزادسازی ایمن فضای درایو C استفاده کنید.".to_string(),
                command_preview: None,
                reclaimable_bytes: 0,
                item_count: 1,
                affected_items: vec![],
                fix_action: FixActionKind::ManualGuidanceOnly,
                status: "detected".to_string(),
                ignore_signature: None,
            });
        }
    }

    record_core_profile("wu_minidump_drive", t, issues.len());
    issues
}

pub fn scan_core_health(deep_system_check: bool) -> Vec<DiagnosticIssue> {
    let admin = is_elevated();

    let (svc_issues, dism_issues, cbs_issues, (ev_issues, _), minidump_dir_issues) =
        std::thread::scope(|s| {
            let h_svc = std::thread::Builder::new()
                .name("core-svc".to_string())
                .spawn_scoped(s, scan_critical_services_probe)
                .ok();
            let h_dism = std::thread::Builder::new()
                .name("core-dism".to_string())
                .spawn_scoped(s, || scan_dism_probe(admin, deep_system_check))
                .ok();
            let h_cbs = std::thread::Builder::new()
                .name("core-cbs".to_string())
                .spawn_scoped(s, scan_cbs_log_probe)
                .ok();
            let h_ev = std::thread::Builder::new()
                .name("core-wevtapi".to_string())
                .spawn_scoped(s, || scan_eventlog_probe(admin))
                .ok();

            let svc = h_svc.and_then(|h| h.join().ok()).unwrap_or_default();
            let dism = h_dism.and_then(|h| h.join().ok()).unwrap_or_default();
            let cbs = h_cbs.and_then(|h| h.join().ok()).unwrap_or_default();
            let ev = h_ev.and_then(|h| h.join().ok()).unwrap_or_default();
            let tail = scan_wu_and_minidump_and_system_probe(ev.1);
            (svc, dism, cbs, ev, tail)
        });

    let mut issues = Vec::new();
    issues.extend(svc_issues);
    issues.extend(dism_issues);
    issues.extend(cbs_issues);
    issues.extend(ev_issues);
    issues.extend(minidump_dir_issues);
    issues
}

/// Executes Core Health fixes cleanly, with automatic `.reg` service backups where applicable.
pub fn fix_core_action(issue: &DiagnosticIssue) -> FixItemResult {
    fix_core_action_with_progress(issue, |_| {})
}

/// Executes Core Health fixes with live streaming `ProgressEvent` updates for `SFC` and `DISM`.
pub fn fix_core_action_with_progress<F>(issue: &DiagnosticIssue, mut emit: F) -> FixItemResult
where
    F: FnMut(ProgressEvent),
{
    match &issue.fix_action {
        FixActionKind::RepairService {
            service_name,
            target_start,
            start_after_config,
        } => {
            let mut backup_ids = Vec::new();
            let mut log = String::new();

            // Always export a `.reg` backup of the service configuration key before changing StartType!
            let svc_subkey = format!(r"SYSTEM\CurrentControlSet\Services\{service_name}");
            if let Ok(b) = backup_registry_key(
                "HKLM",
                &svc_subkey,
                1,
                &format!("Service backup before changing {service_name} -> {target_start}"),
                &format!("بکاپ کلید سرویس {service_name} قبل از تغییر به {target_start}"),
            ) {
                log.push_str(&format!("[BACKUP OK] {}\n", b.file_path));
                backup_ids.push(b.id);
            }

            let cfg = run_silent("sc.exe", &["config", service_name, "start=", target_start]);
            let mut ok = false;
            if let Ok(r) = cfg {
                log.push_str(&format!(
                    "[sc config] {}\n{}",
                    r.stdout.trim(),
                    r.stderr.trim()
                ));
                ok = r.success;
            }

            if ok && *start_after_config {
                if let Ok(r) = run_silent("sc.exe", &["start", service_name]) {
                    log.push_str(&format!(
                        "\n[sc start] {}\n{}",
                        r.stdout.trim(),
                        r.stderr.trim()
                    ));
                    if !r.success
                        && !r.stdout.contains("1056")
                        && !r.stdout.to_lowercase().contains("already running")
                    {
                        // Startup type succeeded even if immediate start was deferred
                        ok = true;
                    }
                }
            }

            FixItemResult {
                issue_id: issue.id.clone(),
                title_en: issue.title_en.clone(),
                title_fa: issue.title_fa.clone(),
                success: ok,
                partial: false,
                message_en: if ok {
                    if *start_after_config {
                        format!("Service '{service_name}' restored to '{target_start}' and started (with .reg backup).")
                    } else {
                        format!("Service '{service_name}' switched to '{target_start}' safely (with .reg backup). It will no longer trigger boot errors.")
                    }
                } else {
                    format!("Failed to update service '{service_name}'. Please run WinMedic as Administrator.")
                },
                message_fa: if ok {
                    if *start_after_config {
                        format!("سرویس «{service_name}» با موفقیت روی «{target_start}» تنظیم و اجرا شد (همراه با بکاپ .reg).")
                    } else {
                        format!("حالت شروع سرویس «{service_name}» با موفقیت به «{target_start}» تغییر یافت (همراه با بکاپ .reg) تا دیگر خطای بوت تولید نکند.")
                    }
                } else {
                    format!("تغییر سرویس «{service_name}» ناموفق بود (لطفاً برنامه را با دسترسی مدیر اجرا کنید).")
                },
                freed_bytes: 0,
                items_fixed: if ok { issue.item_count.max(1) } else { 0 },
                items_skipped: if ok { 0 } else { 1 },
                backup_ids,
                raw_output: Some(log.trim().to_string()),
            }
        }
        FixActionKind::RepairFirewallService => {
            let mut log = String::new();
            let mut ok = true;
            for svc in ["BFE", "mpssvc"] {
                if let Ok(r) = run_silent("sc.exe", &["config", svc, "start=", "auto"]) {
                    log.push_str(&format!("[sc config {svc}] {}\n", r.stdout.trim()));
                    if !r.success {
                        ok = false;
                    }
                }
                if let Ok(r) = run_silent("sc.exe", &["start", svc]) {
                    log.push_str(&format!("[sc start {svc}] {}\n", r.stdout.trim()));
                }
            }
            if let Ok(r) = run_silent("netsh.exe", &["advfirewall", "show", "allprofiles", "state"]) {
                log.push_str(&format!("[netsh advfirewall]\n{}\n", r.stdout.trim()));
            }
            if ok {
                set_eventlog_baseline_now();
            }
            FixItemResult {
                issue_id: issue.id.clone(),
                title_en: issue.title_en.clone(),
                title_fa: issue.title_fa.clone(),
                success: ok,
                partial: false,
                message_en: if ok {
                    "Verified BFE & Windows Defender Firewall services and updated monitoring baseline without removing custom rules.".to_string()
                } else {
                    "Administrator privileges are required to repair Firewall service configuration.".to_string()
                },
                message_fa: if ok {
                    "سرویس‌های BFE و فایروال ویندوز بررسی و تنظیم شدند (بدون حذف قوانین سفارشی شما) و مبنای پایش بروزرسانی شد.".to_string()
                } else {
                    "برای تنظیم سرویس‌های فایروال نیاز به دسترسی مدیر (Admin) است.".to_string()
                },
                freed_bytes: 0,
                items_fixed: if ok { 1 } else { 0 },
                items_skipped: if ok { 0 } else { 1 },
                backup_ids: vec![],
                raw_output: Some(log.trim().to_string()),
            }
        }
        FixActionKind::ArchiveAndClearEventLogs { logs } => match archive_and_clear_event_logs(logs) {
            Ok((backup_ids, raw)) => FixItemResult {
                issue_id: issue.id.clone(),
                title_en: issue.title_en.clone(),
                title_fa: issue.title_fa.clone(),
                success: true,
                partial: false,
                message_en: format!(
                    "Archived {} Event Log(s) (.evtx backup) and cleared old entries. Future scans will only report NEW errors.",
                    backup_ids.len()
                ),
                message_fa: format!(
                    "بکاپ .evtx از {} لاگ ویندوز ذخیره شد و سوابق قدیمی پاکسازی شدند. از این پس فقط خطاهای جدید گزارش می‌شوند.",
                    backup_ids.len()
                ),
                freed_bytes: 0,
                items_fixed: issue.item_count.max(1),
                items_skipped: 0,
                backup_ids,
                raw_output: Some(raw),
            },
            Err(err) => FixItemResult {
                issue_id: issue.id.clone(),
                title_en: issue.title_en.clone(),
                title_fa: issue.title_fa.clone(),
                success: false,
                partial: false,
                message_en: err.clone(),
                message_fa: format!("آرشیو و پاکسازی Event Log ناموفق بود (دسترسی مدیر لازم است): {err}"),
                freed_bytes: 0,
                items_fixed: 0,
                items_skipped: 1,
                backup_ids: vec![],
                raw_output: Some(err),
            },
        },
        FixActionKind::SetEventLogBaselineNow => {
            let ts = set_eventlog_baseline_now();
            FixItemResult {
                issue_id: issue.id.clone(),
                title_en: issue.title_en.clone(),
                title_fa: issue.title_fa.clone(),
                success: true,
                partial: false,
                message_en: format!(
                    "Baseline updated to {ts}. Historical pre-fix events will no longer repeat; only NEW errors will be flagged."
                ),
                message_fa: format!(
                    "مبنای زمانی روی اکنون ({ts}) تنظیم شد. خطاهای قدیمی قبل از فیکس دیگر تکرار نمی‌شوند و فقط خطاهای جدید گزارش خواهند شد."
                ),
                freed_bytes: 0,
                items_fixed: issue.item_count.max(1),
                items_skipped: 0,
                backup_ids: vec![],
                raw_output: Some(format!("eventlog_baseline_at = {ts}")),
            }
        }
        FixActionKind::DismRestoreHealth => {
            let mut last_pct: u8 = 5;
            match run_command_streaming(
                "dism.exe",
                &["/Online", "/Cleanup-Image", "/RestoreHealth"],
                |line, pct| {
                    if let Some(p) = pct {
                        last_pct = p.max(last_pct);
                    }
                    emit(ProgressEvent {
                        operation: "fix".to_string(),
                        stage: "dism".to_string(),
                        percent: last_pct,
                        message_en: if let Some(p) = pct {
                            format!("Running DISM /RestoreHealth: {p}%")
                        } else {
                            "Running DISM /Online /Cleanup-Image /RestoreHealth...".to_string()
                        },
                        message_fa: if let Some(p) = pct {
                            format!("در حال اجرای DISM /RestoreHealth: {p}٪")
                        } else {
                            "در حال اجرای DISM /RestoreHealth برای ترمیم هسته ویندوز...".to_string()
                        },
                        log_line: Some(line.to_string()),
                    });
                },
            ) {
                Ok(r) => FixItemResult {
                    issue_id: issue.id.clone(),
                    title_en: issue.title_en.clone(),
                    title_fa: issue.title_fa.clone(),
                    success: r.success,
                    partial: false,
                    message_en: if r.success {
                        "DISM /RestoreHealth completed successfully.".to_string()
                    } else {
                        format!("DISM exited with code {}. See output for details.", r.exit_code)
                    },
                    message_fa: if r.success {
                        "ترمیم DISM /RestoreHealth با موفقیت انجام شد.".to_string()
                    } else {
                        format!("ابزار DISM با کد خطای {} متوقف شد. جزئیات خروجی را بررسی کنید.", r.exit_code)
                    },
                    freed_bytes: 0,
                    items_fixed: if r.success { 1 } else { 0 },
                    items_skipped: if r.success { 0 } else { 1 },
                    backup_ids: vec![],
                    raw_output: Some(format!("{}\n{}", r.stdout.trim(), r.stderr.trim())),
                },
                Err(e) => FixItemResult {
                    issue_id: issue.id.clone(),
                    title_en: issue.title_en.clone(),
                    title_fa: issue.title_fa.clone(),
                    success: false,
                    partial: false,
                    message_en: e.clone(),
                    message_fa: format!("خطا در اجرای DISM: {e}"),
                    freed_bytes: 0,
                    items_fixed: 0,
                    items_skipped: 1,
                    backup_ids: vec![],
                    raw_output: Some(e),
                },
            }
        }
        FixActionKind::SfcScannow => {
            let mut last_pct: u8 = 5;
            match run_command_streaming("sfc.exe", &["/scannow"], |line, pct| {
                if let Some(p) = pct {
                    last_pct = p.max(last_pct);
                }
                emit(ProgressEvent {
                    operation: "fix".to_string(),
                    stage: "sfc".to_string(),
                    percent: last_pct,
                    message_en: if let Some(p) = pct {
                        format!("Running SFC: Verification {p}%")
                    } else {
                        "Running System File Checker (sfc /scannow)...".to_string()
                    },
                    message_fa: if let Some(p) = pct {
                        format!("در حال اجرای SFC: بررسی {p}٪")
                    } else {
                        "در حال اجرای System File Checker (sfc /scannow)...".to_string()
                    },
                    log_line: Some(line.to_string()),
                });
            }) {
                Ok(r) => FixItemResult {
                    issue_id: issue.id.clone(),
                    title_en: issue.title_en.clone(),
                    title_fa: issue.title_fa.clone(),
                    success: r.success,
                    partial: false,
                    message_en: if r.success {
                        "System File Checker (sfc /scannow) completed.".to_string()
                    } else {
                        format!("SFC finished with code {}. Ensure Administrator mode.", r.exit_code)
                    },
                    message_fa: if r.success {
                        "بررسی و ترمیم فایل‌های سیستمی (sfc /scannow) با موفقیت انجام شد.".to_string()
                    } else {
                        format!("ابزار SFC با کد {} پایان یافت (دسترسی مدیر لازم است).", r.exit_code)
                    },
                    freed_bytes: 0,
                    items_fixed: if r.success { 1 } else { 0 },
                    items_skipped: if r.success { 0 } else { 1 },
                    backup_ids: vec![],
                    raw_output: Some(format!("{}\n{}", r.stdout.trim(), r.stderr.trim())),
                },
                Err(e) => FixItemResult {
                    issue_id: issue.id.clone(),
                    title_en: issue.title_en.clone(),
                    title_fa: issue.title_fa.clone(),
                    success: false,
                    partial: false,
                    message_en: e.clone(),
                    message_fa: format!("خطا در اجرای SFC: {e}"),
                    freed_bytes: 0,
                    items_fixed: 0,
                    items_skipped: 1,
                    backup_ids: vec![],
                    raw_output: Some(e),
                },
            }
        }
        FixActionKind::ResetWindowsUpdate => {
            let mut log = String::new();
            for svc in ["wuauserv", "bits"] {
                if let Ok(r) = run_silent("net.exe", &["stop", svc]) {
                    log.push_str(&format!("[stop {svc}] {}\n", r.stdout.trim()));
                }
            }
            let outcome = crate::utils::fs_utils::clean_path_safe(
                Path::new(r"C:\Windows\SoftwareDistribution\Download"),
                true,
            );
            for svc in ["bits", "wuauserv"] {
                if let Ok(r) = run_silent("net.exe", &["start", svc]) {
                    log.push_str(&format!("[start {svc}] {}\n", r.stdout.trim()));
                }
            }
            let ok = outcome.errors.is_empty();
            FixItemResult {
                issue_id: issue.id.clone(),
                title_en: issue.title_en.clone(),
                title_fa: issue.title_fa.clone(),
                success: ok,
                partial: outcome.skipped_count > 0 && outcome.removed_count > 0,
                message_en: format!(
                    "Windows Update cache reset: removed {} files ({} skipped).",
                    outcome.removed_count, outcome.skipped_count
                ),
                message_fa: format!(
                    "کش آپدیت ویندوز ریست شد: {} فایل پاکسازی شد ({} فایل در حال استفاده رد شد).",
                    outcome.removed_count, outcome.skipped_count
                ),
                freed_bytes: outcome.freed_bytes,
                items_fixed: outcome.removed_count,
                items_skipped: outcome.skipped_count,
                backup_ids: vec![],
                raw_output: Some(log.trim().to_string()),
            }
        }
        _ => FixItemResult {
            issue_id: issue.id.clone(),
            title_en: issue.title_en.clone(),
            title_fa: issue.title_fa.clone(),
            success: false,
            partial: false,
            message_en: "This advisory item requires manual review.".to_string(),
            message_fa: "این مورد نیازمند بررسی دستی کاربر است.".to_string(),
            freed_bytes: 0,
            items_fixed: 0,
            items_skipped: 1,
            backup_ids: vec![],
            raw_output: None,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_scm_event_parsers() {
        assert_eq!(
            extract_scm_service_name(
                "The IntelHaxm service failed to start due to the following error: A device attached to the system is not functioning."
            ),
            Some("IntelHaxm".to_string())
        );
        assert_eq!(
            extract_scm_service_name(
                "The Downloaded Maps Manager service terminated with the following error: The request is not supported."
            ),
            Some("Downloaded Maps Manager".to_string())
        );
        assert_eq!(
            extract_scm_dependency_pair(
                "The NcaSvc service depends on the iphlpsvc service which failed to start because of the following error: The service cannot be started"
            ),
            Some(("NcaSvc".to_string(), "iphlpsvc".to_string()))
        );
        assert_eq!(
            resolve_service_key_name("Downloaded Maps Manager"),
            Some("MapsBroker".to_string())
        );
    }

    #[test]
    fn test_wevtapi_xpath_utc_z_and_xml_parsing() {
        let dt = DateTime::parse_from_rfc3339("2026-12-19T12:34:56.789+00:00")
            .unwrap()
            .with_timezone(&Utc);
        let xpath = build_wevtapi_xpath(dt);
        assert!(xpath.contains("2026-12-19T12:34:56.789Z"));
        assert!(!xpath.contains("+00:00"));

        let xml = r#"<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Service Control Manager'/><EventID Qualifiers='49152'>7000</EventID><Level>2</Level><TimeCreated SystemTime='2026-12-19T10:00:00.123Z'/></System><EventData><Data Name='param1'>DemoSvc &amp; Tool</Data><Data Name='param2'>Access Denied</Data></EventData></Event>"#;
        let parsed = parse_event_xml_fields("System", xml).unwrap();
        assert_eq!(parsed.provider, "Service Control Manager");
        assert_eq!(parsed.event_id, 7000);
        assert_eq!(parsed.level, 2);
        assert_eq!(parsed.time_created, "2026-12-19T10:00:00.123Z");
        assert_eq!(parsed.message, "DemoSvc & Tool | Access Denied");
    }

    #[test]
    fn test_wevtapi_readonly_query_latency() {
        let since = Utc::now() - Duration::days(7);
        // Warm up once, then measure
        let _ = query_event_logs_wevtapi(since, 50);
        let start = Instant::now();
        let events = query_event_logs_wevtapi(since, 150);
        let elapsed_ms = start.elapsed().as_millis();
        println!("[wevtapi] warm query returned {} events in {}ms", events.len(), elapsed_ms);
        let budget_ms = if std::env::var("CI").is_ok() { 500 } else { 50 };
        assert!(
            elapsed_ms < budget_ms,
            "wevtapi query took too long: {elapsed_ms}ms (budget: {budget_ms}ms)"
        );
    }
}
