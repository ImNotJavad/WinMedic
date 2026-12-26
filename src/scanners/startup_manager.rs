use crate::models::{ActionLogEntry, ScanProfileEntry, StartupItem, StartupSource};
use crate::utils::backup::{append_action_log, backup_registry_key};
use crate::utils::cmd_utils::run_silent_with_timeout;
use crate::utils::debug_log::DebugHub;
use crate::utils::fs_utils::{expand_env_vars, extract_executable_path, is_reparse_point};
use chrono::Utc;
use std::ffi::OsStr;
use std::fs;
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::time::Instant;
use uuid::Uuid;
use windows::core::{Interface, PCWSTR};
use windows::Win32::System::Com::{
    CoCreateInstance, CoInitializeEx, CoUninitialize, IPersistFile, CLSCTX_INPROC_SERVER,
    COINIT_APARTMENTTHREADED, STGM_READ,
};
use windows::Win32::UI::Shell::{IShellLinkW, ShellLink, SLGP_RAWPATH};
use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WRITE, REG_BINARY};
use winreg::{RegKey, RegValue};

const APPROVED_HKCU_RUN: &str =
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run";
const APPROVED_HKLM_RUN: &str =
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run";
const APPROVED_HKLM_RUN32: &str =
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run32";
const APPROVED_STARTUP_FOLDER: &str =
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\StartupFolder";

fn to_wide(s: &OsStr) -> Vec<u16> {
    s.encode_wide().chain(std::iter::once(0)).collect()
}

pub fn make_startup_id(source_tag: &str, location: &str, name: &str) -> String {
    format!(
        "{source_tag}::{}::{}",
        location.trim().to_lowercase(),
        name.trim().to_lowercase()
    )
}

/// Parses Windows `StartupApproved` 12-byte `REG_BINARY` value:
/// Byte 0 even (`0x02`, `0x06`, ...) => enabled (`true`), odd (`0x03`, `0x07`, ...) => disabled (`false`).
/// Absent or empty value defaults to `true`.
pub fn parse_startup_approved_bytes(bytes: &[u8]) -> bool {
    let Some(&first) = bytes.first() else {
        return true;
    };
    (first & 1) == 0
}

/// Encodes a 12-byte `StartupApproved` `REG_BINARY` blob matching Windows Task Manager.
pub fn encode_startup_approved_bytes(enabled: bool) -> [u8; 12] {
    let mut buf = [0u8; 12];
    if enabled {
        buf[0] = 0x02;
    } else {
        buf[0] = 0x03;
        // Windows FILETIME: 100-nanosecond intervals since 1601-01-01
        let unix_secs = Utc::now().timestamp().max(0) as u64;
        let filetime: u64 = (unix_secs + 11_644_473_600) * 10_000_000;
        buf[4..12].copy_from_slice(&filetime.to_le_bytes());
    }
    buf
}

fn read_approved_state(hive: &RegKey, approved_subkey: &str, name: &str) -> bool {
    let Ok(key) = hive.open_subkey_with_flags(approved_subkey, KEY_READ) else {
        return true;
    };
    match key.get_raw_value(name) {
        Ok(val) => parse_startup_approved_bytes(&val.bytes),
        Err(_) => true,
    }
}

fn write_approved_state(
    hive_name: &str,
    hive: &RegKey,
    approved_subkey: &str,
    name: &str,
    enabled: bool,
) -> Result<(), String> {
    if hive.open_subkey_with_flags(approved_subkey, KEY_READ).is_ok() {
        let _ = backup_registry_key(
            hive_name,
            approved_subkey,
            1,
            &format!("Backup StartupApproved before toggling '{name}'"),
            &format!("بکاپ StartupApproved قبل از تغییر وضعیت «{name}»"),
        );
    }

    let (key, _) = hive
        .create_subkey_with_flags(approved_subkey, KEY_WRITE)
        .map_err(|e| {
            format!(
                "Failed to open {hive_name}\\{approved_subkey} for write (OS Error {:?}): {e}",
                e.raw_os_error()
            )
        })?;
    let bytes = encode_startup_approved_bytes(enabled).to_vec();
    let val = RegValue {
        vtype: REG_BINARY,
        bytes,
    };
    key.set_raw_value(name, &val)
        .map_err(|e| format!("Failed to write StartupApproved value '{name}': {e}"))
}

fn resolve_lnk_target(lnk_path: &Path) -> Option<String> {
    unsafe {
        let link: IShellLinkW = CoCreateInstance(&ShellLink, None, CLSCTX_INPROC_SERVER).ok()?;
        let persist: IPersistFile = link.cast().ok()?;
        let wide_path = to_wide(lnk_path.as_os_str());
        persist.Load(PCWSTR(wide_path.as_ptr()), STGM_READ).ok()?;

        let mut buf = [0u16; 1024];
        link.GetPath(&mut buf, std::ptr::null_mut(), SLGP_RAWPATH.0 as u32)
            .ok()?;

        let nul_pos = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        if nul_pos == 0 {
            return None;
        }
        let raw = String::from_utf16_lossy(&buf[..nul_pos]);
        let expanded = expand_env_vars(raw.trim());
        if expanded.is_empty() {
            None
        } else {
            Some(expanded)
        }
    }
}

fn extract_tag_text(xml: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = xml.find(&open)? + open.len();
    let end = xml[start..].find(&close)? + start;
    let val = xml[start..end]
        .trim()
        .replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'");
    if val.is_empty() {
        None
    } else {
        Some(val)
    }
}

/// Locale-independent parser for `schtasks.exe /Query /XML` output.
/// Filters out `\Microsoft\Windows\` built-in OS tasks and extracts Logon/Boot trigger tasks.
pub fn parse_schtasks_xml_output(xml_text: &str) -> Vec<StartupItem> {
    let mut items = Vec::new();
    let mut cursor = xml_text;

    while let Some(task_start) = cursor.find("<Task ") {
        let after_start = &cursor[task_start..];
        let Some(task_end_rel) = after_start.find("</Task>") else {
            break;
        };
        let block = &after_start[..task_end_rel + 7];
        cursor = &after_start[task_end_rel + 7..];

        // Must be a LogonTrigger or BootTrigger task
        if !block.contains("<LogonTrigger") && !block.contains("<BootTrigger") {
            continue;
        }

        let uri = extract_tag_text(block, "URI").unwrap_or_default();
        if uri.is_empty() {
            continue;
        }
        // Filter out built-in Microsoft Windows tasks
        if uri.to_lowercase().starts_with(r"\microsoft\windows\") {
            continue;
        }

        let Some(cmd_raw) = extract_tag_text(block, "Command") else {
            continue;
        };
        let args_raw = extract_tag_text(block, "Arguments").unwrap_or_default();
        let command = if args_raw.is_empty() {
            cmd_raw.clone()
        } else {
            format!("{cmd_raw} {args_raw}")
        };

        let settings_block = extract_tag_text(block, "Settings").unwrap_or_default();
        let enabled = match extract_tag_text(&settings_block, "Enabled")
            .or_else(|| extract_tag_text(block, "Enabled"))
        {
            Some(v) => !v.eq_ignore_ascii_case("false"),
            None => true,
        };

        let author = extract_tag_text(block, "Author").unwrap_or_default();
        let run_level = extract_tag_text(block, "RunLevel").unwrap_or_default();
        let user_id = extract_tag_text(block, "UserId").unwrap_or_default();
        let requires_admin = run_level.eq_ignore_ascii_case("HighestAvailable")
            || user_id.eq_ignore_ascii_case("S-1-5-18")
            || user_id.eq_ignore_ascii_case("SYSTEM");

        let exe_path = extract_executable_path(&cmd_raw).unwrap_or_else(|| expand_env_vars(&cmd_raw));
        let target_exists = Path::new(&exe_path).exists();
        let name = uri
            .rsplit('\\')
            .next()
            .filter(|s| !s.is_empty())
            .unwrap_or(&uri)
            .to_string();

        items.push(StartupItem {
            id: make_startup_id("task", &uri, &name),
            name,
            command,
            publisher_or_path: if author.is_empty() {
                exe_path
            } else {
                format!("{author} — {exe_path}")
            },
            source: StartupSource::TaskScheduler,
            location: uri,
            enabled,
            requires_admin,
            target_exists,
        });
    }

    items
}

fn collect_registry_startup_items() -> Vec<StartupItem> {
    let mut items = Vec::new();
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);

    let specs = [
        (
            "hkcu_run",
            StartupSource::RegistryHkcu,
            &hkcu,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
            APPROVED_HKCU_RUN,
            false,
        ),
        (
            "hkcu_runonce",
            StartupSource::RegistryHkcu,
            &hkcu,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
            APPROVED_HKCU_RUN,
            false,
        ),
        (
            "hklm_run",
            StartupSource::RegistryHklm,
            &hklm,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
            APPROVED_HKLM_RUN,
            true,
        ),
        (
            "hklm_run32",
            StartupSource::RegistryHklm,
            &hklm,
            r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
            APPROVED_HKLM_RUN32,
            true,
        ),
    ];

    for (tag, source, hive, subkey, approved_subkey, req_admin) in specs {
        let Ok(key) = hive.open_subkey_with_flags(subkey, KEY_READ) else {
            continue;
        };
        let hive_label = if req_admin { "HKLM" } else { "HKCU" };
        let full_loc = format!("{hive_label}\\{subkey}");

        for (val_name, reg_val) in key.enum_values().flatten() {
            let cmd = reg_val.to_string().trim().to_string();
            if val_name.trim().is_empty() || cmd.is_empty() {
                continue;
            }
            let exe = extract_executable_path(&cmd).unwrap_or_else(|| expand_env_vars(&cmd));
            let target_exists = Path::new(&exe).exists();
            let enabled = read_approved_state(hive, approved_subkey, &val_name);

            items.push(StartupItem {
                id: make_startup_id(tag, &full_loc, &val_name),
                name: val_name,
                command: cmd,
                publisher_or_path: exe,
                source: source.clone(),
                location: full_loc.clone(),
                enabled,
                requires_admin: req_admin,
                target_exists,
            });
        }
    }

    items
}

fn collect_startup_folder_items() -> Vec<StartupItem> {
    let mut items = Vec::new();
    let appdata = std::env::var("APPDATA").unwrap_or_default();
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);

    let mut folders: Vec<(&str, StartupSource, PathBuf, &RegKey, bool)> = Vec::new();
    if !appdata.is_empty() {
        folders.push((
            "folder_user",
            StartupSource::StartupFolderUser,
            PathBuf::from(&appdata).join(r"Microsoft\Windows\Start Menu\Programs\Startup"),
            &hkcu,
            false,
        ));
    }
    let prog_data = std::env::var("ProgramData").unwrap_or_else(|_| {
        let sys_drive = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".to_string());
        format!("{sys_drive}\\ProgramData")
    });
    folders.push((
        "folder_common",
        StartupSource::StartupFolderCommon,
        PathBuf::from(prog_data).join(r"Microsoft\Windows\Start Menu\Programs\Startup"),
        &hklm,
        true,
    ));

    struct ComUninit(bool);
    impl Drop for ComUninit {
        fn drop(&mut self) {
            if self.0 {
                unsafe {
                    CoUninitialize();
                }
            }
        }
    }
    let co_hr = unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED) };
    let _com_guard = ComUninit(co_hr.is_ok());

    for (tag, source, dir, hive, req_admin) in folders {
        if !dir.exists() || !dir.is_dir() || is_reparse_point(&dir) {
            continue;
        }
        let Ok(rd) = fs::read_dir(&dir) else {
            continue;
        };
        let loc_str = dir.to_string_lossy().to_string();
        for ent in rd.flatten() {
            let p = ent.path();
            if !p.is_file() {
                continue;
            }
            let file_name = ent.file_name().to_string_lossy().to_string();
            let low = file_name.to_lowercase();
            // Always exclude desktop.ini and system thumbnail metadata
            if low == "desktop.ini" || low == "thumbs.db" {
                continue;
            }
            let is_lnk = p
                .extension()
                .map(|e| e.eq_ignore_ascii_case("lnk"))
                .unwrap_or(false);
            let target = if is_lnk {
                resolve_lnk_target(&p).unwrap_or_else(|| p.to_string_lossy().to_string())
            } else {
                p.to_string_lossy().to_string()
            };
            let target_exists = Path::new(&target).exists();
            let enabled = read_approved_state(hive, APPROVED_STARTUP_FOLDER, &file_name);

            items.push(StartupItem {
                id: make_startup_id(tag, &loc_str, &file_name),
                name: file_name,
                command: p.to_string_lossy().to_string(),
                publisher_or_path: target,
                source: source.clone(),
                location: loc_str.clone(),
                enabled,
                requires_admin: req_admin,
                target_exists,
            });
        }
    }

    items
}

fn collect_task_scheduler_startup_items() -> Vec<StartupItem> {
    match run_silent_with_timeout("schtasks.exe", &["/Query", "/XML"], 4000) {
        Ok(res) if res.success => parse_schtasks_xml_output(&res.stdout),
        _ => Vec::new(),
    }
}

pub fn list_startup_items() -> Result<Vec<StartupItem>, String> {
    let start = Instant::now();
    let (reg_items, folder_items, task_items) = std::thread::scope(|s| {
        let h_reg = std::thread::Builder::new()
            .name("startup-reg".to_string())
            .spawn_scoped(s, collect_registry_startup_items)
            .ok();
        let h_fld = std::thread::Builder::new()
            .name("startup-folder".to_string())
            .spawn_scoped(s, collect_startup_folder_items)
            .ok();
        let h_tsk = std::thread::Builder::new()
            .name("startup-tasks".to_string())
            .spawn_scoped(s, collect_task_scheduler_startup_items)
            .ok();
        (
            h_reg.and_then(|h| h.join().ok()).unwrap_or_default(),
            h_fld.and_then(|h| h.join().ok()).unwrap_or_default(),
            h_tsk.and_then(|h| h.join().ok()).unwrap_or_default(),
        )
    });

    let mut all = Vec::with_capacity(reg_items.len() + folder_items.len() + task_items.len());
    all.extend(reg_items);
    all.extend(folder_items);
    all.extend(task_items);

    DebugHub::global().record_profile(ScanProfileEntry {
        scanner: "startup_manager".to_string(),
        step: "list_startup_items".to_string(),
        duration_ms: start.elapsed().as_millis() as u64,
        items_found: all.len(),
        thread_name: std::thread::current()
            .name()
            .unwrap_or("startup_manager")
            .to_string(),
        timestamp: Utc::now().to_rfc3339(),
    });

    Ok(all)
}

pub fn toggle_startup_item(id: &str, enabled: bool) -> Result<StartupItem, String> {
    // Only scan the relevant source instead of re-running slow `schtasks /Query /XML` for every registry/folder toggle.
    let items = if id.starts_with("task::") {
        collect_task_scheduler_startup_items()
    } else if id.starts_with("folder_") {
        collect_startup_folder_items()
    } else if id.starts_with("hkcu_") || id.starts_with("hklm_") {
        collect_registry_startup_items()
    } else {
        list_startup_items()?
    };
    let mut item = items
        .into_iter()
        .find(|i| i.id == id)
        .ok_or_else(|| format!("Startup item not found: {id}"))?;

    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);

    match item.source {
        StartupSource::RegistryHkcu => {
            if item.location.to_lowercase().ends_with("\\runonce") {
                // RunOnce keys are not governed by StartupApproved\Run; back up the actual RunOnce key.
                let runonce_subkey = r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce";
                let _ = backup_registry_key(
                    "HKCU",
                    runonce_subkey,
                    1,
                    &format!("Backup HKCU RunOnce before toggling '{}'", item.name),
                    &format!("بکاپ HKCU RunOnce قبل از تغییر وضعیت «{}»", item.name),
                );
                if !enabled {
                    let key = hkcu
                        .open_subkey_with_flags(runonce_subkey, KEY_WRITE)
                        .map_err(|e| format!("Failed opening HKCU\\{runonce_subkey} for write: {e}"))?;
                    key.delete_value(&item.name)
                        .map_err(|e| format!("Failed removing RunOnce entry '{}': {e}", item.name))?;
                } else {
                    let (key, _) = hkcu
                        .create_subkey_with_flags(runonce_subkey, KEY_WRITE)
                        .map_err(|e| format!("Failed opening HKCU\\{runonce_subkey} for write: {e}"))?;
                    key.set_value(&item.name, &item.command)
                        .map_err(|e| format!("Failed restoring RunOnce entry '{}': {e}", item.name))?;
                }
            } else {
                write_approved_state("HKCU", &hkcu, APPROVED_HKCU_RUN, &item.name, enabled)?;
            }
        }
        StartupSource::RegistryHklm => {
            let approved_key = if item.location.to_lowercase().contains("wow6432node") {
                APPROVED_HKLM_RUN32
            } else {
                APPROVED_HKLM_RUN
            };
            write_approved_state("HKLM", &hklm, approved_key, &item.name, enabled)?;
        }
        StartupSource::StartupFolderUser => {
            write_approved_state("HKCU", &hkcu, APPROVED_STARTUP_FOLDER, &item.name, enabled)?;
        }
        StartupSource::StartupFolderCommon => {
            write_approved_state("HKLM", &hklm, APPROVED_STARTUP_FOLDER, &item.name, enabled)?;
        }
        StartupSource::TaskScheduler => {
            let flag = if enabled { "/ENABLE" } else { "/DISABLE" };
            let res = run_silent_with_timeout(
                "schtasks.exe",
                &["/Change", "/TN", &item.location, flag],
                5000,
            )?;
            if !res.success {
                return Err(format!(
                    "Failed to toggle scheduled task '{}' (Administrator privileges may be required): {} {}",
                    item.location,
                    res.stdout.trim(),
                    res.stderr.trim()
                ));
            }
        }
    }

    item.enabled = enabled;
    let action_lbl = if enabled { "Enabled" } else { "Disabled" };
    let action_fa = if enabled { "فعال" } else { "غیرفعال" };
    append_action_log(ActionLogEntry {
        id: Uuid::new_v4().to_string(),
        timestamp: Utc::now().to_rfc3339(),
        action_type: "fix".to_string(),
        summary_en: format!("Startup Manager: {action_lbl} '{}'", item.name),
        summary_fa: format!("مدیریت استارتاپ: «{}» {action_fa} شد", item.name),
        success: true,
        freed_bytes: 0,
        items_affected: 1,
        details: format!("id={} location={}", item.id, item.location),
    });

    Ok(item)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_startup_approved_binary_encode_and_parse() {
        assert!(parse_startup_approved_bytes(&[]));
        assert!(parse_startup_approved_bytes(&[0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]));
        assert!(parse_startup_approved_bytes(&[0x06, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]));
        assert!(!parse_startup_approved_bytes(&[0x03, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8]));
        assert!(!parse_startup_approved_bytes(&[0x07, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]));

        let en_bytes = encode_startup_approved_bytes(true);
        assert_eq!(en_bytes[0], 0x02);
        assert!(parse_startup_approved_bytes(&en_bytes));

        let dis_bytes = encode_startup_approved_bytes(false);
        assert_eq!(dis_bytes[0], 0x03);
        assert!(!parse_startup_approved_bytes(&dis_bytes));
        assert_ne!(&dis_bytes[4..12], &[0u8; 8]);
    }

    #[test]
    fn test_parse_schtasks_xml_output_filters_microsoft_and_parses_triggers() {
        let sample_xml = r#"<?xml version="1.0" encoding="UTF-16"?>
<Tasks>
  <Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
    <RegistrationInfo><URI>\Microsoft\Windows\Defrag\ScheduledDefrag</URI></RegistrationInfo>
    <Triggers><BootTrigger/></Triggers>
    <Settings><Enabled>true</Enabled></Settings>
    <Actions><Exec><Command>C:\Windows\System32\defrag.exe</Command></Exec></Actions>
  </Task>
  <Task version="1.3" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
    <RegistrationInfo><URI>\Vendor\MyUpdater</URI><Author>Acme Corp</Author></RegistrationInfo>
    <Triggers><LogonTrigger><Enabled>true</Enabled></LogonTrigger></Triggers>
    <Principals><Principal><RunLevel>HighestAvailable</RunLevel></Principal></Principals>
    <Settings><Enabled>false</Enabled></Settings>
    <Actions><Exec><Command>"C:\Tools\updater.exe"</Command><Arguments>--silent</Arguments></Exec></Actions>
  </Task>
  <Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
    <RegistrationInfo><URI>\Vendor\PeriodicOnly</URI></RegistrationInfo>
    <Triggers><CalendarTrigger/></Triggers>
    <Settings><Enabled>true</Enabled></Settings>
    <Actions><Exec><Command>C:\Tools\sync.exe</Command></Exec></Actions>
  </Task>
</Tasks>"#;

        let items = parse_schtasks_xml_output(sample_xml);
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].name, "MyUpdater");
        assert_eq!(items[0].location, r"\Vendor\MyUpdater");
        assert!(!items[0].enabled);
        assert!(items[0].requires_admin);
        assert_eq!(items[0].source, StartupSource::TaskScheduler);
        assert_eq!(
            items[0].id,
            make_startup_id("task", r"\Vendor\MyUpdater", "MyUpdater")
        );
    }

    #[test]
    fn test_deterministic_startup_id_no_collision() {
        let id1 = make_startup_id("hkcu_run", r"HKCU\...\Run", "Discord");
        let id2 = make_startup_id("hklm_run", r"HKLM\...\Run", "Discord");
        assert_ne!(id1, id2);
    }
}
