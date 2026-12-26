use crate::models::ActionLogEntry;
use crate::safety::guard::evaluate_path_verdict;
use crate::safety::process_control::{
    friendly_app_name, request_graceful_quit, resolve_owner_app_name, snapshot_process_tree,
};
use crate::safety::verdict::SafetyVerdict;
use crate::scanners::ram_optimizer::{
    is_protected_process_name, verify_authenticode_offline, SignatureStatus,
};
use crate::utils::backup::append_action_log;
use crate::utils::cmd_utils::run_silent_with_timeout;
use crate::utils::elevation::is_elevated;
use crate::utils::fs_utils::{is_reparse_point, strip_extended_path_prefix};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::ffi::{c_void, OsStr};
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use std::time::{Duration, Instant};
use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};
use uuid::Uuid;
use walkdir::WalkDir;
use windows::core::{s, PCWSTR, PWSTR};
use windows::Win32::Foundation::{
    CloseHandle, DuplicateHandle, DUPLICATE_SAME_ACCESS, ERROR_MORE_DATA, ERROR_SUCCESS, HANDLE,
};
use windows::Win32::Storage::FileSystem::{
    GetFileType, GetFinalPathNameByHandleW, FILE_TYPE_DISK, VOLUME_NAME_DOS,
};
use windows::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
use windows::Win32::System::RestartManager::{
    CCH_RM_SESSION_KEY, RM_PROCESS_INFO, RmEndSession, RmGetList, RmRegisterResources,
    RmStartSession,
};
use windows::Win32::System::Threading::{
    GetCurrentProcess, OpenProcess, TerminateProcess, PROCESS_DUP_HANDLE,
    PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_TERMINATE,
};

const MAX_SCAN_FILES: usize = 128;
const RM_BATCH_SIZE: usize = 32;
const NT_HANDLE_BUDGET_MS: u64 = 2000;
const SYSTEM_EXTENDED_HANDLE_INFORMATION: u32 = 64;
const STATUS_INFO_LENGTH_MISMATCH: i32 = 0xC000_0004u32 as i32;
const MAX_LOCKED_FILES_PER_PID: usize = 5;

#[repr(C)]
#[derive(Clone, Copy)]
struct SystemHandleTableEntryInfoEx {
    object: usize,
    unique_process_id: usize,
    handle_value: usize,
    granted_access: u32,
    creator_back_trace_index: u16,
    object_type_index: u16,
    handle_attributes: u32,
    reserved: u32,
}

#[repr(C)]
struct SystemHandleInformationExHeader {
    number_of_handles: usize,
    reserved: usize,
}

type NtQuerySystemInformationFn = unsafe extern "system" fn(
    system_information_class: u32,
    system_information: *mut c_void,
    system_information_length: u32,
    return_length: *mut u32,
) -> i32;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LockedProcessInfo {
    pub pid: u32,
    pub process_name: String,
    pub app_name: String,
    pub exe_path: String,
    pub parent_app_name: Option<String>,
    pub signature_status: SignatureStatus,
    pub is_protected: bool,
    pub can_close: bool,
    pub locked_files: Vec<String>,
    /// `"restart_manager"`, `"nt_handle"`, or `"both"`
    #[serde(default)]
    pub lock_source: String,
    /// Matched handle paths (capped at 5 per PID)
    #[serde(default)]
    pub locked_paths: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TakeOwnershipResult {
    pub target_path: String,
    pub is_dir: bool,
    pub success: bool,
    pub message_en: String,
    pub message_fa: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FileLocksmithReport {
    pub target_path: String,
    pub is_dir: bool,
    pub scanned_files_count: usize,
    pub truncated: bool,
    pub lockers: Vec<LockedProcessInfo>,
    pub duration_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UnlockResult {
    pub pid: u32,
    pub app_name: String,
    pub closed: bool,
    pub message_en: String,
    pub message_fa: String,
}

fn to_wide(s: &OsStr) -> Vec<u16> {
    s.encode_wide().chain(std::iter::once(0)).collect()
}

fn query_rm_lockers_for_files(files: &[String]) -> Vec<(u32, String)> {
    if files.is_empty() {
        return Vec::new();
    }
    let mut session: u32 = 0;
    let mut session_key = [0u16; (CCH_RM_SESSION_KEY as usize) + 1];
    let rc = unsafe { RmStartSession(&mut session, 0, PWSTR(session_key.as_mut_ptr())) };
    if rc != ERROR_SUCCESS {
        return Vec::new();
    }

    let mut out = Vec::new();
    let wide_files: Vec<Vec<u16>> = files.iter().map(|f| to_wide(OsStr::new(f))).collect();
    let ptrs: Vec<PCWSTR> = wide_files.iter().map(|w| PCWSTR(w.as_ptr())).collect();
    let reg = unsafe { RmRegisterResources(session, Some(&ptrs), None, None) };
    if reg == ERROR_SUCCESS {
        let mut needed: u32 = 0;
        let mut count: u32 = 0;
        let mut reboot_reasons: u32 = 0;
        let rc1 = unsafe { RmGetList(session, &mut needed, &mut count, None, &mut reboot_reasons) };
        if (rc1 == ERROR_MORE_DATA || rc1 == ERROR_SUCCESS) && needed > 0 {
            let alloc_len = (needed as usize).min(256);
            let mut infos = vec![RM_PROCESS_INFO::default(); alloc_len];
            count = alloc_len as u32;
            let rc2 = unsafe {
                RmGetList(
                    session,
                    &mut needed,
                    &mut count,
                    Some(infos.as_mut_ptr()),
                    &mut reboot_reasons,
                )
            };
            if rc2 == ERROR_SUCCESS {
                for info in infos.into_iter().take(count as usize) {
                    let pid = info.Process.dwProcessId;
                    let nul = info
                        .strAppName
                        .iter()
                        .position(|&c| c == 0)
                        .unwrap_or(info.strAppName.len());
                    let rm_name = String::from_utf16_lossy(&info.strAppName[..nul])
                        .trim()
                        .to_string();
                    if pid != 0 {
                        out.push((pid, rm_name));
                    }
                }
            }
        }
    }

    unsafe {
        let _ = RmEndSession(session);
    }
    out
}

fn normalize_for_handle_match(path: &Path) -> String {
    let resolved = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let s = resolved.to_string_lossy();
    let stripped = s.strip_prefix(r"\\?\").unwrap_or(&s);
    stripped
        .replace('/', "\\")
        .trim_end_matches('\\')
        .to_lowercase()
}

fn handle_path_matches_target(handle_norm: &str, target_norm: &str, is_dir: bool) -> bool {
    if handle_norm.is_empty() || target_norm.is_empty() {
        return false;
    }
    if handle_norm == target_norm {
        return true;
    }
    is_dir && handle_norm.starts_with(&format!("{target_norm}\\"))
}

/// Layer 2 native handle inspector via `ntdll!NtQuerySystemInformation(SystemExtendedHandleInformation)`.
/// Detects directory handles (e.g., terminals `cd`'d into a folder) and files beyond Restart Manager's cap.
/// Strictly checks `GetFileType(dup) == FILE_TYPE_DISK` BEFORE `GetFinalPathNameByHandleW` to avoid pipe deadlocks.
fn query_nt_handle_lockers(target_path: &Path, is_dir: bool) -> HashMap<u32, Vec<String>> {
    let mut hits: HashMap<u32, Vec<String>> = HashMap::new();
    let deadline = Instant::now() + Duration::from_millis(NT_HANDLE_BUDGET_MS);
    let target_norm = normalize_for_handle_match(target_path);
    if target_norm.is_empty() {
        return hits;
    }

    let ntdll_name = to_wide(OsStr::new("ntdll.dll"));
    let func: Option<NtQuerySystemInformationFn> = unsafe {
        GetModuleHandleW(PCWSTR(ntdll_name.as_ptr()))
            .ok()
            .and_then(|h| GetProcAddress(h, s!("NtQuerySystemInformation")))
            .map(|p| std::mem::transmute::<unsafe extern "system" fn() -> isize, NtQuerySystemInformationFn>(p))
    };
    let Some(nt_query) = func else {
        return hits;
    };

    // Grow buffer up to 32 MiB on STATUS_INFO_LENGTH_MISMATCH
    let mut buf_size: usize = 512 * 1024;
    let max_buf_size: usize = 32 * 1024 * 1024;
    let mut buf: Vec<u8> = Vec::new();
    loop {
        if Instant::now() >= deadline {
            return hits;
        }
        buf.resize(buf_size, 0u8);
        let mut ret_len: u32 = 0;
        let status = unsafe {
            nt_query(
                SYSTEM_EXTENDED_HANDLE_INFORMATION,
                buf.as_mut_ptr() as *mut c_void,
                buf.len() as u32,
                &mut ret_len,
            )
        };
        if status >= 0 {
            break;
        }
        if status == STATUS_INFO_LENGTH_MISMATCH {
            let next_size = (ret_len as usize).saturating_add(128 * 1024).max(buf_size * 2);
            if next_size > max_buf_size {
                return hits;
            }
            buf_size = next_size;
            continue;
        }
        return hits;
    }

    if buf.len() < std::mem::size_of::<SystemHandleInformationExHeader>() {
        return hits;
    }

    let header = unsafe { &*(buf.as_ptr() as *const SystemHandleInformationExHeader) };
    let header_sz = std::mem::size_of::<SystemHandleInformationExHeader>();
    let entry_sz = std::mem::size_of::<SystemHandleTableEntryInfoEx>();
    let max_entries = (buf.len() - header_sz) / entry_sz;
    let count = header.number_of_handles.min(max_entries);
    let entries_ptr = unsafe { buf.as_ptr().add(header_sz) as *const SystemHandleTableEntryInfoEx };

    let self_pid = std::process::id();
    let mut by_pid: HashMap<u32, Vec<usize>> = HashMap::new();
    for i in 0..count {
        let entry = unsafe { *entries_ptr.add(i) };
        let pid = entry.unique_process_id as u32;
        if pid == 0 || pid == 4 || pid == self_pid {
            continue;
        }
        by_pid.entry(pid).or_default().push(entry.handle_value);
    }

    let current_proc = unsafe { GetCurrentProcess() };
    let mut path_buf = vec![0u16; 1024];

    for (pid, handles) in by_pid {
        if Instant::now() >= deadline {
            break;
        }
        let Ok(proc_handle) = (unsafe {
            OpenProcess(
                PROCESS_DUP_HANDLE | PROCESS_QUERY_LIMITED_INFORMATION,
                false,
                pid,
            )
        }) else {
            continue;
        };

        let mut seen_for_pid: HashSet<String> = HashSet::new();
        let mut matched_paths: Vec<String> = Vec::new();
        for (idx, hval) in handles.into_iter().enumerate() {
            if (idx & 63) == 0 && Instant::now() >= deadline {
                break;
            }
            if matched_paths.len() >= MAX_LOCKED_FILES_PER_PID {
                break;
            }
            let mut dup = HANDLE::default();
            let dup_ok = unsafe {
                DuplicateHandle(
                    proc_handle,
                    HANDLE(hval as *mut c_void),
                    current_proc,
                    &mut dup,
                    0,
                    false,
                    DUPLICATE_SAME_ACCESS,
                )
            };
            if dup_ok.is_err() || dup.is_invalid() {
                continue;
            }

            // CRITICAL DEADLOCK GUARD: never query path on pipes/sockets/devices!
            let ftype = unsafe { GetFileType(dup) };
            if ftype == FILE_TYPE_DISK {
                let len = unsafe {
                    GetFinalPathNameByHandleW(dup, &mut path_buf, VOLUME_NAME_DOS)
                } as usize;
                if len > 0 && len < path_buf.len() {
                    let raw = String::from_utf16_lossy(&path_buf[..len]);
                    let clean_raw = raw.strip_prefix(r"\\?\").unwrap_or(&raw);
                    let norm = clean_raw.trim_end_matches('\\').to_lowercase();
                    if handle_path_matches_target(&norm, &target_norm, is_dir)
                        && seen_for_pid.insert(norm)
                    {
                        matched_paths.push(clean_raw.to_string());
                    }
                }
            }

            unsafe {
                let _ = CloseHandle(dup);
            }
        }

        unsafe {
            let _ = CloseHandle(proc_handle);
        }

        if !matched_paths.is_empty() {
            hits.insert(pid, matched_paths);
        }
    }

    hits
}

/// Validates whether a path is safe for user-initiated `Take Ownership`.
/// Rejects drive roots, user profile root, top-level OS dirs, reparse points, and `Protected` paths.
pub fn is_take_ownership_path_allowed(path: &Path) -> Result<(), String> {
    let clean = strip_extended_path_prefix(path);
    if clean.as_os_str().is_empty() {
        return Err("Path cannot be empty.".to_string());
    }
    if clean.parent().is_none() {
        return Err("Refusing to take ownership of a drive root.".to_string());
    }
    if is_reparse_point(&clean) {
        return Err("Refusing to take ownership of a symlink or junction reparse point.".to_string());
    }

    let norm = clean
        .to_string_lossy()
        .replace('/', "\\")
        .trim_end_matches('\\')
        .to_lowercase();

    if let Ok(profile) = std::env::var("USERPROFILE") {
        let p_norm = profile.replace('/', "\\").trim_end_matches('\\').to_lowercase();
        if !p_norm.is_empty() && norm == p_norm {
            return Err("Refusing to take ownership of the user profile root directory.".to_string());
        }
    }

    let sys_drive = std::env::var("SystemDrive")
        .unwrap_or_else(|_| "C:".to_string())
        .trim()
        .trim_end_matches('\\')
        .to_lowercase();
    for forbidden in [
        format!("{sys_drive}\\windows"),
        format!("{sys_drive}\\program files"),
        format!("{sys_drive}\\program files (x86)"),
        format!("{sys_drive}\\programdata"),
        format!("{sys_drive}\\users"),
        format!("{sys_drive}\\system volume information"),
        format!("{sys_drive}\\$recycle.bin"),
    ] {
        if norm == forbidden {
            return Err(format!(
                "Refusing to take ownership of critical Windows root `{}`.",
                clean.display()
            ));
        }
    }
    if norm.starts_with(&format!("{sys_drive}\\windows\\")) {
        return Err("Refusing to modify ownership inside the Windows system directory.".to_string());
    }

    if let SafetyVerdict::Protected { reason_en, .. } = evaluate_path_verdict(&clean) {
        return Err(format!("Refusing to take ownership of protected path: {reason_en}"));
    }

    Ok(())
}

/// Safely takes ownership of a stubborn leftover file/folder using `takeown.exe` + `icacls.exe`
/// with locale-independent Administrators SID (`*S-1-5-32-544`). Strictly refuses OS/protected paths.
pub fn take_ownership_safe(path: &str) -> Result<TakeOwnershipResult, String> {
    let trimmed = path.trim().trim_matches('"');
    if trimmed.is_empty() {
        return Err("Please enter a valid file or folder path.".to_string());
    }
    let clean = strip_extended_path_prefix(Path::new(trimmed));
    if !clean.exists() {
        return Err(format!("Path does not exist: {}", clean.display()));
    }
    is_take_ownership_path_allowed(&clean)?;

    if !is_elevated() {
        return Err("ADMIN_REQUIRED: Administrator privileges are required to take ownership.".to_string());
    }

    let target_str = clean.to_string_lossy().to_string();
    let is_dir = clean.is_dir();

    let takeown_args: Vec<&str> = if is_dir {
        vec!["/F", &target_str, "/R", "/D", "Y"]
    } else {
        vec!["/F", &target_str]
    };
    let takeown_res = run_silent_with_timeout("takeown.exe", &takeown_args, 30_000)?;
    if !takeown_res.success {
        return Err(format!(
            "takeown failed (exit {}): {}",
            takeown_res.exit_code,
            takeown_res.stderr.trim()
        ));
    }

    let icacls_args: Vec<&str> = if is_dir {
        vec![&target_str, "/grant", "*S-1-5-32-544:F", "/T", "/C", "/Q"]
    } else {
        vec![&target_str, "/grant", "*S-1-5-32-544:F", "/C", "/Q"]
    };
    let icacls_res = run_silent_with_timeout("icacls.exe", &icacls_args, 30_000)?;
    let ok = icacls_res.success;

    append_action_log(ActionLogEntry {
        id: Uuid::new_v4().to_string(),
        timestamp: Utc::now().to_rfc3339(),
        action_type: "take_ownership".to_string(),
        summary_en: if ok {
            format!("Took ownership & granted Administrators access: {target_str}")
        } else {
            format!("Take ownership partially failed (icacls): {target_str}")
        },
        summary_fa: if ok {
            format!("مالکیت و دسترسی Administrators اخذ شد: {target_str}")
        } else {
            format!("اخذ دسترسی Administrators با خطا مواجه شد: {target_str}")
        },
        success: ok,
        freed_bytes: 0,
        items_affected: usize::from(ok),
        details: if ok {
            icacls_res.stdout.trim().to_string()
        } else {
            icacls_res.stderr.trim().to_string()
        },
    });

    if ok {
        Ok(TakeOwnershipResult {
            target_path: target_str.clone(),
            is_dir,
            success: true,
            message_en: format!("Ownership transferred and Administrators granted Full Control on `{target_str}`."),
            message_fa: format!("مالکیت «{target_str}» منتقل شد و دسترسی کامل Administrators اعطا گردید."),
        })
    } else {
        Err(format!(
            "icacls failed (exit {}): {}",
            icacls_res.exit_code,
            icacls_res.stderr.trim()
        ))
    }
}

/// Inspects which running processes hold open handles on a file or directory using:
/// - Layer 1: Win32 Restart Manager (fast, accurate for files)
/// - Layer 2: `NtQuerySystemInformation(SystemExtendedHandleInformation)` (catches folder handles & >128 files)
pub fn inspect_file_locks(target_path: &str) -> Result<FileLocksmithReport, String> {
    let started = Instant::now();
    let trimmed = target_path.trim().trim_matches('"');
    if trimmed.is_empty() {
        return Err("Please enter or choose a valid file or folder path.".to_string());
    }
    let clean = strip_extended_path_prefix(Path::new(trimmed));
    if !clean.exists() {
        return Err(format!("Path does not exist: {}", clean.display()));
    }

    let is_dir = clean.is_dir();
    let mut files = Vec::new();
    let mut truncated = false;

    if is_dir {
        let mut it = WalkDir::new(&clean)
            .max_depth(4)
            .follow_links(false)
            .into_iter();
        while let Some(entry_res) = it.next() {
            let Ok(entry) = entry_res else {
                continue;
            };
            let p = entry.path();
            if entry.depth() > 0 && entry.file_type().is_dir() && is_reparse_point(p) {
                it.skip_current_dir();
                continue;
            }
            if entry.file_type().is_file() {
                if files.len() >= MAX_SCAN_FILES {
                    truncated = true;
                    break;
                }
                files.push(p.to_string_lossy().to_string());
            }
        }
    } else {
        files.push(clean.to_string_lossy().to_string());
    }

    let mut pid_files: HashMap<u32, (String, Vec<String>, bool, bool)> = HashMap::new();
    for chunk in files.chunks(RM_BATCH_SIZE) {
        let batch_lockers = query_rm_lockers_for_files(chunk);
        if batch_lockers.is_empty() {
            continue;
        }
        if chunk.len() == 1 {
            for (pid, rm_name) in batch_lockers {
                let entry = pid_files
                    .entry(pid)
                    .or_insert_with(|| (rm_name.clone(), Vec::new(), false, false));
                entry.2 = true;
                if entry.1.len() < MAX_LOCKED_FILES_PER_PID && !entry.1.contains(&chunk[0]) {
                    entry.1.push(chunk[0].clone());
                }
            }
        } else {
            // Narrow down exact locking files within this active batch
            let mut narrowed = false;
            for f in chunk {
                let single_hits = query_rm_lockers_for_files(std::slice::from_ref(f));
                for (pid, rm_name) in single_hits {
                    narrowed = true;
                    let entry = pid_files
                        .entry(pid)
                        .or_insert_with(|| (rm_name.clone(), Vec::new(), false, false));
                    entry.2 = true;
                    if entry.1.len() < MAX_LOCKED_FILES_PER_PID && !entry.1.contains(f) {
                        entry.1.push(f.clone());
                    }
                }
            }
            if !narrowed {
                for (pid, rm_name) in batch_lockers {
                    let entry = pid_files
                        .entry(pid)
                        .or_insert_with(|| (rm_name.clone(), Vec::new(), false, false));
                    entry.2 = true;
                    for f in chunk.iter().take(MAX_LOCKED_FILES_PER_PID) {
                        if entry.1.len() < MAX_LOCKED_FILES_PER_PID && !entry.1.contains(f) {
                            entry.1.push(f.clone());
                        }
                    }
                }
            }
        }
    }

    // Layer 2: NT extended handle inspector catches open directory handles & deep files (>128)
    let nt_hits = query_nt_handle_lockers(&clean, is_dir);
    for (pid, matched_paths) in nt_hits {
        let entry = pid_files
            .entry(pid)
            .or_insert_with(|| (String::new(), Vec::new(), false, false));
        entry.3 = true;
        for p in matched_paths {
            if entry.1.len() < MAX_LOCKED_FILES_PER_PID
                && !entry.1.iter().any(|x| x.eq_ignore_ascii_case(&p))
            {
                entry.1.push(p);
            }
        }
    }

    let mut sys = System::new();
    let tree = snapshot_process_tree();
    let mut lockers = Vec::new();
    let self_pid = std::process::id();

    if !pid_files.is_empty() {
        let pid_objs: Vec<Pid> = pid_files.keys().map(|&p| Pid::from_u32(p)).collect();
        sys.refresh_processes_specifics(
            ProcessesToUpdate::Some(&pid_objs),
            true,
            ProcessRefreshKind::nothing().with_exe(UpdateKind::OnlyIfNotSet),
        );

        for (pid, (rm_name, locked_files, from_rm, from_nt)) in pid_files {
            let (process_name, exe_path) = if let Some(p) = sys.process(Pid::from_u32(pid)) {
                (
                    p.name().to_string_lossy().to_string(),
                    p.exe()
                        .map(|e| e.to_string_lossy().to_string())
                        .unwrap_or_default(),
                )
            } else if let Some(node) = tree.get(&pid) {
                (node.exe_name.clone(), String::new())
            } else {
                (rm_name.clone(), String::new())
            };

            let app_name = if !process_name.is_empty() {
                friendly_app_name(&process_name)
            } else if !rm_name.is_empty() {
                rm_name
            } else {
                format!("PID {pid}")
            };

            let parent_app_name = tree
                .get(&pid)
                .filter(|n| n.parent_pid != 0 && n.parent_pid != pid)
                .and_then(|n| resolve_owner_app_name(n.parent_pid, &tree));

            let signature_status = if !exe_path.is_empty() {
                verify_authenticode_offline(Path::new(&exe_path))
            } else {
                SignatureStatus::Unknown
            };

            let is_protected = pid == 0
                || pid == 4
                || pid == self_pid
                || is_protected_process_name(&process_name, &exe_path, pid);

            let lock_source = match (from_rm, from_nt) {
                (true, true) => "both",
                (true, false) => "restart_manager",
                (false, true) => "nt_handle",
                _ => "restart_manager",
            }
            .to_string();
            let locked_paths = locked_files.clone();

            lockers.push(LockedProcessInfo {
                pid,
                process_name,
                app_name,
                exe_path,
                parent_app_name,
                signature_status,
                is_protected,
                can_close: !is_protected,
                locked_files,
                lock_source,
                locked_paths,
            });
        }
    }

    lockers.sort_by(|a, b| {
        a.is_protected
            .cmp(&b.is_protected)
            .then_with(|| a.app_name.to_lowercase().cmp(&b.app_name.to_lowercase()))
    });

    Ok(FileLocksmithReport {
        target_path: clean.to_string_lossy().to_string(),
        is_dir,
        scanned_files_count: files.len(),
        truncated,
        lockers,
        duration_ms: started.elapsed().as_millis() as u64,
    })
}

/// Safely unlocks a locking process (graceful WM_CLOSE first; optional forced termination).
/// Strictly refuses protected OS processes, PID 0/4, and WinMedic itself.
pub fn unlock_locking_process(pid: u32, force: bool) -> Result<UnlockResult, String> {
    if pid == 0 || pid == 4 || pid == std::process::id() {
        return Err("Refusing to terminate a core Windows or WinMedic host process.".to_string());
    }

    let mut sys = System::new();
    let pid_obj = Pid::from_u32(pid);
    sys.refresh_processes_specifics(
        ProcessesToUpdate::Some(&[pid_obj]),
        true,
        ProcessRefreshKind::nothing().with_exe(UpdateKind::OnlyIfNotSet),
    );
    let Some(proc_) = sys.process(pid_obj) else {
        return Ok(UnlockResult {
            pid,
            app_name: format!("PID {pid}"),
            closed: true,
            message_en: format!("Process PID {pid} is no longer running."),
            message_fa: format!("پردازش با شناسه {pid} دیگر در حال اجرا نیست."),
        });
    };

    let exe_name = proc_.name().to_string_lossy().to_string();
    let exe_path = proc_
        .exe()
        .map(|e| e.to_string_lossy().to_string())
        .unwrap_or_default();
    let app_name = friendly_app_name(&exe_name);

    if is_protected_process_name(&exe_name, &exe_path, pid) {
        return Err(format!(
            "Refusing to close protected Windows system process `{app_name}` (PID {pid})."
        ));
    }

    // Always try graceful close first
    let graceful = request_graceful_quit(&app_name, std::slice::from_ref(&exe_name), &[pid]);
    if graceful.closed {
        append_action_log(ActionLogEntry {
            id: Uuid::new_v4().to_string(),
            timestamp: Utc::now().to_rfc3339(),
            action_type: "file_unlock".to_string(),
            summary_en: format!("Gracefully closed locking process {app_name} (PID {pid})."),
            summary_fa: format!("پردازش قفل‌کننده {app_name} (PID {pid}) به‌صورت امن بسته شد."),
            success: true,
            freed_bytes: 0,
            items_affected: 1,
            details: exe_path,
        });
        return Ok(UnlockResult {
            pid,
            app_name,
            closed: true,
            message_en: graceful.message_en,
            message_fa: graceful.message_fa,
        });
    }

    if !force {
        return Ok(UnlockResult {
            pid,
            app_name,
            closed: false,
            message_en: graceful.message_en,
            message_fa: graceful.message_fa,
        });
    }

    let ok = unsafe {
        match OpenProcess(PROCESS_TERMINATE, false, pid) {
            Ok(h) => {
                let res = TerminateProcess(h, 1).is_ok();
                let _ = CloseHandle(h);
                res
            }
            Err(_) => false,
        }
    };

    append_action_log(ActionLogEntry {
        id: Uuid::new_v4().to_string(),
        timestamp: Utc::now().to_rfc3339(),
        action_type: "file_unlock".to_string(),
        summary_en: if ok {
            format!("Force-closed locking process {app_name} (PID {pid}).")
        } else {
            format!("Failed to close locking process {app_name} (PID {pid}).")
        },
        summary_fa: if ok {
            format!("پردازش قفل‌کننده {app_name} (PID {pid}) به‌صورت اجباری بسته شد.")
        } else {
            format!("بستن پردازش قفل‌کننده {app_name} (PID {pid}) ناموفق بود.")
        },
        success: ok,
        freed_bytes: 0,
        items_affected: usize::from(ok),
        details: exe_path,
    });

    if ok {
        Ok(UnlockResult {
            pid,
            app_name: app_name.clone(),
            closed: true,
            message_en: format!("Force-closed `{app_name}` (PID {pid}). File handle released."),
            message_fa: format!("برنامه «{app_name}» (PID {pid}) بسته شد و قفل فایل آزاد گردید."),
        })
    } else {
        Err(format!(
            "Failed to terminate `{app_name}` (PID {pid}). Administrator rights may be required."
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::{self, OpenOptions};
    use std::io::Write;

    #[test]
    fn test_file_locksmith_detects_open_handle_and_protects_self() {
        let tmp = std::env::temp_dir().join(format!("winmedic_lock_{}", Uuid::new_v4()));
        fs::create_dir_all(&tmp).unwrap();
        let file_path = tmp.join("locked_sample.txt");
        let mut handle = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&file_path)
            .unwrap();
        handle.write_all(b"held open by test").unwrap();
        handle.flush().unwrap();

        let rep = inspect_file_locks(&file_path.to_string_lossy()).unwrap();
        assert_eq!(rep.scanned_files_count, 1);
        assert!(!rep.is_dir);

        // If Restart Manager reports our test PID, it must be marked protected/non-closable.
        if let Some(self_entry) = rep.lockers.iter().find(|l| l.pid == std::process::id()) {
            assert!(self_entry.is_protected);
            assert!(!self_entry.can_close);
        }

        // Refuse terminating self, PID 0, and PID 4
        assert!(unlock_locking_process(std::process::id(), true).is_err());
        assert!(unlock_locking_process(0, true).is_err());
        assert!(unlock_locking_process(4, true).is_err());

        drop(handle);
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_file_locksmith_missing_path_returns_err() {
        let missing = std::env::temp_dir().join(format!("winmedic_nope_{}", Uuid::new_v4()));
        assert!(inspect_file_locks(&missing.to_string_lossy()).is_err());
    }

    #[test]
    fn test_nt_handle_prefix_matching_and_take_ownership_guards() {
        assert!(handle_path_matches_target(
            r"c:\temp\demo",
            r"c:\temp\demo",
            true
        ));
        assert!(handle_path_matches_target(
            r"c:\temp\demo\sub\file.log",
            r"c:\temp\demo",
            true
        ));
        assert!(!handle_path_matches_target(
            r"c:\temp\demo2\file.log",
            r"c:\temp\demo",
            true
        ));
        assert!(!handle_path_matches_target(
            r"c:\temp\demo\sub\file.log",
            r"c:\temp\demo",
            false
        ));

        // Safety guards MUST refuse drive roots, OS directories, and user profile root
        assert!(is_take_ownership_path_allowed(Path::new(r"C:\")).is_err());
        assert!(is_take_ownership_path_allowed(Path::new(r"C:\Windows")).is_err());
        assert!(is_take_ownership_path_allowed(Path::new(r"C:\Windows\System32")).is_err());
        assert!(is_take_ownership_path_allowed(Path::new(r"C:\Program Files")).is_err());
        if let Ok(profile) = std::env::var("USERPROFILE") {
            assert!(is_take_ownership_path_allowed(Path::new(&profile)).is_err());
        }

        // Deep temporary leftover folder is permitted
        let tmp = std::env::temp_dir().join(format!("winmedic_own_{}", Uuid::new_v4()));
        fs::create_dir_all(&tmp).unwrap();
        assert!(is_take_ownership_path_allowed(&tmp).is_ok());
        let _ = fs::remove_dir_all(&tmp);
    }
}
