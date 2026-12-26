use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};
use windows::Win32::Foundation::{BOOL, CloseHandle, HWND, LPARAM, WPARAM};
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS,
};
use windows::Win32::UI::WindowsAndMessaging::{
    EnumWindows, GetWindowThreadProcessId, IsWindowVisible, PostMessageW, WM_CLOSE,
};

#[derive(Debug, Clone)]
pub struct ProcNode {
    pub pid: u32,
    pub parent_pid: u32,
    pub exe_name: String,
}

/// Captures a snapshot of active Windows processes with parent PID links via Win32 ToolHelp32.
pub fn snapshot_process_tree() -> HashMap<u32, ProcNode> {
    let mut map = HashMap::new();
    unsafe {
        let Ok(snap) = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) else {
            return map;
        };
        let mut entry = PROCESSENTRY32W {
            dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };
        if Process32FirstW(snap, &mut entry).is_ok() {
            loop {
                let nul = entry
                    .szExeFile
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(entry.szExeFile.len());
                let name = String::from_utf16_lossy(&entry.szExeFile[..nul]);
                map.insert(
                    entry.th32ProcessID,
                    ProcNode {
                        pid: entry.th32ProcessID,
                        parent_pid: entry.th32ParentProcessID,
                        exe_name: name,
                    },
                );
                if Process32NextW(snap, &mut entry).is_err() {
                    break;
                }
            }
        }
        let _ = CloseHandle(snap);
    }
    map
}

/// Walks up the process tree from a locking PID to find a recognizable desktop host app
/// (e.g., `node.exe` spawned by `Code.exe` -> `"VS Code"`).
pub fn resolve_owner_app_name(pid: u32, tree: &HashMap<u32, ProcNode>) -> Option<String> {
    let mut cur = pid;
    let mut visited = HashSet::new();
    let mut first_name: Option<String> = None;
    for _ in 0..8 {
        if !visited.insert(cur) {
            break;
        }
        let Some(node) = tree.get(&cur) else {
            break;
        };
        let low = node.exe_name.to_lowercase();
        if first_name.is_none() {
            first_name = Some(friendly_app_name(&node.exe_name));
        }
        if let Some(known) = known_desktop_owner(&low) {
            return Some(known.to_string());
        }
        if node.parent_pid == 0 || node.parent_pid == cur {
            break;
        }
        cur = node.parent_pid;
    }
    first_name
}

fn known_desktop_owner(exe_lower: &str) -> Option<&'static str> {
    match exe_lower {
        "code.exe" => Some("VS Code"),
        "cursor.exe" => Some("Cursor"),
        "windsurf.exe" => Some("Windsurf"),
        "chrome.exe" => Some("Google Chrome"),
        "msedge.exe" => Some("Microsoft Edge"),
        "brave.exe" => Some("Brave"),
        "firefox.exe" => Some("Firefox"),
        "vivaldi.exe" => Some("Vivaldi"),
        "opera.exe" => Some("Opera"),
        "arc.exe" => Some("Arc"),
        "zen.exe" => Some("Zen"),
        "telegram.exe" => Some("Telegram"),
        "discord.exe" => Some("Discord"),
        "spotify.exe" => Some("Spotify"),
        "slack.exe" => Some("Slack"),
        "ms-teams.exe" | "teams.exe" => Some("Microsoft Teams"),
        "steam.exe" => Some("Steam"),
        "devenv.exe" => Some("Visual Studio"),
        "idea64.exe" => Some("IntelliJ IDEA"),
        "pycharm64.exe" => Some("PyCharm"),
        "webstorm64.exe" => Some("WebStorm"),
        "rider64.exe" => Some("JetBrains Rider"),
        "rustrover64.exe" => Some("RustRover"),
        "photoshop.exe" => Some("Adobe Photoshop"),
        "afterfx.exe" => Some("Adobe After Effects"),
        "adobe premiere pro.exe" => Some("Adobe Premiere Pro"),
        "ollama.exe" | "ollama app.exe" => Some("Ollama"),
        "lm studio.exe" => Some("LM Studio"),
        "docker desktop.exe" => Some("Docker Desktop"),
        _ => None,
    }
}

pub fn friendly_app_name(exe_name: &str) -> String {
    let low = exe_name.to_lowercase();
    if let Some(k) = known_desktop_owner(&low) {
        return k.to_string();
    }
    exe_name
        .strip_suffix(".exe")
        .or_else(|| exe_name.strip_suffix(".EXE"))
        .unwrap_or(exe_name)
        .to_string()
}

/// Finds running PIDs matching any of the given executable names (case-insensitive).
/// Uses Win32 ToolHelp32 (`snapshot_process_tree`) instead of full `sysinfo::System` refresh.
pub fn find_running_pids(process_names: &[String]) -> Vec<u32> {
    if process_names.is_empty() {
        return Vec::new();
    }
    let targets: HashSet<String> = process_names
        .iter()
        .map(|s| s.trim().to_lowercase())
        .filter(|s| !s.is_empty())
        .collect();
    if targets.is_empty() {
        return Vec::new();
    }

    let tree = snapshot_process_tree();
    let mut pids: Vec<u32> = tree
        .values()
        .filter(|node| targets.contains(&node.exe_name.to_lowercase()))
        .map(|node| node.pid)
        .collect();
    pids.sort_unstable();
    pids.dedup();
    pids
}

struct EnumCloseCtx {
    target_pids: HashSet<u32>,
    sent_count: usize,
}

unsafe extern "system" fn enum_window_send_close(hwnd: HWND, lparam: LPARAM) -> BOOL {
    let ctx = &mut *(lparam.0 as *mut EnumCloseCtx);
    let mut pid: u32 = 0;
    GetWindowThreadProcessId(hwnd, Some(&mut pid));
    if pid != 0
        && ctx.target_pids.contains(&pid)
        && IsWindowVisible(hwnd).as_bool()
        && PostMessageW(hwnd, WM_CLOSE, WPARAM(0), LPARAM(0)).is_ok()
    {
        ctx.sent_count += 1;
    }
    BOOL(1)
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct GracefulQuitResult {
    pub app_name: String,
    pub closed: bool,
    pub remaining_pids: Vec<u32>,
    pub message_en: String,
    pub message_fa: String,
}

/// Politely asks an application to close via `WM_CLOSE` (NEVER force-kills with `TerminateProcess`).
/// Waits up to 4 seconds for processes to exit gracefully.
pub fn request_graceful_quit(
    app_name: &str,
    process_names: &[String],
    explicit_pids: &[u32],
) -> GracefulQuitResult {
    let mut targets: HashSet<u32> = explicit_pids.iter().copied().collect();
    for p in find_running_pids(process_names) {
        targets.insert(p);
    }
    // Never send WM_CLOSE to WinMedic itself
    let self_pid = std::process::id();
    targets.remove(&self_pid);

    if targets.is_empty() {
        return GracefulQuitResult {
            app_name: app_name.to_string(),
            closed: true,
            remaining_pids: vec![],
            message_en: format!("{app_name} is already closed."),
            message_fa: format!("برنامه {app_name} هم‌اکنون بسته است."),
        };
    }

    let mut ctx = EnumCloseCtx {
        target_pids: targets.clone(),
        sent_count: 0,
    };

    unsafe {
        let _ = EnumWindows(
            Some(enum_window_send_close),
            LPARAM(&mut ctx as *mut EnumCloseCtx as isize),
        );
    }

    // If no visible window received WM_CLOSE, do NOT waste 4 seconds polling — return immediately.
    let compute_remaining = || -> Vec<u32> {
        let tree = snapshot_process_tree();
        let name_targets: HashSet<String> = process_names
            .iter()
            .map(|s| s.trim().to_lowercase())
            .filter(|s| !s.is_empty())
            .collect();
        let mut rem: Vec<u32> = tree
            .values()
            .filter(|n| {
                n.pid != self_pid
                    && (targets.contains(&n.pid)
                        || (!name_targets.is_empty()
                            && name_targets.contains(&n.exe_name.to_lowercase())))
            })
            .map(|n| n.pid)
            .collect();
        rem.sort_unstable();
        rem.dedup();
        rem
    };

    if ctx.sent_count == 0 {
        let remaining = compute_remaining();
        if remaining.is_empty() {
            return GracefulQuitResult {
                app_name: app_name.to_string(),
                closed: true,
                remaining_pids: vec![],
                message_en: format!("{app_name} closed gracefully."),
                message_fa: format!("برنامه {app_name} به‌طور محترمانه بسته شد."),
            };
        }
        return GracefulQuitResult {
            app_name: app_name.to_string(),
            closed: false,
            remaining_pids: remaining,
            message_en: format!(
                "{app_name} is running in the background or tray without a visible window. Please quit it from its tray icon before cleaning."
            ),
            message_fa: format!(
                "برنامه {app_name} در پس‌زمینه یا System Tray بدون پنجره فعال در حال اجراست. لطفاً پیش از پاکسازی آن را از سینی سیستم ببندید."
            ),
        };
    }

    // Poll up to 4 seconds for processes to finish exiting gracefully (tracking both names & explicit PIDs)
    let deadline = Instant::now() + Duration::from_secs(4);
    let mut remaining: Vec<u32>;
    loop {
        remaining = compute_remaining();
        if remaining.is_empty() || Instant::now() >= deadline {
            break;
        }
        std::thread::sleep(Duration::from_millis(200));
    }

    if remaining.is_empty() {
        GracefulQuitResult {
            app_name: app_name.to_string(),
            closed: true,
            remaining_pids: vec![],
            message_en: format!("{app_name} closed gracefully."),
            message_fa: format!("برنامه {app_name} به‌طور محترمانه بسته شد."),
        }
    } else if ctx.sent_count == 0 {
        GracefulQuitResult {
            app_name: app_name.to_string(),
            closed: false,
            remaining_pids: remaining,
            message_en: format!(
                "{app_name} is running in the background or tray without a visible window. Please quit it from its tray icon before cleaning."
            ),
            message_fa: format!(
                "برنامه {app_name} در پس‌زمینه یا System Tray بدون پنجره فعال در حال اجراست. لطفاً پیش از پاکسازی آن را از سینی سیستم ببندید."
            ),
        }
    } else {
        GracefulQuitResult {
            app_name: app_name.to_string(),
            closed: false,
            remaining_pids: remaining,
            message_en: format!(
                "Asked {app_name} to close, but it is still running (it may be prompting to save work). Please finish closing it first."
            ),
            message_fa: format!(
                "درخواست بستن به {app_name} ارسال شد اما هنوز باز است (ممکن است منتظر ذخیره فایل باشد). لطفاً ابتدا بستن آن را کامل کنید."
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_process_tree_snapshot_and_owner_resolution() {
        let tree = snapshot_process_tree();
        assert!(!tree.is_empty());
        let my_pid = std::process::id();
        assert!(tree.contains_key(&my_pid));
        assert!(resolve_owner_app_name(my_pid, &tree).is_some());
    }

    #[test]
    fn test_friendly_app_name_mapping() {
        assert_eq!(friendly_app_name("chrome.exe"), "Google Chrome");
        assert_eq!(friendly_app_name("Code.exe"), "VS Code");
        assert_eq!(friendly_app_name("custom_tool.exe"), "custom_tool");
    }
}
