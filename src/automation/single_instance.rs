use std::ffi::OsStr;
use std::fs::OpenOptions;
use std::io::Write;
use std::os::windows::ffi::OsStrExt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tokio::sync::mpsc::UnboundedSender;
use windows::core::PCWSTR;
use windows::Win32::Foundation::{CloseHandle, GetLastError, ERROR_ALREADY_EXISTS, HANDLE};
use windows::Win32::Storage::FileSystem::{ReadFile, PIPE_ACCESS_INBOUND};
use windows::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, PIPE_READMODE_BYTE, PIPE_TYPE_BYTE,
    PIPE_WAIT,
};
use windows::Win32::System::Threading::CreateMutexW;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InstanceCommand {
    Focus,
    Inspect(String),
}

pub struct SingleInstanceGuard {
    mutex: HANDLE,
    pipe_name: String,
    pub is_primary: bool,
    stop_flag: Arc<AtomicBool>,
}

unsafe impl Send for SingleInstanceGuard {}
unsafe impl Sync for SingleInstanceGuard {}

fn to_wide(s: &str) -> Vec<u16> {
    OsStr::new(s)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

pub fn build_instance_key(elevated: bool, demo: bool) -> String {
    let user: String = std::env::var("USERNAME")
        .unwrap_or_else(|_| "user".to_string())
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
        .collect();
    format!(
        "WinMedic.{}.{}{}",
        if user.is_empty() { "user" } else { &user },
        if elevated { "admin" } else { "std" },
        if demo { ".demo" } else { "" }
    )
}

impl SingleInstanceGuard {
    pub fn acquire(elevated: bool, demo: bool) -> Self {
        Self::acquire_named(&build_instance_key(elevated, demo))
    }

    pub fn acquire_named(key: &str) -> Self {
        let mutex_name = format!(r"Local\{key}");
        let pipe_name = format!(r"\\.\pipe\{key}");
        let wide = to_wide(&mutex_name);
        let handle = unsafe { CreateMutexW(None, true, PCWSTR(wide.as_ptr())) }.unwrap_or_default();
        let already = unsafe { GetLastError() } == ERROR_ALREADY_EXISTS;
        Self {
            mutex: handle,
            pipe_name,
            is_primary: !already && !handle.is_invalid(),
            stop_flag: Arc::new(AtomicBool::new(false)),
        }
    }

    /// Sends a short command (`focus` or `inspect:<path>`) to the already-running primary instance.
    pub fn notify_primary(&self, cmd: &InstanceCommand) -> bool {
        let payload = match cmd {
            InstanceCommand::Focus => "focus\n".to_string(),
            InstanceCommand::Inspect(p) => format!("inspect:{}\n", p.replace(['\r', '\n'], "")),
        };
        if let Ok(mut f) = OpenOptions::new().write(true).open(&self.pipe_name) {
            let _ = f.write_all(payload.as_bytes());
            let _ = f.flush();
            return true;
        }
        false
    }

    /// Spawns a background named-pipe listener on the primary instance to bring the window to front.
    pub fn start_listener(&self, tx: UnboundedSender<InstanceCommand>) {
        if !self.is_primary {
            return;
        }
        let pipe_name = self.pipe_name.clone();
        let stop = self.stop_flag.clone();
        let _ = std::thread::Builder::new()
            .name("winmedic-single-instance".to_string())
            .spawn(move || {
                let wide = to_wide(&pipe_name);
                while !stop.load(Ordering::Relaxed) {
                    let pipe = unsafe {
                        CreateNamedPipeW(
                            PCWSTR(wide.as_ptr()),
                            PIPE_ACCESS_INBOUND,
                            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                            1,
                            0,
                            1024,
                            0,
                            None,
                        )
                    };
                    if pipe.is_invalid() {
                        std::thread::sleep(std::time::Duration::from_millis(500));
                        continue;
                    }
                    let connected = unsafe { ConnectNamedPipe(pipe, None) }.is_ok();
                    if connected && !stop.load(Ordering::Relaxed) {
                        let mut buf = [0u8; 1024];
                        let mut read_len = 0u32;
                        if unsafe { ReadFile(pipe, Some(&mut buf), Some(&mut read_len), None) }.is_ok()
                            && read_len > 0
                        {
                            let line = String::from_utf8_lossy(&buf[..read_len as usize])
                                .trim()
                                .to_string();
                            if let Some(p) = line.strip_prefix("inspect:") {
                                let t = p.trim();
                                if !t.is_empty() {
                                    let _ = tx.send(InstanceCommand::Inspect(t.to_string()));
                                }
                            } else if line == "focus" {
                                let _ = tx.send(InstanceCommand::Focus);
                            }
                        }
                    }
                    unsafe {
                        let _ = DisconnectNamedPipe(pipe);
                        let _ = CloseHandle(pipe);
                    }
                }
            });
    }
}

impl Drop for SingleInstanceGuard {
    fn drop(&mut self) {
        self.stop_flag.store(true, Ordering::Relaxed);
        if !self.mutex.is_invalid() {
            unsafe {
                let _ = CloseHandle(self.mutex);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    #[test]
    fn test_single_instance_mutex_prevents_duplicate_primary() {
        let key = format!("WinMedic.Test.{}", Uuid::new_v4());
        let first = SingleInstanceGuard::acquire_named(&key);
        assert!(first.is_primary);
        let second = SingleInstanceGuard::acquire_named(&key);
        assert!(!second.is_primary);
        drop(second);
        drop(first);
    }
}
