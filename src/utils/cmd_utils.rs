use crate::utils::debug_log::DebugHub;
use std::io::Read;
use std::os::windows::io::AsRawHandle;
use std::os::windows::process::CommandExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};
use windows::Win32::Foundation::{CloseHandle, HANDLE};
use windows::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation,
    SetInformationJobObject, TerminateJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
    JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
};

pub const CREATE_NO_WINDOW: u32 = 0x08000000;

struct JobObjectGuard(HANDLE);

impl JobObjectGuard {
    fn attach_to_child(child: &std::process::Child) -> Option<Self> {
        unsafe {
            let job = CreateJobObjectW(None, None).ok()?;
            let mut info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
            info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            let ok = SetInformationJobObject(
                job,
                JobObjectExtendedLimitInformation,
                (&info as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
                std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            );
            if ok.is_err() {
                let _ = CloseHandle(job);
                return None;
            }
            let proc_handle = HANDLE(child.as_raw_handle());
            if AssignProcessToJobObject(job, proc_handle).is_err() {
                let _ = CloseHandle(job);
                return None;
            }
            Some(Self(job))
        }
    }

    fn terminate_all(&self) {
        unsafe {
            let _ = TerminateJobObject(self.0, 1);
        }
    }
}

impl Drop for JobObjectGuard {
    fn drop(&mut self) {
        unsafe {
            let _ = CloseHandle(self.0);
        }
    }
}

#[derive(Debug, Clone)]
pub struct CmdResult {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
    pub success: bool,
}

/// Runs a Windows command silently (no console flash) and captures stdout + stderr.
pub fn run_silent(program: &str, args: &[&str]) -> Result<CmdResult, String> {
    let start = Instant::now();
    let output = match Command::new(program)
        .args(args)
        .creation_flags(CREATE_NO_WINDOW)
        .output()
    {
        Ok(o) => o,
        Err(e) => {
            let err_msg = format!("Failed to spawn {program}: {e}");
            DebugHub::global().record_command(
                program,
                args,
                start.elapsed().as_millis() as u64,
                -1,
                false,
                "",
                &err_msg,
            );
            return Err(err_msg);
        }
    };

    let stdout = decode_windows_output(&output.stdout);
    let stderr = decode_windows_output(&output.stderr);
    let exit_code = output.status.code().unwrap_or(-1);
    let success = output.status.success();

    DebugHub::global().record_command(
        program,
        args,
        start.elapsed().as_millis() as u64,
        exit_code,
        success,
        &stdout,
        &stderr,
    );

    Ok(CmdResult {
        exit_code,
        stdout,
        stderr,
        success,
    })
}

/// Runs a Windows command silently with a strict wall-clock timeout in milliseconds.
/// Assigns the child to a Win32 Job Object (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`) so timeout
/// kills both the child and any grandchildren and never deadlocks pipe reader threads.
pub fn run_silent_with_timeout(
    program: &str,
    args: &[&str],
    timeout_ms: u64,
) -> Result<CmdResult, String> {
    run_silent_with_timeout_in_dir(program, args, timeout_ms, None)
}

/// Runs a Windows command silently in an optional working directory with a strict timeout
/// and Win32 Job Object tree termination.
pub fn run_silent_with_timeout_in_dir(
    program: &str,
    args: &[&str],
    timeout_ms: u64,
    working_dir: Option<&Path>,
) -> Result<CmdResult, String> {
    let start = Instant::now();
    let mut cmd = Command::new(program);
    cmd.args(args)
        .creation_flags(CREATE_NO_WINDOW)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(dir) = working_dir {
        cmd.current_dir(dir);
    }

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            let err_msg = format!("Failed to spawn {program}: {e}");
            DebugHub::global().record_command(
                program,
                args,
                start.elapsed().as_millis() as u64,
                -1,
                false,
                "",
                &err_msg,
            );
            return Err(err_msg);
        }
    };

    let job_guard = JobObjectGuard::attach_to_child(&child);

    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();

    let out_handle = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut p) = stdout_pipe {
            let _ = p.read_to_end(&mut buf);
        }
        buf
    });

    let err_handle = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut p) = stderr_pipe {
            let _ = p.read_to_end(&mut buf);
        }
        buf
    });

    let deadline = start + Duration::from_millis(timeout_ms.max(1));
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break Ok(st),
            Ok(None) => {
                if Instant::now() >= deadline {
                    if let Some(ref job) = job_guard {
                        job.terminate_all();
                    }
                    let _ = child.kill();
                    let _ = child.wait();
                    break Err(format!(
                        "Command '{program}' timed out after {timeout_ms}ms"
                    ));
                }
                std::thread::sleep(Duration::from_millis(15));
            }
            Err(e) => {
                if let Some(ref job) = job_guard {
                    job.terminate_all();
                }
                let _ = child.kill();
                let _ = child.wait();
                break Err(format!("Failed while waiting on '{program}': {e}"));
            }
        }
    };
    drop(job_guard);

    let stdout_bytes = out_handle.join().unwrap_or_default();
    let stderr_bytes = err_handle.join().unwrap_or_default();
    let stdout = decode_windows_output(&stdout_bytes);
    let stderr = decode_windows_output(&stderr_bytes);

    match status {
        Ok(st) => {
            let exit_code = st.code().unwrap_or(-1);
            let success = st.success();
            DebugHub::global().record_command(
                program,
                args,
                start.elapsed().as_millis() as u64,
                exit_code,
                success,
                &stdout,
                &stderr,
            );
            Ok(CmdResult {
                exit_code,
                stdout,
                stderr,
                success,
            })
        }
        Err(timeout_err) => {
            let combined_err = if stderr.trim().is_empty() {
                timeout_err.clone()
            } else {
                format!("{timeout_err} | {}", stderr.trim())
            };
            DebugHub::global().record_command(
                program,
                args,
                start.elapsed().as_millis() as u64,
                -1,
                false,
                &stdout,
                &combined_err,
            );
            Err(timeout_err)
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StreamEncoding {
    Undecided,
    Utf16Le,
    Utf8,
}

/// Incremental byte-chunk decoder handling UTF-16LE BOM/null-byte detection,
/// odd-byte carryover across chunk boundaries, and `\r` + `\n` line splitting.
pub struct StreamingLineDecoder {
    encoding: StreamEncoding,
    pending_detect: Vec<u8>,
    carry_byte: Option<u8>,
    line_buf: String,
    full_text: String,
}

impl Default for StreamingLineDecoder {
    fn default() -> Self {
        Self::new()
    }
}

impl StreamingLineDecoder {
    pub fn new() -> Self {
        Self {
            encoding: StreamEncoding::Undecided,
            pending_detect: Vec::new(),
            carry_byte: None,
            line_buf: String::new(),
            full_text: String::new(),
        }
    }

    pub fn push_chunk(&mut self, chunk: &[u8]) -> Vec<String> {
        let mut lines = Vec::new();
        if chunk.is_empty() {
            return lines;
        }

        if self.encoding == StreamEncoding::Undecided {
            self.pending_detect.extend_from_slice(chunk);
            if self.pending_detect.len() < 6 && !self.pending_detect.starts_with(&[0xFF, 0xFE]) {
                return lines;
            }
            let buf = std::mem::take(&mut self.pending_detect);
            let mut slice = buf.as_slice();
            if slice.starts_with(&[0xFF, 0xFE]) {
                self.encoding = StreamEncoding::Utf16Le;
                slice = &slice[2..];
            } else if is_utf16le_heuristic(slice) {
                self.encoding = StreamEncoding::Utf16Le;
            } else {
                self.encoding = StreamEncoding::Utf8;
            }
            self.decode_slice(slice, &mut lines);
        } else {
            self.decode_slice(chunk, &mut lines);
        }

        lines
    }

    pub fn finish(mut self) -> (Vec<String>, String) {
        let mut lines = Vec::new();
        if self.encoding == StreamEncoding::Undecided && !self.pending_detect.is_empty() {
            let buf = std::mem::take(&mut self.pending_detect);
            let text = decode_windows_output(&buf);
            self.ingest_text(&text, &mut lines);
        }
        if !self.line_buf.trim().is_empty() {
            lines.push(self.line_buf.trim().to_string());
        }
        (lines, self.full_text)
    }

    fn decode_slice(&mut self, slice: &[u8], out_lines: &mut Vec<String>) {
        match self.encoding {
            StreamEncoding::Utf16Le => {
                let mut combined;
                let data = if let Some(prev) = self.carry_byte.take() {
                    combined = Vec::with_capacity(slice.len() + 1);
                    combined.push(prev);
                    combined.extend_from_slice(slice);
                    combined.as_slice()
                } else {
                    slice
                };

                let even_len = data.len() & !1;
                if even_len > 0 {
                    let u16s: Vec<u16> = data[..even_len]
                        .as_chunks::<2>()
                        .0
                        .iter()
                        .map(|c| u16::from_le_bytes(*c))
                        .collect();
                    let text = String::from_utf16_lossy(&u16s);
                    let cleaned = text.trim_start_matches('\u{feff}');
                    self.ingest_text(cleaned, out_lines);
                }
                if data.len() > even_len {
                    self.carry_byte = Some(data[even_len]);
                }
            }
            StreamEncoding::Utf8 | StreamEncoding::Undecided => {
                // Carry incomplete trailing UTF-8 sequence bytes if any
                let mut combined;
                let data = if let Some(prev) = self.carry_byte.take() {
                    combined = Vec::with_capacity(slice.len() + 1);
                    combined.push(prev);
                    combined.extend_from_slice(slice);
                    combined.as_slice()
                } else {
                    slice
                };
                let text = String::from_utf8_lossy(data);
                let cleaned = text.trim_start_matches('\u{feff}');
                self.ingest_text(cleaned, out_lines);
            }
        }
    }

    fn ingest_text(&mut self, text: &str, out_lines: &mut Vec<String>) {
        self.full_text.push_str(text);
        for ch in text.chars() {
            if ch == '\n' || ch == '\r' {
                let trimmed = self.line_buf.trim();
                if !trimmed.is_empty() {
                    out_lines.push(trimmed.to_string());
                }
                self.line_buf.clear();
            } else {
                self.line_buf.push(ch);
            }
        }
    }
}

/// Extracts a 0..=100 progress percentage from `SFC` / `DISM` output lines.
/// Matches e.g. `"Verification 45% complete."`, `"[========== 45.6%          ]"`, `"100.0%"`.
pub fn parse_tool_progress_percent(line: &str) -> Option<u8> {
    let bytes = line.as_bytes();
    for (idx, &b) in bytes.iter().enumerate() {
        if b == b'%' && idx > 0 {
            let mut start = idx;
            let mut seen_dot = false;
            while start > 0 {
                let prev = bytes[start - 1];
                if prev.is_ascii_digit() {
                    start -= 1;
                } else if prev == b'.' && !seen_dot {
                    seen_dot = true;
                    start -= 1;
                } else {
                    break;
                }
            }
            if start < idx {
                let num_str = &line[start..idx];
                if let Ok(val) = num_str.parse::<f32>() {
                    if (0.0..=100.0).contains(&val) {
                        return Some(val.round().clamp(0.0, 100.0) as u8);
                    }
                }
            }
        }
    }
    None
}

/// Runs a command with concurrent `stdout`/`stderr` streaming, UTF-16LE/UTF-8 decoding,
/// `\r`/`\n` line splitting, and live `SFC`/`DISM` percentage extraction.
pub fn run_command_streaming<F>(
    program: &str,
    args: &[&str],
    mut on_line: F,
) -> Result<CmdResult, String>
where
    F: FnMut(&str, Option<u8>),
{
    let start = Instant::now();
    let mut child = match Command::new(program)
        .args(args)
        .creation_flags(CREATE_NO_WINDOW)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
    {
        Ok(c) => c,
        Err(e) => {
            let err_msg = format!("Failed to spawn {program}: {e}");
            DebugHub::global().record_command(
                program,
                args,
                start.elapsed().as_millis() as u64,
                -1,
                false,
                "",
                &err_msg,
            );
            return Err(err_msg);
        }
    };

    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let (tx, rx) = mpsc::channel::<String>();
    let tx_err = tx.clone();

    let out_handle = std::thread::spawn(move || {
        let mut decoder = StreamingLineDecoder::new();
        if let Some(mut p) = stdout_pipe {
            let mut buf = [0u8; 1024];
            loop {
                match p.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        for line in decoder.push_chunk(&buf[..n]) {
                            let _ = tx.send(line);
                        }
                    }
                }
            }
        }
        let (tail_lines, full) = decoder.finish();
        for line in tail_lines {
            let _ = tx.send(line);
        }
        full
    });

    let err_handle = std::thread::spawn(move || {
        let mut decoder = StreamingLineDecoder::new();
        if let Some(mut p) = stderr_pipe {
            let mut buf = [0u8; 1024];
            loop {
                match p.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        for line in decoder.push_chunk(&buf[..n]) {
                            let _ = tx_err.send(line);
                        }
                    }
                }
            }
        }
        let (tail_lines, full) = decoder.finish();
        for line in tail_lines {
            let _ = tx_err.send(line);
        }
        full
    });

    for line in rx {
        let pct = parse_tool_progress_percent(&line);
        on_line(&line, pct);
    }

    let status = child
        .wait()
        .map_err(|e| format!("Failed waiting on {program}: {e}"))?;
    let stdout = out_handle.join().unwrap_or_default();
    let stderr = err_handle.join().unwrap_or_default();
    let exit_code = status.code().unwrap_or(-1);
    let success = status.success();

    DebugHub::global().record_command(
        program,
        args,
        start.elapsed().as_millis() as u64,
        exit_code,
        success,
        &stdout,
        &stderr,
    );

    Ok(CmdResult {
        exit_code,
        stdout,
        stderr,
        success,
    })
}

fn is_utf16le_heuristic(bytes: &[u8]) -> bool {
    if bytes.starts_with(&[0xFF, 0xFE]) {
        return true;
    }
    let sample_len = bytes.len().min(64);
    let zeros = bytes[..sample_len]
        .iter()
        .skip(1)
        .step_by(2)
        .filter(|&&b| b == 0)
        .count();
    sample_len >= 6 && zeros * 3 >= sample_len
}

/// Decodes either UTF-8 or UTF-16LE (some Windows tools like `sfc.exe` output UTF-16LE!).
pub fn decode_windows_output(bytes: &[u8]) -> String {
    if bytes.is_empty() {
        return String::new();
    }
    let slice = if bytes.starts_with(&[0xFF, 0xFE]) {
        &bytes[2..]
    } else {
        bytes
    };
    if bytes.starts_with(&[0xFF, 0xFE]) || is_utf16le_heuristic(slice) {
        let u16s: Vec<u16> = slice
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes(*c))
            .collect();
        return String::from_utf16_lossy(&u16s)
            .trim_start_matches('\u{feff}')
            .to_string();
    }
    String::from_utf8_lossy(bytes)
        .trim_start_matches('\u{feff}')
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_decode_utf8_and_utf16le() {
        assert_eq!(decode_windows_output(b"Hello Windows"), "Hello Windows");
        let utf16: Vec<u8> = "Windows Resource Protection"
            .encode_utf16()
            .flat_map(|u| u.to_le_bytes())
            .collect();
        assert_eq!(decode_windows_output(&utf16), "Windows Resource Protection");
    }

    #[test]
    fn test_streaming_decoder_utf16le_odd_byte_boundary_and_cr_split() {
        let text = "Beginning system scan.\r\nVerification 45% complete.\rVerification 100% complete.\r\n";
        let mut bytes = vec![0xFFu8, 0xFEu8]; // UTF-16LE BOM
        for u in text.encode_utf16() {
            bytes.extend_from_slice(&u.to_le_bytes());
        }

        let mut decoder = StreamingLineDecoder::new();
        let mut emitted = Vec::new();
        // Feed odd-sized chunks (e.g. 5 bytes at a time) to force odd-byte carryover across chunk boundaries
        for chunk in bytes.chunks(5) {
            emitted.extend(decoder.push_chunk(chunk));
        }
        let (tail, full) = decoder.finish();
        emitted.extend(tail);

        assert_eq!(
            emitted,
            vec![
                "Beginning system scan.",
                "Verification 45% complete.",
                "Verification 100% complete.",
            ]
        );
        assert!(full.contains("Verification 45% complete."));
    }

    #[test]
    fn test_parse_tool_progress_percent() {
        assert_eq!(
            parse_tool_progress_percent("Verification 45% complete."),
            Some(45)
        );
        assert_eq!(
            parse_tool_progress_percent("[========== 68.7%          ]"),
            Some(69)
        );
        assert_eq!(parse_tool_progress_percent("[====================100.0%==================]"), Some(100));
        assert_eq!(parse_tool_progress_percent("No percentage here"), None);
    }

    #[test]
    fn test_run_silent_with_timeout_fast_command() {
        let res = run_silent_with_timeout("cmd.exe", &["/C", "echo ok"], 3000).unwrap();
        assert!(res.success);
        assert!(res.stdout.trim().eq_ignore_ascii_case("ok"));
    }

    #[test]
    fn test_run_command_streaming_captures_lines() {
        let mut lines = Vec::new();
        let res = run_command_streaming(
            "cmd.exe",
            &["/C", "echo Verification 45% complete. & echo Verification 100% complete."],
            |line, pct| {
                lines.push((line.to_string(), pct));
            },
        )
        .unwrap();
        assert!(res.success);
        assert!(lines.iter().any(|(l, p)| l.contains("45%") && *p == Some(45)));
        assert!(lines.iter().any(|(l, p)| l.contains("100%") && *p == Some(100)));
    }
}
