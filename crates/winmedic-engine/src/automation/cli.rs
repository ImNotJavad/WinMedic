use crate::automation::scheduler::{execute_auto_clean_now, preview_auto_clean};
use crate::automation::settings::load_settings;
use crate::index::store::build_disk_index;
use crate::scanners::run_scan;
use crate::utils::elevation::{is_elevated, ElevatedOpResult, ALLOWED_ELEVATED_OPS};
use crate::utils::fs_utils::get_drive_space;
use serde_json::json;
use std::fs;
use std::io::Write;
use std::path::Path;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CliCommand {
    CheckSpace { threshold_gb: u64, as_json: bool },
    Index { drive: String, as_json: bool },
    AutoClean { dry_run: bool, as_json: bool },
    Scan { as_json: bool },
    WhoLocks { path: String, as_json: bool },
    Capabilities { as_json: bool },
    ElevatedOp {
        op: String,
        arg: Option<String>,
        out_path: String,
    },
    RenderPreview { out_dir: String },
    Version { as_json: bool },
    Help,
    Unknown { message: String },
}

/// Pipe-safe stdout writer: never panics on `BrokenPipe` / OS Error 232 under `windows_subsystem = "windows"`.
fn write_stdout_line(line: &str) {
    let mut out = std::io::stdout().lock();
    let _ = writeln!(out, "{line}");
    let _ = out.flush();
}

/// Pipe-safe stderr writer: never panics on closed/detached console handles.
fn write_stderr_line(line: &str) {
    let mut err = std::io::stderr().lock();
    let _ = writeln!(err, "{line}");
    let _ = err.flush();
}

fn print_usage_to(to_stderr: bool) {
    let ver = env!("CARGO_PKG_VERSION");
    let header = format!("WinMedic v{ver} CLI (100% Pure Rust)");
    let lines = [
        header.as_str(),
        "  --version | -V [--json]",
        "  --check-space [--threshold-gb 15] [--json]",
        "  --index [--drive C:\\] [--json]",
        "  --auto-clean [--dry-run] [--json]",
        "  --scan [--json]",
        "  --who-locks <path> [--json]",
        "  --capabilities [--json]",
        "  --render-preview <dir>",
        "  --demo             (GUI mode: synthetic demo data, never touches real files)",
        "  --minimized        (GUI mode: start minimized or hidden to tray)",
        "  --inspect <path>   (GUI mode: inspect path in Cleanup Inspector)",
    ];
    for l in lines {
        if to_stderr {
            write_stderr_line(l);
        } else {
            write_stdout_line(l);
        }
    }
}

/// Returns true when launched with `--demo` (synthetic showcase data; read-only).
pub fn parse_demo_flag(args: &[String]) -> bool {
    args.iter().skip(1).any(|a| a == "--demo")
}

/// Returns true when launched with `--minimized` (e.g. from Windows startup task).
pub fn parse_minimized_flag(args: &[String]) -> bool {
    args.iter().skip(1).any(|a| a == "--minimized")
}

fn is_gui_launch_args(args: &[String]) -> bool {
    let mut i = 1usize;
    while i < args.len() {
        match args[i].as_str() {
            "--demo" | "--minimized" => {
                i += 1;
            }
            "--inspect" => {
                let Some(next) = args.get(i + 1) else {
                    return false;
                };
                if next.trim().is_empty() || next.starts_with("--") {
                    return false;
                }
                i += 2;
            }
            _ => return false,
        }
    }
    true
}

/// Extracts an optional `--inspect <path>` argument passed by the Windows Explorer context menu.
pub fn parse_inspect_arg(args: &[String]) -> Option<String> {
    let mut i = 1;
    while i < args.len() {
        if args[i] == "--inspect" {
            if let Some(next) = args.get(i + 1) {
                let t = next.trim();
                if !t.is_empty() && !t.starts_with("--") {
                    return Some(t.to_string());
                }
            }
        }
        i += 1;
    }
    None
}

/// Parses WinMedic CLI flags (`--check-space`, `--index`, `--auto-clean`, `--dry-run`, `--scan`, `--json`).
/// Returns `None` when launched normally as a desktop GUI app (no args or `--inspect <path>`).
/// Returns `Some(CliCommand::Unknown { .. })` on unrecognized or malformed flags instead of silently opening GUI.
pub fn parse_cli_args(args: &[String]) -> Option<CliCommand> {
    if args.len() <= 1 {
        return None;
    }

    // Valid GUI-launch `--demo`, `--minimized`, or `--inspect <path>` invocations
    if is_gui_launch_args(args) {
        return None;
    }

    let mut as_json = false;
    let mut dry_run = false;
    let mut primary: Option<&str> = None;
    let mut threshold_gb = 15u64;
    let mut drive = r"C:\".to_string();
    let mut lock_path = String::new();
    let mut elev_op = String::new();
    let mut elev_arg: Option<String> = None;
    let mut elev_out = String::new();
    let mut out_dir = "preview".to_string();

    let mut i = 1usize;
    while i < args.len() {
        let arg = args[i].as_str();
        match arg {
            "--help" | "-h" => return Some(CliCommand::Help),
            "--version" | "-V" => {
                primary = Some("--version");
                i += 1;
            }
            "--json" => {
                as_json = true;
                i += 1;
            }
            "--dry-run" => {
                dry_run = true;
                i += 1;
            }
            "--check-space" | "--index" | "--auto-clean" | "--scan" => {
                primary = Some(arg);
                i += 1;
            }
            "--threshold-gb" => {
                let Some(next) = args.get(i + 1) else {
                    return Some(CliCommand::Unknown {
                        message: "Missing value for --threshold-gb (expected positive integer).".to_string(),
                    });
                };
                if next.starts_with("--") {
                    return Some(CliCommand::Unknown {
                        message: format!("Missing value for --threshold-gb (got flag '{next}')."),
                    });
                }
                match next.parse::<u64>() {
                    Ok(v) if v >= 1 => threshold_gb = v,
                    _ => {
                        return Some(CliCommand::Unknown {
                            message: format!("Invalid --threshold-gb value '{next}' (expected >= 1)."),
                        });
                    }
                }
                i += 2;
            }
            "--drive" => {
                let Some(next) = args.get(i + 1) else {
                    return Some(CliCommand::Unknown {
                        message: "Missing value for --drive (e.g. --drive C:\\).".to_string(),
                    });
                };
                if next.starts_with("--") || next.trim().is_empty() {
                    return Some(CliCommand::Unknown {
                        message: format!("Missing value for --drive (got '{next}')."),
                    });
                }
                drive = next.clone();
                i += 2;
            }
            "--who-locks" => {
                let Some(next) = args.get(i + 1) else {
                    return Some(CliCommand::Unknown {
                        message: "Missing path for --who-locks.".to_string(),
                    });
                };
                if next.starts_with("--") || next.trim().is_empty() {
                    return Some(CliCommand::Unknown {
                        message: format!("Missing path for --who-locks (got '{next}')."),
                    });
                }
                primary = Some("--who-locks");
                lock_path = next.clone();
                i += 2;
            }
            "--elevated-op" => {
                let Some(next) = args.get(i + 1) else {
                    return Some(CliCommand::Unknown {
                        message: "Missing operation name for --elevated-op.".to_string(),
                    });
                };
                if !ALLOWED_ELEVATED_OPS.contains(&next.as_str()) {
                    return Some(CliCommand::Unknown {
                        message: format!("Unsupported --elevated-op '{next}'."),
                    });
                }
                primary = Some("--elevated-op");
                elev_op = next.clone();
                i += 2;
            }
            "--arg" => {
                let Some(next) = args.get(i + 1) else {
                    return Some(CliCommand::Unknown {
                        message: "Missing value for --arg.".to_string(),
                    });
                };
                elev_arg = Some(next.clone());
                i += 2;
            }
            "--out" => {
                let Some(next) = args.get(i + 1) else {
                    return Some(CliCommand::Unknown {
                        message: "Missing output file path for --out.".to_string(),
                    });
                };
                if next.starts_with("--") || next.trim().is_empty() {
                    return Some(CliCommand::Unknown {
                        message: format!("Invalid --out path '{next}'."),
                    });
                }
                elev_out = next.clone();
                i += 2;
            }
            "--render-preview" => {
                primary = Some("--render-preview");
                if let Some(next) = args.get(i + 1) {
                    if !next.starts_with("--") && !next.trim().is_empty() {
                        out_dir = next.clone();
                        i += 2;
                        continue;
                    }
                }
                i += 1;
            }
            "--capabilities" => {
                primary = Some("--capabilities");
                i += 1;
            }
            "--inspect" => {
                let Some(next) = args.get(i + 1) else {
                    return Some(CliCommand::Unknown {
                        message: "Missing path for --inspect.".to_string(),
                    });
                };
                if next.starts_with("--") || next.trim().is_empty() {
                    return Some(CliCommand::Unknown {
                        message: format!("Missing path for --inspect (got '{next}')."),
                    });
                }
                i += 2;
            }
            other => {
                return Some(CliCommand::Unknown {
                    message: format!("Unknown CLI argument: {other}"),
                });
            }
        }
    }

    match primary {
        Some("--check-space") => Some(CliCommand::CheckSpace {
            threshold_gb,
            as_json,
        }),
        Some("--index") => Some(CliCommand::Index { drive, as_json }),
        Some("--auto-clean") => Some(CliCommand::AutoClean { dry_run, as_json }),
        Some("--scan") => Some(CliCommand::Scan { as_json }),
        Some("--who-locks") => Some(CliCommand::WhoLocks {
            path: lock_path,
            as_json,
        }),
        Some("--capabilities") => Some(CliCommand::Capabilities { as_json }),
        Some("--elevated-op") => {
            if elev_out.trim().is_empty() {
                Some(CliCommand::Unknown {
                    message: "--elevated-op requires --out <json_path>.".to_string(),
                })
            } else {
                Some(CliCommand::ElevatedOp {
                    op: elev_op,
                    arg: elev_arg,
                    out_path: elev_out,
                })
            }
        }
        Some("--render-preview") => Some(CliCommand::RenderPreview { out_dir }),
        Some("--version") => Some(CliCommand::Version { as_json }),
        _ => Some(CliCommand::Unknown {
            message: "No valid CLI command specified.".to_string(),
        }),
    }
}

/// Handles headless CLI invocations and returns `Some(exit_code)` if a CLI command ran,
/// or `None` if WinMedic should proceed to open the GUI window.
pub fn try_run_cli() -> Option<i32> {
    try_run_cli_with_preview(None)
}

/// Callback type for `--render-preview <dir>`, injected by `winmedic-app` so `winmedic-engine`
/// stays 100% decoupled from Dioxus/SSR dependencies.
pub type PreviewRendererFn = fn(&Path) -> Result<Vec<String>, String>;

pub fn try_run_cli_with_preview(preview_renderer: Option<PreviewRendererFn>) -> Option<i32> {
    let args: Vec<String> = std::env::args().collect();
    let cmd = parse_cli_args(&args)?;

    match cmd {
        CliCommand::Help => {
            print_usage_to(false);
            Some(0)
        }
        CliCommand::Version { as_json } => {
            let ver = env!("CARGO_PKG_VERSION");
            if as_json {
                write_stdout_line(&json!({ "name": "WinMedic", "version": ver }).to_string());
            } else {
                write_stdout_line(&format!("WinMedic {ver}"));
            }
            Some(0)
        }
        CliCommand::Unknown { message } => {
            write_stderr_line(&format!("Error: {message}"));
            print_usage_to(true);
            Some(2)
        }
        CliCommand::Capabilities { as_json } => {
            let caps = winmedic_platform::detect_windows_capabilities();
            if as_json {
                write_stdout_line(&serde_json::to_string_pretty(&caps).unwrap_or_default());
            } else {
                write_stdout_line(&format!(
                    "{} {} (build {}, {}) | WebView2: {} | RestorePoints: {} | ClassicMenuTweak: {}",
                    caps.os_name,
                    caps.display_version,
                    caps.full_build_string(),
                    caps.arch_label,
                    caps.webview2_version.as_deref().unwrap_or("missing"),
                    caps.has_restore_points,
                    caps.has_classic_context_menu_tweak
                ));
            }
            Some(0)
        }
        CliCommand::RenderPreview { out_dir } => {
            let Some(render_fn) = preview_renderer else {
                write_stderr_line("Preview renderer is not available in headless engine mode.");
                return Some(1);
            };
            match render_fn(std::path::Path::new(&out_dir)) {
                Ok(files) => {
                    write_stdout_line(&json!({ "ok": true, "files": files }).to_string());
                    Some(0)
                }
                Err(e) => {
                    write_stderr_line(&format!("Preview render failed: {e}"));
                    Some(1)
                }
            }
        }
        CliCommand::CheckSpace {
            threshold_gb,
            as_json,
        } => {
            let sys_drive = std::env::var("SystemDrive")
                .map(|d| format!("{}\\", d.trim().trim_end_matches('\\')))
                .unwrap_or_else(|_| r"C:\".to_string());
            let (total, free) = get_drive_space(&sys_drive);
            let free_gb = free as f64 / (1024.0 * 1024.0 * 1024.0);
            let low = free_gb < threshold_gb as f64;
            if as_json {
                write_stdout_line(
                    &json!({
                        "drive": sys_drive,
                        "total_bytes": total,
                        "free_bytes": free,
                        "free_gb": (free_gb * 100.0).round() / 100.0,
                        "threshold_gb": threshold_gb,
                        "low_space": low
                    })
                    .to_string(),
                );
            } else {
                write_stdout_line(&format!(
                    "Drive {} {:.2} GB free (threshold: {} GB) -> {}",
                    sys_drive.trim_end_matches('\\'),
                    free_gb,
                    threshold_gb,
                    if low { "LOW SPACE" } else { "OK" }
                ));
            }
            Some(if low { 2 } else { 0 })
        }
        CliCommand::Index { drive, as_json } => match build_disk_index(&drive) {
            Ok(stats) => {
                if as_json {
                    write_stdout_line(&serde_json::to_string_pretty(&stats).unwrap_or_default());
                } else {
                    write_stdout_line(&format!(
                        "Indexed {} ({} dirs, {} files) in {}ms.",
                        stats.drive_root, stats.indexed_dirs, stats.indexed_files, stats.duration_ms
                    ));
                }
                Some(0)
            }
            Err(e) => {
                write_stderr_line(&format!("Index error: {e}"));
                Some(1)
            }
        },
        CliCommand::AutoClean { dry_run, as_json } => {
            let settings = load_settings();
            if dry_run {
                let preview = preview_auto_clean(&settings);
                if as_json {
                    write_stdout_line(&serde_json::to_string_pretty(&preview).unwrap_or_default());
                } else {
                    write_stdout_line(&format!(
                        "[DRY RUN] {} artifact(s) matched ({:.1} MB reclaimable).",
                        preview.matched_items.len(),
                        preview.total_reclaimable_bytes as f64 / (1024.0 * 1024.0)
                    ));
                }
                Some(0)
            } else {
                let res = execute_auto_clean_now(&settings);
                if as_json {
                    write_stdout_line(&serde_json::to_string_pretty(&res).unwrap_or_default());
                } else {
                    write_stdout_line(&format!(
                        "Auto-clean moved {} item(s) to Recycle Bin ({:.1} MB freed, {} skipped).",
                        res.trashed_count,
                        res.freed_bytes as f64 / (1024.0 * 1024.0),
                        res.skipped_count
                    ));
                }
                if res.skipped_count > 0 && res.succeeded_count == 0 {
                    Some(1)
                } else {
                    Some(0)
                }
            }
        }
        CliCommand::Scan { as_json } => {
            let report = run_scan(vec![], false, |_| {});
            if as_json {
                write_stdout_line(&serde_json::to_string_pretty(&report).unwrap_or_default());
            } else {
                write_stdout_line(&format!(
                    "WinMedic Scan: {} findings, {:.1} MB reclaimable, Health {}/100.",
                    report.issues.len(),
                    report.total_reclaimable_bytes as f64 / (1024.0 * 1024.0),
                    report.health_score
                ));
            }
            Some(0)
        }
        CliCommand::WhoLocks { path, as_json } => {
            match crate::scanners::file_locksmith::inspect_file_locks(&path) {
                Ok(report) => {
                    if as_json {
                        write_stdout_line(
                            &serde_json::to_string_pretty(&report).unwrap_or_default(),
                        );
                    } else if report.lockers.is_empty() {
                        write_stdout_line(&format!(
                            "No process is locking '{}' (scanned {} file(s) in {} ms).",
                            report.target_path, report.scanned_files_count, report.duration_ms
                        ));
                    } else {
                        write_stdout_line(&format!(
                            "{} process(es) locking '{}' (scanned {} file(s)):",
                            report.lockers.len(),
                            report.target_path,
                            report.scanned_files_count
                        ));
                        for l in &report.lockers {
                            write_stdout_line(&format!(
                                "  - {} (PID {}) {}",
                                l.app_name,
                                l.pid,
                                if l.is_protected { "[PROTECTED]" } else { "" }
                            ));
                        }
                    }
                    Some(0)
                }
                Err(e) => {
                    write_stderr_line(&format!("Locksmith error: {e}"));
                    Some(1)
                }
            }
        }
        CliCommand::ElevatedOp { op, arg, out_path } => {
            let result = if !is_elevated() {
                ElevatedOpResult {
                    success: false,
                    message_en: "Operation requires Administrator privileges.".to_string(),
                    message_fa: "این عملیات نیازمند دسترسی مدیر (Administrator) است.".to_string(),
                    freed_bytes: 0,
                    details: "Not elevated.".to_string(),
                }
            } else {
                match op.as_str() {
                    "flush_standby" => {
                        let req = crate::scanners::ram_optimizer::RamOptimizeRequest {
                            app_ids: Vec::new(),
                            service_names: Vec::new(),
                            stop_linked_services: false,
                            set_services_manual: false,
                            force_close_headless: false,
                            flush_standby_cache: true,
                            trim_background_working_sets: true,
                        };
                        let res = crate::scanners::ram_optimizer::optimize_ram(req, &[]);
                        ElevatedOpResult {
                            success: res.standby_flushed || res.freed_bytes > 0,
                            message_en: if res.standby_flushed {
                                "Standby memory cache flushed and background working sets trimmed.".to_string()
                            } else {
                                format!("RAM trimmed ({} process(es)).", res.trimmed_processes)
                            },
                            message_fa: if res.standby_flushed {
                                "کش Standby رم تخلیه و حافظه پردازش‌های پس‌زمینه فشرده شد.".to_string()
                            } else {
                                format!("حافظه رم فشرده شد ({} پردازش).", res.trimmed_processes)
                            },
                            freed_bytes: res.freed_bytes,
                            details: res.warnings.join("; "),
                        }
                    }
                    "take_ownership" => {
                        let target = arg.unwrap_or_default();
                        match crate::scanners::file_locksmith::take_ownership_safe(&target) {
                            Ok(r) => ElevatedOpResult {
                                success: r.success,
                                message_en: r.message_en,
                                message_fa: r.message_fa,
                                freed_bytes: 0,
                                details: r.target_path,
                            },
                            Err(e) => ElevatedOpResult {
                                success: false,
                                message_en: e.clone(),
                                message_fa: e.clone(),
                                freed_bytes: 0,
                                details: e,
                            },
                        }
                    }
                    "compact_wsl" => {
                        let vhdx = arg.unwrap_or_default();
                        match crate::scanners::containers_wsl::compact_wsl_vhdx(&vhdx) {
                            Ok((_before, reclaimed, msg)) => ElevatedOpResult {
                                success: true,
                                message_en: msg.clone(),
                                message_fa: format!("فشرده‌سازی دیسک مجازی با موفقیت انجام شد: {msg}"),
                                freed_bytes: reclaimed,
                                details: vhdx,
                            },
                            Err(e) => ElevatedOpResult {
                                success: false,
                                message_en: e.clone(),
                                message_fa: e.clone(),
                                freed_bytes: 0,
                                details: e,
                            },
                        }
                    }
                    "apply_debloat_admin" => {
                        let ids: Vec<String> = arg
                            .unwrap_or_default()
                            .split(',')
                            .map(|s| s.trim().to_string())
                            .filter(|s| !s.is_empty())
                            .collect();
                        let res = crate::scanners::debloat_privacy::apply_debloat_tweaks(&ids);
                        let ok = !res.succeeded.is_empty() && res.errors.is_empty();
                        ElevatedOpResult {
                            success: ok,
                            message_en: format!(
                                "Applied {} admin tweak(s), {} error(s).",
                                res.succeeded.len(),
                                res.errors.len()
                            ),
                            message_fa: format!(
                                "{} تنظیم مدیریتی اعمال شد ({} خطا).",
                                res.succeeded.len(),
                                res.errors.len()
                            ),
                            freed_bytes: 0,
                            details: res.errors.join("; "),
                        }
                    }
                    "hibernation_mode" => {
                        let mode = arg.unwrap_or_else(|| "reduced".to_string());
                        match crate::utils::hibernation::set_hibernation_mode(&mode) {
                            Ok((en, fa)) => ElevatedOpResult {
                                success: true,
                                message_en: en,
                                message_fa: fa,
                                freed_bytes: 0,
                                details: mode,
                            },
                            Err(e) => ElevatedOpResult {
                                success: false,
                                message_en: e.clone(),
                                message_fa: e.clone(),
                                freed_bytes: 0,
                                details: e,
                            },
                        }
                    }
                    other => ElevatedOpResult {
                        success: false,
                        message_en: format!("Unsupported elevated op: {other}"),
                        message_fa: format!("عملیات مدیریتی نامعتبر: {other}"),
                        freed_bytes: 0,
                        details: String::new(),
                    },
                }
            };

            let json = serde_json::to_string_pretty(&result).unwrap_or_default();
            let out_p = Path::new(&out_path);
            if let Some(parent) = out_p.parent() {
                let _ = fs::create_dir_all(parent);
            }
            let tmp_p = out_p.with_extension("tmp");
            let write_ok = fs::write(&tmp_p, json)
                .and_then(|_| fs::rename(&tmp_p, out_p))
                .is_ok();
            if !write_ok {
                let _ = fs::remove_file(&tmp_p);
                return Some(1);
            }
            Some(if result.success { 0 } else { 1 })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_cli_flag_parser() {
        assert_eq!(parse_cli_args(&["winmedic.exe".into()]), None);
        assert_eq!(parse_cli_args(&["winmedic.exe".into(), "--demo".into()]), None);
        assert!(parse_demo_flag(&["winmedic.exe".into(), "--demo".into()]));
        assert_eq!(
            parse_cli_args(&[
                "winmedic.exe".into(),
                "--inspect".into(),
                r"C:\Temp\demo".into()
            ]),
            None
        );
        assert_eq!(
            parse_cli_args(&[
                "winmedic.exe".into(),
                "--check-space".into(),
                "--threshold-gb".into(),
                "25".into(),
                "--json".into()
            ]),
            Some(CliCommand::CheckSpace {
                threshold_gb: 25,
                as_json: true
            })
        );
        assert_eq!(
            parse_cli_args(&[
                "winmedic.exe".into(),
                "--auto-clean".into(),
                "--dry-run".into()
            ]),
            Some(CliCommand::AutoClean {
                dry_run: true,
                as_json: false
            })
        );
    }

    #[test]
    fn test_cli_rejects_unknown_flags_and_missing_option_values() {
        assert!(matches!(
            parse_cli_args(&["winmedic.exe".into(), "--unknown-flag".into()]),
            Some(CliCommand::Unknown { .. })
        ));
        assert!(matches!(
            parse_cli_args(&["winmedic.exe".into(), "--auto-clen".into()]),
            Some(CliCommand::Unknown { .. })
        ));
        // `--drive --json` must NOT treat `--json` as the drive name!
        assert!(matches!(
            parse_cli_args(&[
                "winmedic.exe".into(),
                "--index".into(),
                "--drive".into(),
                "--json".into()
            ]),
            Some(CliCommand::Unknown { .. })
        ));
        assert!(matches!(
            parse_cli_args(&[
                "winmedic.exe".into(),
                "--check-space".into(),
                "--threshold-gb".into(),
                "abc".into()
            ]),
            Some(CliCommand::Unknown { .. })
        ));
        assert_eq!(
            parse_cli_args(&[
                "winmedic.exe".into(),
                "--who-locks".into(),
                "Cargo.toml".into(),
                "--json".into()
            ]),
            Some(CliCommand::WhoLocks {
                path: "Cargo.toml".into(),
                as_json: true
            })
        );
        assert!(matches!(
            parse_cli_args(&["winmedic.exe".into(), "--who-locks".into(), "--json".into()]),
            Some(CliCommand::Unknown { .. })
        ));
        assert_eq!(
            parse_cli_args(&[
                "winmedic.exe".into(),
                "--elevated-op".into(),
                "take_ownership".into(),
                "--arg".into(),
                r"C:\Temp\a".into(),
                "--out".into(),
                r"C:\Temp\out.json".into()
            ]),
            Some(CliCommand::ElevatedOp {
                op: "take_ownership".into(),
                arg: Some(r"C:\Temp\a".into()),
                out_path: r"C:\Temp\out.json".into()
            })
        );
        assert!(matches!(
            parse_cli_args(&[
                "winmedic.exe".into(),
                "--elevated-op".into(),
                "evil_op".into(),
                "--out".into(),
                r"C:\Temp\out.json".into()
            ]),
            Some(CliCommand::Unknown { .. })
        ));
        assert!(matches!(
            parse_cli_args(&[
                "winmedic.exe".into(),
                "--elevated-op".into(),
                "flush_standby".into()
            ]),
            Some(CliCommand::Unknown { .. })
        ));
    }
}
