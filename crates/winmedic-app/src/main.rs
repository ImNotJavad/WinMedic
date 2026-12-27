#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

#[cfg(all(target_os = "windows", not(debug_assertions)))]
fn attach_parent_console_if_cli() {
    if std::env::args_os().len() > 1 {
        extern "system" {
            fn AttachConsole(dw_process_id: u32) -> i32;
        }
        const ATTACH_PARENT_PROCESS: u32 = u32::MAX;
        unsafe {
            let _ = AttachConsole(ATTACH_PARENT_PROCESS);
        }
    }
}

#[cfg(not(all(target_os = "windows", not(debug_assertions))))]
fn attach_parent_console_if_cli() {}

fn main() {
    winmedic_app::utils::crash_log::install_panic_hook();
    attach_parent_console_if_cli();
    if std::env::args_os().len() > 1 {
        let data_dir = winmedic_app::utils::fs_utils::app_data_dir();
        winmedic_app::utils::debug_log::DebugHub::global()
            .enable_file_logging(data_dir.join("logs"));
    }
    if let Some(code) = winmedic_app::automation::cli::try_run_cli_with_preview(Some(
        winmedic_app::ui::export_preview_suite,
    )) {
        winmedic_app::utils::crash_log::mark_exiting();
        std::process::exit(code);
    }
    winmedic_app::run();
    winmedic_app::utils::crash_log::mark_exiting();
}
