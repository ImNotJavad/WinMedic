pub mod tray;
pub mod ui;

pub use winmedic_core::capabilities;
pub use winmedic_core::models;
pub use winmedic_engine::{
    add_ignore_rule, apply_selected_fixes, automation, build_ai_debug_bundle, clear_debug_buffers,
    create_restore_point_now, debug_sender, delete_backup, export_debug_bundle_file,
    export_report_file, get_cached_scan_report, get_debug_snapshot, get_network_diagnostics,
    get_system_overview, index, init_engine_logging, list_action_logs, list_backups,
    list_ignore_rules, list_startup_items, list_system_restore_points, open_backups_folder,
    open_in_explorer, progress_sender, relaunch_elevated, remove_ignore_rule,
    reset_eventlog_baseline, reset_network_component, restore_backup, run_diagnostic_scan,
    run_safe_clean, run_standalone_tool, safety, scan_hardware_health, scanners,
    set_eventlog_baseline, set_verbose_debug, subscribe_debug_stream, subscribe_progress,
    toggle_startup_item, utils, v2_commands,
};
pub use winmedic_platform as platform;

pub fn run() {
    init_engine_logging();
    if !winmedic_platform::ensure_webview2_or_prompt() {
        return;
    }
    ui::launch_desktop();
}
