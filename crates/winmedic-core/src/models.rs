use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum IssueCategory {
    CoreHealth,
    Registry,
    TempFiles,
    DeletedLeftovers,
    DevCaches,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Critical,
    Warning,
    Info,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RiskLevel {
    Safe,
    Moderate,
    Advanced,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum LeftoverConfidence {
    High,
    Medium,
    Low,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegistryTarget {
    pub id: String,
    pub hive: String, // "HKCU" | "HKLM"
    pub subkey: String,
    pub value_name: Option<String>, // None = delete subkey, Some = delete value
    pub display_value: String,
    pub missing_target: String,
    pub reason_en: String,
    pub reason_fa: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum FixActionKind {
    DismRestoreHealth,
    SfcScannow,
    ResetWindowsUpdate,
    RepairService {
        service_name: String,
        target_start: String,
        start_after_config: bool,
    },
    RepairFirewallService,
    ArchiveAndClearEventLogs {
        logs: Vec<String>,
    },
    SetEventLogBaselineNow,
    CleanRegistryEntries {
        entries: Vec<RegistryTarget>,
    },
    CleanPaths {
        target_id: String,
        paths: Vec<String>,
        clean_contents_only: bool,
    },
    EmptyRecycleBin,
    RemoveBrokenShortcuts {
        paths: Vec<String>,
    },
    CleanOldLogs {
        paths: Vec<String>,
    },
    LaunchDiskCleanup,
    ManualGuidanceOnly,
    MoveToRecycleBin {
        paths: Vec<String>,
    },
    DeepCleanTemp {
        paths: Vec<String>,
        schedule_reboot_if_locked: bool,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AffectedItem {
    pub id: String,
    pub label: String,
    pub path_or_key: String,
    pub detail: String,
    pub size_bytes: Option<u64>,
    pub selectable: bool,
    pub registry_target: Option<RegistryTarget>,
    #[serde(default)]
    pub confidence: Option<LeftoverConfidence>,
    #[serde(default)]
    pub last_modified: Option<String>,
    #[serde(default)]
    pub can_open_explorer: bool,
    #[serde(default)]
    pub locking_processes: Vec<String>,
    #[serde(default)]
    pub scheduled_reboot: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiagnosticIssue {
    pub id: String,
    pub category: IssueCategory,
    pub severity: Severity,
    pub risk_level: RiskLevel,
    pub requires_admin: bool,
    pub auto_fixable: bool,
    pub title_en: String,
    pub title_fa: String,
    pub summary_en: String,
    pub summary_fa: String,
    pub explanation_en: String,
    pub explanation_fa: String,
    pub fix_preview_en: String,
    pub fix_preview_fa: String,
    pub command_preview: Option<String>,
    pub reclaimable_bytes: u64,
    pub item_count: usize,
    pub affected_items: Vec<AffectedItem>,
    pub fix_action: FixActionKind,
    pub status: String, // "detected" | "fixed" | "partial" | "failed"
    #[serde(default)]
    pub ignore_signature: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SystemOverview {
    pub hostname: String,
    pub os_name: String,
    pub os_version: String,
    pub os_build: String,
    #[serde(default)]
    pub os_arch: String,
    #[serde(default)]
    pub is_win11: bool,
    #[serde(default)]
    pub is_server: bool,
    #[serde(default)]
    pub webview2_version: Option<String>,
    pub cpu_brand: String,
    pub cpu_cores: usize,
    pub total_ram_bytes: u64,
    pub used_ram_bytes: u64,
    pub uptime_seconds: u64,
    pub system_drive_total_bytes: u64,
    pub system_drive_free_bytes: u64,
    pub is_admin: bool,
    pub pending_reboot: bool,
    pub last_scan_at: Option<String>,
    pub eventlog_baseline_at: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanReport {
    pub scan_id: String,
    pub scanned_at: String,
    pub duration_ms: u64,
    pub categories_scanned: Vec<IssueCategory>,
    pub health_score: u8,
    pub total_reclaimable_bytes: u64,
    pub issues: Vec<DiagnosticIssue>,
    pub system_overview: SystemOverview,
    #[serde(default)]
    pub scanner_timings: Vec<ScanProfileEntry>,
    #[serde(default)]
    pub ignored_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FixSelection {
    pub issue_id: String,
    pub selected_item_ids: Option<Vec<String>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FixBatchRequest {
    pub selections: Vec<FixSelection>,
    pub create_restore_point: bool,
    pub backup_registry: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FixItemResult {
    pub issue_id: String,
    pub title_en: String,
    pub title_fa: String,
    pub success: bool,
    pub partial: bool,
    pub message_en: String,
    pub message_fa: String,
    pub freed_bytes: u64,
    pub items_fixed: usize,
    pub items_skipped: usize,
    pub backup_ids: Vec<String>,
    pub raw_output: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FixBatchResult {
    pub run_id: String,
    pub started_at: String,
    pub finished_at: String,
    pub restore_point_created: bool,
    pub restore_point_message_en: String,
    pub restore_point_message_fa: String,
    pub total_freed_bytes: u64,
    pub total_items_fixed: usize,
    pub results: Vec<FixItemResult>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProgressEvent {
    pub operation: String, // "scan" | "fix"
    pub stage: String,
    pub percent: u8,
    pub message_en: String,
    pub message_fa: String,
    pub log_line: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupEntry {
    pub id: String,
    pub created_at: String,
    pub kind: String,
    pub hive: String,
    pub subkey: String,
    pub file_path: String,
    pub description_en: String,
    pub description_fa: String,
    pub item_count: usize,
    pub restored_at: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RestorePointInfo {
    pub sequence_number: u32,
    pub description: String,
    pub creation_time: String,
    pub restore_point_type: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActionLogEntry {
    pub id: String,
    pub timestamp: String,
    pub action_type: String, // "scan" | "fix" | "backup" | "restore" | "restore_point"
    pub summary_en: String,
    pub summary_fa: String,
    pub success: bool,
    pub freed_bytes: u64,
    pub items_affected: usize,
    pub details: String,
}

// --- Extended Domain Contracts ---

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SpaceLensEntry {
    pub path: String,
    pub name: String,
    pub size_bytes: u64,
    pub is_dir: bool,
    pub item_count: Option<u64>,
    pub last_modified: Option<String>,
    pub percent_of_drive: f32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SpaceLensReport {
    pub drive_root: String,
    pub total_bytes: u64,
    pub free_bytes: u64,
    pub scanned_files: u64,
    pub scanned_dirs: u64,
    pub skipped_entries: u64,
    pub duration_ms: u64,
    pub top_folders: Vec<SpaceLensEntry>,
    pub top_files: Vec<SpaceLensEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProxyStatus {
    pub wininet_enabled: bool,
    pub wininet_server: Option<String>,
    pub wininet_auto_config_url: Option<String>,
    pub wininet_override: Option<String>,
    pub winhttp_proxy: Option<String>,
    pub vpn_orphan_suspected: bool,
    pub suspect_reason_en: Option<String>,
    pub suspect_reason_fa: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkDiagnosticReport {
    pub checked_at: String,
    pub proxy: ProxyStatus,
    pub dns_servers: Vec<String>,
    pub active_adapters: Vec<String>,
    pub vpn_process_active: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiskHealthInfo {
    pub device_id: String,
    pub model: String,
    pub media_type: String,
    pub bus_type: String,
    pub size_bytes: u64,
    pub health_status: String,
    pub operational_status: String,
    pub temperature_c: Option<i32>,
    pub wear_percent: Option<u32>,
    pub power_on_hours: Option<u64>,
    pub read_errors: Option<u64>,
    pub write_errors: Option<u64>,
    pub telemetry_requires_admin: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceManagerError {
    pub device_id: String,
    pub name: String,
    pub class_name: String,
    pub error_code: u32,
    pub status_flags: u32,
    pub description_en: String,
    pub description_fa: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct BatteryHealthInfo {
    pub present: bool,
    pub name: String,
    pub status_en: String,
    pub status_fa: String,
    pub charge_percent: Option<u8>,
    pub ac_online: bool,
    pub design_capacity_mwh: Option<u64>,
    pub full_charge_capacity_mwh: Option<u64>,
    pub health_percent: Option<f32>,
    pub wear_percent: Option<f32>,
    pub cycle_count: Option<u32>,
    pub estimated_runtime_mins: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HardwareHealthReport {
    pub checked_at: String,
    pub disks: Vec<DiskHealthInfo>,
    pub device_errors: Vec<DeviceManagerError>,
    #[serde(default)]
    pub battery: Option<BatteryHealthInfo>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum StartupSource {
    RegistryHkcu,
    RegistryHklm,
    StartupFolderUser,
    StartupFolderCommon,
    TaskScheduler,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StartupItem {
    pub id: String,
    pub name: String,
    pub command: String,
    pub publisher_or_path: String,
    pub source: StartupSource,
    pub location: String,
    pub enabled: bool,
    pub requires_admin: bool,
    pub target_exists: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum IgnoreTargetKind {
    IssueId,
    Path,
    RegistryKey,
    EventSignature,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IgnoreRule {
    pub id: String,
    pub kind: IgnoreTargetKind,
    pub pattern: String,
    pub label: String,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IpcCallRecord {
    pub id: String,
    pub timestamp: String,
    pub command: String,
    pub input_summary: String,
    pub duration_ms: u64,
    pub success: bool,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanProfileEntry {
    pub scanner: String,
    pub step: String,
    pub duration_ms: u64,
    pub items_found: usize,
    pub thread_name: String,
    pub timestamp: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SkippedItemRecord {
    pub timestamp: String,
    pub operation: String,
    pub path_or_key: String,
    pub os_error_code: Option<i32>,
    pub os_error_message: String,
    pub locking_process: Option<String>,
    pub locking_pid: Option<u32>,
    pub scheduled_for_reboot: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CommandExecutionRecord {
    pub id: String,
    pub timestamp: String,
    pub program: String,
    pub args: Vec<String>,
    pub duration_ms: u64,
    pub exit_code: i32,
    pub success: bool,
    pub stdout: String,
    pub stderr: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DebugSnapshot {
    pub verbose_debug: bool,
    pub log_file_path: String,
    pub log_file_size_bytes: u64,
    pub ipc_calls: Vec<IpcCallRecord>,
    pub profiler_entries: Vec<ScanProfileEntry>,
    pub skipped_items: Vec<SkippedItemRecord>,
    pub command_executions: Vec<CommandExecutionRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DebugStreamEvent {
    Ipc(IpcCallRecord),
    Profile(ScanProfileEntry),
    Skipped(SkippedItemRecord),
    Command(CommandExecutionRecord),
}
