export type IssueCategory =
  | "core_health"
  | "registry"
  | "temp_files"
  | "deleted_leftovers"
  | "dev_caches";

export const ALL_ISSUE_CATEGORIES: IssueCategory[] = [
  "core_health",
  "registry",
  "temp_files",
  "deleted_leftovers",
  "dev_caches",
];

export type Severity = "critical" | "warning" | "info";
export type RiskLevel = "safe" | "moderate" | "advanced";
export type LeftoverConfidence = "high" | "medium" | "low";

export interface RegistryTarget {
  id: string;
  hive: string;
  subkey: string;
  value_name: string | null;
  display_value: string;
  missing_target: string;
  reason_en: string;
  reason_fa: string;
}

export type FixActionKind =
  | { type: "dism_restore_health" }
  | { type: "sfc_scannow" }
  | { type: "reset_windows_update" }
  | {
      type: "repair_service";
      service_name: string;
      target_start: string;
      start_after_config: boolean;
    }
  | { type: "repair_firewall_service" }
  | { type: "archive_and_clear_event_logs"; logs: string[] }
  | { type: "set_event_log_baseline_now" }
  | { type: "clean_registry_entries"; entries: RegistryTarget[] }
  | {
      type: "clean_paths";
      target_id: string;
      paths: string[];
      clean_contents_only: boolean;
    }
  | { type: "empty_recycle_bin" }
  | { type: "remove_broken_shortcuts"; paths: string[] }
  | { type: "clean_old_logs"; paths: string[] }
  | { type: "launch_disk_cleanup" }
  | { type: "manual_guidance_only" }
  | { type: "move_to_recycle_bin"; paths: string[] }
  | {
      type: "deep_clean_temp";
      paths: string[];
      schedule_reboot_if_locked: boolean;
    };

export interface AffectedItem {
  id: string;
  label: string;
  path_or_key: string;
  detail: string;
  size_bytes: number | null;
  selectable: boolean;
  registry_target: RegistryTarget | null;
  confidence?: LeftoverConfidence | null;
  last_modified?: string | null;
  can_open_explorer?: boolean;
  locking_processes?: string[];
  scheduled_reboot?: boolean;
}

export interface DiagnosticIssue {
  id: string;
  category: IssueCategory;
  severity: Severity;
  risk_level: RiskLevel;
  requires_admin: boolean;
  auto_fixable: boolean;
  title_en: string;
  title_fa: string;
  summary_en: string;
  summary_fa: string;
  explanation_en: string;
  explanation_fa: string;
  fix_preview_en: string;
  fix_preview_fa: string;
  command_preview: string | null;
  reclaimable_bytes: number;
  item_count: number;
  affected_items: AffectedItem[];
  fix_action: FixActionKind;
  status: "detected" | "fixed" | "partial" | "failed";
  ignore_signature?: string | null;
}

export interface SystemOverview {
  hostname: string;
  os_name: string;
  os_version: string;
  os_build: string;
  cpu_brand: string;
  cpu_cores: number;
  total_ram_bytes: number;
  used_ram_bytes: number;
  uptime_seconds: number;
  system_drive_total_bytes: number;
  system_drive_free_bytes: number;
  is_admin: boolean;
  pending_reboot: boolean;
  last_scan_at: string | null;
  eventlog_baseline_at: string | null;
}

export interface ScanProfileEntry {
  scanner: string;
  step: string;
  duration_ms: number;
  items_found: number;
  thread_name: string;
  timestamp: string;
}

export interface ScanReport {
  scan_id: string;
  scanned_at: string;
  duration_ms: number;
  categories_scanned: IssueCategory[];
  health_score: number;
  total_reclaimable_bytes: number;
  issues: DiagnosticIssue[];
  system_overview: SystemOverview;
  scanner_timings?: ScanProfileEntry[];
  ignored_count?: number;
}

export interface FixSelection {
  issue_id: string;
  selected_item_ids: string[] | null;
}

export interface FixBatchRequest {
  selections: FixSelection[];
  create_restore_point: boolean;
  backup_registry: boolean;
}

export interface FixItemResult {
  issue_id: string;
  title_en: string;
  title_fa: string;
  success: boolean;
  partial: boolean;
  message_en: string;
  message_fa: string;
  freed_bytes: number;
  items_fixed: number;
  items_skipped: number;
  backup_ids: string[];
  raw_output: string | null;
}

export interface FixBatchResult {
  run_id: string;
  started_at: string;
  finished_at: string;
  restore_point_created: boolean;
  restore_point_message_en: string;
  restore_point_message_fa: string;
  total_freed_bytes: number;
  total_items_fixed: number;
  results: FixItemResult[];
}

export interface ProgressEvent {
  operation: "scan" | "fix";
  stage: string;
  percent: number;
  message_en: string;
  message_fa: string;
  log_line: string | null;
}

export interface BackupEntry {
  id: string;
  created_at: string;
  kind: string;
  hive: string;
  subkey: string;
  file_path: string;
  description_en: string;
  description_fa: string;
  item_count: number;
  restored_at: string | null;
}

export interface RestorePointInfo {
  sequence_number: number;
  description: string;
  creation_time: string;
  restore_point_type: string;
}

export interface ActionLogEntry {
  id: string;
  timestamp: string;
  action_type: string;
  summary_en: string;
  summary_fa: string;
  success: boolean;
  freed_bytes: number;
  items_affected: number;
  details: string;
}

// --- Extended Domain Contracts ---

export interface SpaceLensEntry {
  path: string;
  name: string;
  size_bytes: number;
  is_dir: boolean;
  item_count: number | null;
  last_modified: string | null;
  percent_of_drive: number;
}

export interface SpaceLensReport {
  drive_root: string;
  total_bytes: number;
  free_bytes: number;
  scanned_files: number;
  scanned_dirs: number;
  skipped_entries: number;
  duration_ms: number;
  top_folders: SpaceLensEntry[];
  top_files: SpaceLensEntry[];
}

export interface ProxyStatus {
  wininet_enabled: boolean;
  wininet_server: string | null;
  wininet_auto_config_url: string | null;
  wininet_override: string | null;
  winhttp_proxy: string | null;
  vpn_orphan_suspected: boolean;
  suspect_reason_en: string | null;
  suspect_reason_fa: string | null;
}

export interface NetworkDiagnosticReport {
  checked_at: string;
  proxy: ProxyStatus;
  dns_servers: string[];
  active_adapters: string[];
  vpn_process_active: boolean;
}

export type NetworkResetComponent = "proxy" | "dns" | "winsock" | "tcpip";

export interface DiskHealthInfo {
  device_id: string;
  model: string;
  media_type: string;
  bus_type: string;
  size_bytes: number;
  health_status: string;
  operational_status: string;
  temperature_c: number | null;
  wear_percent: number | null;
  power_on_hours: number | null;
  read_errors: number | null;
  write_errors: number | null;
  telemetry_requires_admin: boolean;
}

export interface DeviceManagerError {
  device_id: string;
  name: string;
  class_name: string;
  error_code: number;
  status_flags: number;
  description_en: string;
  description_fa: string;
}

export interface HardwareHealthReport {
  checked_at: string;
  disks: DiskHealthInfo[];
  device_errors: DeviceManagerError[];
}

export type StartupSource =
  | "registry_hkcu"
  | "registry_hklm"
  | "startup_folder_user"
  | "startup_folder_common"
  | "task_scheduler";

export interface StartupItem {
  id: string;
  name: string;
  command: string;
  publisher_or_path: string;
  source: StartupSource;
  location: string;
  enabled: boolean;
  requires_admin: boolean;
  target_exists: boolean;
}

export type IgnoreTargetKind =
  | "issue_id"
  | "path"
  | "registry_key"
  | "event_signature";

export interface IgnoreRule {
  id: string;
  kind: IgnoreTargetKind;
  pattern: string;
  label: string;
  created_at: string;
}

export interface IpcCallRecord {
  id: string;
  timestamp: string;
  command: string;
  input_summary: string;
  duration_ms: number;
  success: boolean;
  error: string | null;
}

export interface SkippedItemRecord {
  timestamp: string;
  operation: string;
  path_or_key: string;
  os_error_code: number | null;
  os_error_message: string;
  locking_process: string | null;
  locking_pid: number | null;
  scheduled_for_reboot: boolean;
}

export interface CommandExecutionRecord {
  id: string;
  timestamp: string;
  program: string;
  args: string[];
  duration_ms: number;
  exit_code: number;
  success: boolean;
  stdout: string;
  stderr: string;
}

export interface DebugSnapshot {
  verbose_debug: boolean;
  log_file_path: string;
  log_file_size_bytes: number;
  ipc_calls: IpcCallRecord[];
  profiler_entries: ScanProfileEntry[];
  skipped_items: SkippedItemRecord[];
  command_executions: CommandExecutionRecord[];
}

export type DebugStreamEvent =
  | { kind: "ipc" } & IpcCallRecord
  | { kind: "profile" } & ScanProfileEntry
  | { kind: "skipped" } & SkippedItemRecord
  | { kind: "command" } & CommandExecutionRecord;

export type NavTab =
  | "dashboard"
  | "core_health"
  | "registry"
  | "temp_files"
  | "deleted_leftovers"
  | "dev_caches"
  | "space_lens"
  | "network_doctor"
  | "hardware_health"
  | "startup_manager"
  | "backups"
  | "logs"
  | "debug";

export type FixModalContext =
  | { mode: "category"; category: IssueCategory }
  | { mode: "safe_clean" };

// --- Shared M4 Page & Modal Prop Contracts ---

export interface DashboardPageProps {
  systemOverview: SystemOverview | null;
  report: ScanReport | null;
  isBusy: boolean;
  deepDism: boolean;
  ignoreRulesCount: number;
  onToggleDeepDism: (v: boolean) => void;
  onRunScan: (categories: IssueCategory[]) => void;
  onSafeClean: () => void;
  onOpenIgnoreModal: () => void;
  onNavigate: (tab: NavTab) => void;
  onElevate: () => void;
}

export interface CategoryIssuesPageProps {
  category: IssueCategory;
  issues: DiagnosticIssue[];
  hasScannedCategory: boolean;
  isBusy: boolean;
  isAdmin: boolean;
  eventlogBaselineAt: string | null;
  selectedIssues: Set<string>;
  selectedSubItemsMap: Record<string, Set<string>>;
  onToggleIssue: (issueId: string) => void;
  onToggleSubItem: (issueId: string, itemId: string) => void;
  onSetAllSubItems: (issueId: string, all: boolean) => void;
  onSelectMode: (category: IssueCategory, mode: "safe" | "all" | "none") => void;
  onScanCategory: (cat: IssueCategory) => void;
  onOpenFixModal: (category: IssueCategory) => void;
  onRunStandaloneTool: (toolName: string) => void;
  onSetEventlogBaseline: () => void;
  onResetEventlogBaseline: () => void;
  onElevate: () => void;
  onOpenInExplorer: (path: string) => void;
  onIgnoreIssue: (issue: DiagnosticIssue) => void;
  onIgnoreItem: (issue: DiagnosticIssue, item: AffectedItem) => void;
}

export interface IgnoreListModalProps {
  open: boolean;
  rules: IgnoreRule[];
  isBusy: boolean;
  onClose: () => void;
  onAddRule: (kind: IgnoreTargetKind, pattern: string, label: string) => Promise<void>;
  onRemoveRule: (id: string) => Promise<void>;
}

export interface SpaceLensPageProps {
  isBusy: boolean;
  onOpenInExplorer: (path: string) => void;
  onIgnorePath: (path: string, label?: string) => Promise<void>;
  onRefreshAfterAction: () => Promise<void>;
  onNotify: (kind: "success" | "error" | "info", text: string) => void;
}

export interface NetworkDoctorPageProps {
  isAdmin: boolean;
  isBusy: boolean;
  onElevate: () => void;
  onRefreshAfterAction: () => Promise<void>;
  onNotify: (kind: "success" | "error" | "info", text: string) => void;
}

export interface DevCachePageProps {
  issues: DiagnosticIssue[];
  hasScannedCategory: boolean;
  isBusy: boolean;
  isAdmin: boolean;
  selectedIssues: Set<string>;
  selectedSubItemsMap: Record<string, Set<string>>;
  onToggleIssue: (issueId: string) => void;
  onToggleSubItem: (issueId: string, itemId: string) => void;
  onSetAllSubItems: (issueId: string, all: boolean) => void;
  onSelectMode: (category: IssueCategory, mode: "safe" | "all" | "none") => void;
  onScanCategory: () => void;
  onOpenFixModal: () => void;
  onElevate: () => void;
  onOpenInExplorer: (path: string) => void;
  onIgnoreIssue: (issue: DiagnosticIssue) => void;
  onIgnoreItem: (issue: DiagnosticIssue, item: AffectedItem) => void;
}

export interface HardwareHealthPageProps {
  isAdmin: boolean;
  onElevate: () => void;
  onNotify: (kind: "success" | "error" | "info", text: string) => void;
}

export interface StartupManagerPageProps {
  isAdmin: boolean;
  onElevate: () => void;
  onRefreshAfterAction: () => Promise<void>;
  onNotify: (kind: "success" | "error" | "info", text: string) => void;
}

export interface DebugConsolePageProps {
  snapshot: DebugSnapshot | null;
  onRefreshSnapshot: () => Promise<void>;
  onClearBuffers: () => Promise<void>;
  onToggleVerbose: (enabled: boolean) => Promise<void>;
  onOpenLogsFolder: (path: string) => void;
  onNotify: (kind: "success" | "error" | "info", text: string) => void;
}
