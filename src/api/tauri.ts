import { invoke } from "@tauri-apps/api/core";
import { listen, type UnlistenFn } from "@tauri-apps/api/event";
import type {
  ActionLogEntry,
  BackupEntry,
  DebugSnapshot,
  DebugStreamEvent,
  FixBatchRequest,
  FixBatchResult,
  FixItemResult,
  HardwareHealthReport,
  IgnoreRule,
  IgnoreTargetKind,
  IssueCategory,
  NetworkDiagnosticReport,
  NetworkResetComponent,
  ProgressEvent,
  RestorePointInfo,
  ScanReport,
  SpaceLensReport,
  StartupItem,
  SystemOverview,
} from "../types/diagnostics";

export function isTauriRuntime(): boolean {
  return typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;
}

export async function getSystemOverview(): Promise<SystemOverview> {
  return invoke<SystemOverview>("get_system_overview");
}

export async function runDiagnosticScan(
  categories: IssueCategory[],
  deepSystemCheck: boolean
): Promise<ScanReport> {
  return invoke<ScanReport>("run_diagnostic_scan", {
    categories,
    deepSystemCheck,
  });
}

export async function applySelectedFixes(
  request: FixBatchRequest
): Promise<FixBatchResult> {
  return invoke<FixBatchResult>("apply_selected_fixes", { request });
}

export async function runStandaloneTool(
  toolName: string,
  createRestorePoint: boolean
): Promise<FixItemResult> {
  return invoke<FixItemResult>("run_standalone_tool", {
    toolName,
    createRestorePoint,
  });
}

export async function relaunchElevated(): Promise<void> {
  return invoke<void>("relaunch_elevated");
}

export async function listBackups(): Promise<BackupEntry[]> {
  return invoke<BackupEntry[]>("list_backups");
}

export async function restoreBackup(backupId: string): Promise<BackupEntry> {
  return invoke<BackupEntry>("restore_backup", { backupId });
}

export async function deleteBackup(backupId: string): Promise<void> {
  return invoke<void>("delete_backup", { backupId });
}

export async function openBackupsFolder(): Promise<void> {
  return invoke<void>("open_backups_folder");
}

export async function listSystemRestorePoints(): Promise<RestorePointInfo[]> {
  return invoke<RestorePointInfo[]>("list_system_restore_points");
}

export async function createRestorePointNow(
  description: string
): Promise<[boolean, string, string]> {
  return invoke<[boolean, string, string]>("create_restore_point_now", {
    description,
  });
}

export async function listActionLogs(): Promise<ActionLogEntry[]> {
  return invoke<ActionLogEntry[]>("list_action_logs");
}

export async function setEventlogBaseline(): Promise<string> {
  return invoke<string>("set_eventlog_baseline");
}

export async function resetEventlogBaseline(): Promise<void> {
  return invoke<void>("reset_eventlog_baseline");
}

export async function exportReportFile(reportJson: string): Promise<string> {
  return invoke<string>("export_report_file", { reportJson });
}

export async function onProgressEvent(
  handler: (event: ProgressEvent) => void
): Promise<UnlistenFn> {
  if (!isTauriRuntime()) {
    return () => {};
  }
  return listen<ProgressEvent>("winmedic://progress", (e) => {
    handler(e.payload);
  });
}

// --- Extended IPC Wrappers ---

export async function openInExplorer(path: string): Promise<void> {
  return invoke<void>("open_in_explorer", { path });
}

export async function runSafeClean(
  createRestorePoint: boolean,
  backupRegistry: boolean
): Promise<FixBatchResult> {
  return invoke<FixBatchResult>("run_safe_clean", {
    createRestorePoint,
    backupRegistry,
  });
}

export async function scanSpaceLens(
  driveRoot?: string | null
): Promise<SpaceLensReport> {
  return invoke<SpaceLensReport>("scan_space_lens", {
    driveRoot: driveRoot ?? null,
  });
}

export async function trashSpaceLensEntry(path: string): Promise<FixItemResult> {
  return invoke<FixItemResult>("trash_space_lens_entry", { path });
}

export async function getNetworkDiagnostics(): Promise<NetworkDiagnosticReport> {
  return invoke<NetworkDiagnosticReport>("get_network_diagnostics");
}

export async function resetNetworkComponent(
  component: NetworkResetComponent
): Promise<FixItemResult> {
  return invoke<FixItemResult>("reset_network_component", { component });
}

export async function scanHardwareHealth(): Promise<HardwareHealthReport> {
  return invoke<HardwareHealthReport>("scan_hardware_health");
}

export async function listStartupItems(): Promise<StartupItem[]> {
  return invoke<StartupItem[]>("list_startup_items");
}

export async function toggleStartupItem(
  id: string,
  enabled: boolean
): Promise<StartupItem> {
  return invoke<StartupItem>("toggle_startup_item", { id, enabled });
}

export async function listIgnoreRules(): Promise<IgnoreRule[]> {
  return invoke<IgnoreRule[]>("list_ignore_rules");
}

export async function addIgnoreRule(
  kind: IgnoreTargetKind,
  pattern: string,
  label: string
): Promise<IgnoreRule> {
  return invoke<IgnoreRule>("add_ignore_rule", { kind, pattern, label });
}

export async function removeIgnoreRule(id: string): Promise<void> {
  return invoke<void>("remove_ignore_rule", { id });
}

export async function getDebugSnapshot(): Promise<DebugSnapshot> {
  return invoke<DebugSnapshot>("get_debug_snapshot");
}

export async function clearDebugBuffers(): Promise<void> {
  return invoke<void>("clear_debug_buffers");
}

export async function setVerboseDebug(enabled: boolean): Promise<boolean> {
  return invoke<boolean>("set_verbose_debug", { enabled });
}

export async function buildAiDebugBundle(
  format: "markdown" | "json"
): Promise<string> {
  return invoke<string>("build_ai_debug_bundle", { format });
}

export async function exportDebugBundleFile(
  content: string,
  ext: string
): Promise<string> {
  return invoke<string>("export_debug_bundle_file", { content, ext });
}

export async function listenDebugEvents(
  handler: (event: DebugStreamEvent) => void
): Promise<UnlistenFn> {
  if (!isTauriRuntime()) {
    return () => {};
  }
  return listen<DebugStreamEvent>("winmedic://debug", (e) => {
    handler(e.payload);
  });
}
