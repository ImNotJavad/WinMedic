import React, { useMemo, useState } from "react";
import {
  Activity,
  AlertOctagon,
  Bug,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Clock,
  Copy,
  Download,
  FileText,
  FolderOpen,
  RefreshCw,
  Terminal,
  Trash2,
  XCircle,
} from "lucide-react";
import {
  buildAiDebugBundle,
  exportDebugBundleFile,
  isTauriRuntime,
} from "../api/tauri";
import { formatBytes, formatDateTime, useI18n } from "../i18n";
import type { DebugConsolePageProps } from "../types/diagnostics";

type DebugTab = "ipc" | "profiler" | "skipped" | "commands";

export const DebugConsolePage: React.FC<DebugConsolePageProps> = ({
  snapshot,
  onRefreshSnapshot,
  onClearBuffers,
  onToggleVerbose,
  onOpenLogsFolder,
  onNotify,
}) => {
  const { t, lang, pick } = useI18n();
  const [activeTab, setActiveTab] = useState<DebugTab>("ipc");
  const [expandedCmdIds, setExpandedCmdIds] = useState<Set<string>>(new Set());
  const [bundling, setBundling] = useState(false);

  const ipcCalls = snapshot?.ipc_calls ?? [];
  const profilerEntries = snapshot?.profiler_entries ?? [];
  const skippedItems = snapshot?.skipped_items ?? [];
  const commandExecutions = snapshot?.command_executions ?? [];

  const sortedProfiler = useMemo(
    () => [...profilerEntries].sort((a, b) => b.duration_ms - a.duration_ms),
    [profilerEntries]
  );

  const maxProfileDuration = useMemo(
    () => Math.max(1, ...sortedProfiler.map((p) => p.duration_ms)),
    [sortedProfiler]
  );

  const toggleExpandCmd = (id: string) => {
    setExpandedCmdIds((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  };

  const handleCopyBundle = async (format: "markdown" | "json") => {
    if (!isTauriRuntime() || bundling) return;
    setBundling(true);
    try {
      const bundle = await buildAiDebugBundle(format);
      try {
        await navigator.clipboard.writeText(bundle);
        onNotify("success", t.debugConsole.copiedToast);
      } catch {
        const ext = format === "json" ? "json" : "md";
        const savedPath = await exportDebugBundleFile(bundle, ext);
        onNotify(
          "info",
          pick(
            `Clipboard unavailable — debug bundle saved to ${savedPath}`,
            `کلیپ‌بورد در دسترس نبود — فایل دیباگ در مسیر ${savedPath} ذخیره شد.`
          )
        );
      }
    } catch (err) {
      onNotify("error", String(err));
    } finally {
      setBundling(false);
    }
  };

  const handleSaveBundleFile = async () => {
    if (!isTauriRuntime() || bundling) return;
    setBundling(true);
    try {
      const bundle = await buildAiDebugBundle("markdown");
      const savedPath = await exportDebugBundleFile(bundle, "md");
      onNotify(
        "success",
        pick(
          `Sanitized AI Debug Bundle saved to ${savedPath}`,
          `بسته دیباگ در مسیر ${savedPath} ذخیره شد.`
        )
      );
    } catch (err) {
      onNotify("error", String(err));
    } finally {
      setBundling(false);
    }
  };

  const tabs: { id: DebugTab; label: string; count: number; icon: React.ReactNode }[] =
    [
      {
        id: "ipc",
        label: t.debugConsole.tabs.ipc,
        count: ipcCalls.length,
        icon: <Activity className="h-3.5 w-3.5" />,
      },
      {
        id: "profiler",
        label: t.debugConsole.tabs.profiler,
        count: profilerEntries.length,
        icon: <Clock className="h-3.5 w-3.5" />,
      },
      {
        id: "skipped",
        label: t.debugConsole.tabs.skipped,
        count: skippedItems.length,
        icon: <AlertOctagon className="h-3.5 w-3.5" />,
      },
      {
        id: "commands",
        label: t.debugConsole.tabs.commands,
        count: commandExecutions.length,
        icon: <Terminal className="h-3.5 w-3.5" />,
      },
    ];

  return (
    <div className="space-y-4">
      {/* Header & Controls */}
      <div className="rounded-2xl border border-slate-200/80 bg-white/90 p-5 dark:border-slate-800 dark:bg-slate-900/80">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div className="flex items-start gap-3">
            <div className="flex h-11 w-11 shrink-0 items-center justify-center rounded-xl border border-sky-500/25 bg-gradient-to-br from-sky-500/20 to-indigo-500/10 text-sky-500">
              <Bug className="h-5 w-5" />
            </div>
            <div>
              <h3 className="text-base font-bold text-slate-900 dark:text-white">
                {t.debugConsole.title}
              </h3>
              <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
                {t.debugConsole.subtitle}
              </p>
            </div>
          </div>

          {/* Verbose Debug Toggle */}
          <button
            type="button"
            role="switch"
            aria-checked={Boolean(snapshot?.verbose_debug)}
            onClick={() => void onToggleVerbose(!(snapshot?.verbose_debug ?? false))}
            className="inline-flex items-center gap-2.5 rounded-xl border border-slate-200 bg-slate-50 px-3.5 py-2 text-xs font-bold text-slate-700 transition hover:border-sky-500/40 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-200"
          >
            <span
              className={`relative inline-flex h-5 w-9 shrink-0 items-center rounded-full transition-colors ${
                snapshot?.verbose_debug
                  ? "bg-sky-500"
                  : "bg-slate-400 dark:bg-slate-700"
              }`}
            >
              <span
                className={`inline-block h-3.5 w-3.5 transform rounded-full bg-white shadow transition-transform ${
                  snapshot?.verbose_debug
                    ? "ltr:translate-x-4.5 rtl:-translate-x-4.5"
                    : "ltr:translate-x-1 rtl:-translate-x-1"
                }`}
              />
            </span>
            <span>{t.debugConsole.verboseToggle}</span>
          </button>
        </div>

        {/* Action Buttons + Log File Indicator */}
        <div className="mt-4 flex flex-wrap items-center justify-between gap-3 border-t border-slate-200/70 pt-3.5 dark:border-slate-800">
          <div className="flex flex-wrap items-center gap-2">
            <button
              onClick={() => void onRefreshSnapshot()}
              className="inline-flex items-center gap-1.5 rounded-xl border border-slate-300 px-3 py-1.5 text-xs font-semibold text-slate-700 transition hover:bg-slate-100 dark:border-slate-700 dark:text-slate-200 dark:hover:bg-slate-800"
            >
              <RefreshCw className="h-3.5 w-3.5" />
              <span>{t.debugConsole.refreshBtn}</span>
            </button>

            <button
              onClick={() => void onClearBuffers()}
              className="inline-flex items-center gap-1.5 rounded-xl border border-rose-500/30 bg-rose-500/10 px-3 py-1.5 text-xs font-semibold text-rose-600 transition hover:bg-rose-500/20 dark:text-rose-300"
            >
              <Trash2 className="h-3.5 w-3.5" />
              <span>{t.debugConsole.clearBtn}</span>
            </button>

            <button
              disabled={!snapshot?.log_file_path}
              onClick={() => {
                if (snapshot?.log_file_path) onOpenLogsFolder(snapshot.log_file_path);
              }}
              className="inline-flex items-center gap-1.5 rounded-xl border border-slate-300 px-3 py-1.5 text-xs font-semibold text-slate-700 transition hover:bg-slate-100 disabled:opacity-45 dark:border-slate-700 dark:text-slate-200 dark:hover:bg-slate-800"
            >
              <FolderOpen className="h-3.5 w-3.5" />
              <span>{t.debugConsole.openLogsBtn}</span>
            </button>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <button
              disabled={bundling}
              onClick={() => void handleCopyBundle("markdown")}
              className="inline-flex items-center gap-1.5 rounded-xl bg-gradient-to-r from-sky-500 to-indigo-600 px-3.5 py-1.5 text-xs font-bold text-white shadow transition hover:from-sky-400 hover:to-indigo-500 disabled:opacity-50"
            >
              <Copy className="h-3.5 w-3.5" />
              <span>{t.debugConsole.copyMdBtn}</span>
            </button>

            <button
              disabled={bundling}
              onClick={() => void handleCopyBundle("json")}
              className="inline-flex items-center gap-1.5 rounded-xl border border-sky-500/40 bg-sky-500/10 px-3 py-1.5 text-xs font-bold text-sky-700 transition hover:bg-sky-500/20 disabled:opacity-50 dark:text-sky-300"
            >
              <Copy className="h-3.5 w-3.5" />
              <span>{t.debugConsole.copyJsonBtn}</span>
            </button>

            <button
              disabled={bundling}
              onClick={() => void handleSaveBundleFile()}
              className="inline-flex items-center gap-1.5 rounded-xl border border-slate-300 px-3 py-1.5 text-xs font-semibold text-slate-700 transition hover:bg-slate-100 disabled:opacity-50 dark:border-slate-700 dark:text-slate-200 dark:hover:bg-slate-800"
            >
              <Download className="h-3.5 w-3.5" />
              <span>{t.debugConsole.exportFileBtn}</span>
            </button>
          </div>
        </div>

        {/* Log File Status */}
        {snapshot && (
          <div className="mt-3 flex flex-wrap items-center justify-between gap-2 rounded-xl border border-slate-200/70 bg-slate-50/70 px-3.5 py-2 text-[11px] dark:border-slate-800 dark:bg-slate-950/60">
            <div className="flex min-w-0 items-center gap-2">
              <FileText className="h-3.5 w-3.5 shrink-0 text-slate-400" />
              <span className="font-semibold text-slate-500">
                {t.debugConsole.logFileLabel}:
              </span>
              <span className="ltr-block truncate font-mono text-sky-600 dark:text-sky-400">
                {snapshot.log_file_path || "—"}
              </span>
            </div>
            <span className="font-mono font-bold text-slate-600 dark:text-slate-300">
              {formatBytes(snapshot.log_file_size_bytes, lang)}
            </span>
          </div>
        )}
      </div>

      {/* Sub-tabs */}
      <div className="flex flex-wrap gap-2">
        {tabs.map((tab) => {
          const active = activeTab === tab.id;
          return (
            <button
              key={tab.id}
              onClick={() => setActiveTab(tab.id)}
              className={`inline-flex items-center gap-2 rounded-xl px-4 py-2 text-xs font-bold transition ${
                active
                  ? "bg-sky-500 text-white shadow-sm"
                  : "border border-slate-200/80 bg-white text-slate-600 hover:bg-slate-100 dark:border-slate-800 dark:bg-slate-900 dark:text-slate-300 dark:hover:bg-slate-800"
              }`}
            >
              {tab.icon}
              <span>{tab.label}</span>
              <span
                className={`rounded-full px-2 py-0.5 text-[10px] font-extrabold ${
                  active
                    ? "bg-white/20 text-white"
                    : "bg-slate-100 text-slate-600 dark:bg-slate-800 dark:text-slate-300"
                }`}
              >
                {tab.count}
              </span>
            </button>
          );
        })}
      </div>

      {/* Tab Content */}
      <div className="rounded-2xl border border-slate-200/80 bg-white/90 p-4 dark:border-slate-800 dark:bg-slate-900/80">
        {/* 1. IPC Recorder */}
        {activeTab === "ipc" &&
          (ipcCalls.length === 0 ? (
            <div className="rounded-xl border border-dashed border-slate-300 p-8 text-center text-xs text-slate-500 dark:border-slate-800 dark:text-slate-400">
              {t.debugConsole.empty}
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-start text-xs">
                <thead className="border-b border-slate-200/80 text-[11px] font-bold text-slate-500 dark:border-slate-800 dark:text-slate-400">
                  <tr>
                    <th className="px-3 py-2 text-start">{t.debug.colTime}</th>
                    <th className="px-3 py-2 text-start">{t.debugConsole.cols.command}</th>
                    <th className="px-3 py-2 text-start">{t.debugConsole.cols.input}</th>
                    <th className="px-3 py-2 text-start">{t.debugConsole.cols.duration}</th>
                    <th className="px-3 py-2 text-start">{t.debugConsole.cols.status}</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200/60 dark:divide-slate-800/80">
                  {[...ipcCalls].reverse().map((call) => (
                    <tr key={call.id}>
                      <td className="whitespace-nowrap px-3 py-2 text-[11px] text-slate-500">
                        {formatDateTime(call.timestamp, lang)}
                      </td>
                      <td className="px-3 py-2">
                        <span className="ltr-block font-mono font-bold text-sky-600 dark:text-sky-400">
                          {call.command}
                        </span>
                      </td>
                      <td className="max-w-xs px-3 py-2">
                        <span className="ltr-block block truncate font-mono text-[11px] text-slate-600 dark:text-slate-300">
                          {call.input_summary || "—"}
                        </span>
                      </td>
                      <td className="whitespace-nowrap px-3 py-2">
                        <span className="ltr-block font-mono text-[11px] font-bold text-slate-700 dark:text-slate-200">
                          {call.duration_ms} ms
                        </span>
                      </td>
                      <td className="px-3 py-2">
                        {call.success ? (
                          <span className="inline-flex items-center gap-1 rounded-full bg-emerald-500/15 px-2 py-0.5 text-[10px] font-bold text-emerald-600 dark:text-emerald-300">
                            <CheckCircle2 className="h-3 w-3" />
                            {t.debug.statusOk}
                          </span>
                        ) : (
                          <div className="space-y-0.5">
                            <span className="inline-flex items-center gap-1 rounded-full bg-rose-500/15 px-2 py-0.5 text-[10px] font-bold text-rose-600 dark:text-rose-300">
                              <XCircle className="h-3 w-3" />
                              {t.debugConsole.cols.error}
                            </span>
                            {call.error && (
                              <p className="ltr-block max-w-xs truncate font-mono text-[10px] text-rose-500">
                                {call.error}
                              </p>
                            )}
                          </div>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ))}

        {/* 2. Timing Profiler */}
        {activeTab === "profiler" &&
          (sortedProfiler.length === 0 ? (
            <div className="rounded-xl border border-dashed border-slate-300 p-8 text-center text-xs text-slate-500 dark:border-slate-800 dark:text-slate-400">
              {t.debugConsole.empty}
            </div>
          ) : (
            <div className="space-y-2.5">
              {sortedProfiler.map((entry, idx) => {
                const widthPct = Math.max(
                  2,
                  Math.round((entry.duration_ms / maxProfileDuration) * 100)
                );
                return (
                  <div
                    key={`${entry.scanner}_${entry.step}_${entry.timestamp}_${idx}`}
                    className="rounded-xl border border-slate-200/70 bg-slate-50/70 p-3 text-xs dark:border-slate-800 dark:bg-slate-950/60"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="ltr-block rounded bg-sky-500/15 px-2 py-0.5 font-mono text-[11px] font-bold text-sky-600 dark:text-sky-300">
                          {entry.scanner}
                        </span>
                        <span className="ltr-block font-mono font-semibold text-slate-800 dark:text-slate-100">
                          {entry.step}
                        </span>
                      </div>

                      <div className="flex items-center gap-3 text-[11px]">
                        <span className="text-slate-500">
                          {t.debugConsole.cols.items}:{" "}
                          <strong className="text-slate-800 dark:text-slate-100">
                            {entry.items_found}
                          </strong>
                        </span>
                        <span className="ltr-block rounded bg-slate-200/80 px-1.5 py-0.5 font-mono text-[10px] text-slate-600 dark:bg-slate-800 dark:text-slate-300">
                          {entry.thread_name}
                        </span>
                        <span className="ltr-block font-mono font-extrabold text-amber-600 dark:text-amber-300">
                          {entry.duration_ms} ms
                        </span>
                      </div>
                    </div>

                    <div className="mt-2 h-1.5 w-full overflow-hidden rounded-full bg-slate-200 dark:bg-slate-800">
                      <div
                        className="h-full rounded-full bg-gradient-to-r from-sky-500 to-amber-500"
                        style={{ width: `${widthPct}%` }}
                      />
                    </div>
                  </div>
                );
              })}
            </div>
          ))}

        {/* 3. Skipped Files & Keys */}
        {activeTab === "skipped" &&
          (skippedItems.length === 0 ? (
            <div className="rounded-xl border border-dashed border-slate-300 p-8 text-center text-xs text-slate-500 dark:border-slate-800 dark:text-slate-400">
              {t.debugConsole.empty}
            </div>
          ) : (
            <div className="space-y-2.5">
              {[...skippedItems].reverse().map((item, idx) => (
                <div
                  key={`${item.path_or_key}_${item.timestamp}_${idx}`}
                  className="rounded-xl border border-slate-200/70 bg-slate-50/70 p-3.5 text-xs dark:border-slate-800 dark:bg-slate-950/60"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="ltr-block rounded bg-slate-200/80 px-2 py-0.5 font-mono text-[10px] font-bold uppercase text-slate-700 dark:bg-slate-800 dark:text-slate-200">
                        {item.operation}
                      </span>
                      <span className="ltr-block rounded-full border border-rose-500/30 bg-rose-500/15 px-2.5 py-0.5 font-mono text-[11px] font-bold text-rose-600 dark:text-rose-300">
                        {item.os_error_code != null
                          ? `OS Error ${item.os_error_code}: ${item.os_error_message}`
                          : item.os_error_message}
                      </span>
                      {item.scheduled_for_reboot && (
                        <span className="rounded-full border border-sky-500/30 bg-sky-500/15 px-2 py-0.5 text-[10px] font-bold text-sky-600 dark:text-sky-300">
                          {t.debugConsole.cols.rebootScheduled}
                        </span>
                      )}
                    </div>
                    <span className="text-[11px] text-slate-400">
                      {formatDateTime(item.timestamp, lang)}
                    </span>
                  </div>

                  <p className="ltr-block mt-1.5 break-all font-mono text-[11px] text-sky-600 dark:text-sky-400">
                    {item.path_or_key}
                  </p>

                  {item.locking_process && (
                    <p className="mt-1.5 text-[11px] text-slate-600 dark:text-slate-300">
                      {t.debugConsole.cols.lockingProcess}:{" "}
                      <span className="ltr-block font-mono font-bold text-amber-600 dark:text-amber-300">
                        {item.locking_process}
                        {item.locking_pid != null ? ` (PID ${item.locking_pid})` : ""}
                      </span>
                    </p>
                  )}
                </div>
              ))}
            </div>
          ))}

        {/* 4. Raw Tool Outputs */}
        {activeTab === "commands" &&
          (commandExecutions.length === 0 ? (
            <div className="rounded-xl border border-dashed border-slate-300 p-8 text-center text-xs text-slate-500 dark:border-slate-800 dark:text-slate-400">
              {t.debugConsole.empty}
            </div>
          ) : (
            <div className="space-y-2.5">
              {[...commandExecutions].reverse().map((cmd) => {
                const open = expandedCmdIds.has(cmd.id);
                return (
                  <div
                    key={cmd.id}
                    className="rounded-xl border border-slate-200/70 bg-slate-50/70 p-3.5 text-xs dark:border-slate-800 dark:bg-slate-950/60"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="min-w-0 flex-1">
                        <p className="ltr-block truncate font-mono font-bold text-slate-900 dark:text-white">
                          {cmd.program} {cmd.args.join(" ")}
                        </p>
                        <p className="mt-0.5 text-[10px] text-slate-400">
                          {formatDateTime(cmd.timestamp, lang)}
                        </p>
                      </div>

                      <div className="flex shrink-0 items-center gap-2">
                        <span className="ltr-block font-mono text-[11px] font-bold text-slate-500">
                          {cmd.duration_ms} ms
                        </span>
                        <span
                          className={`ltr-block rounded-full border px-2 py-0.5 font-mono text-[10px] font-bold ${
                            cmd.success
                              ? "border-emerald-500/30 bg-emerald-500/15 text-emerald-600 dark:text-emerald-300"
                              : "border-rose-500/30 bg-rose-500/15 text-rose-600 dark:text-rose-300"
                          }`}
                        >
                          {t.debug.exitLabel} {cmd.exit_code}
                        </span>
                        <button
                          onClick={() => toggleExpandCmd(cmd.id)}
                          className="inline-flex items-center gap-1 rounded-lg border border-slate-200 bg-white px-2.5 py-1 text-[11px] font-semibold text-slate-600 hover:bg-slate-100 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-300 dark:hover:bg-slate-800"
                        >
                          {open ? (
                            <ChevronUp className="h-3.5 w-3.5" />
                          ) : (
                            <ChevronDown className="h-3.5 w-3.5" />
                          )}
                        </button>
                      </div>
                    </div>

                    {open && (
                      <div className="mt-3 space-y-2 border-t border-slate-200/70 pt-3 dark:border-slate-800">
                        <div>
                          <p className="mb-1 text-[10px] font-bold uppercase text-slate-500">
                            {t.debugConsole.cols.stdout}
                          </p>
                          <pre className="ltr-block max-h-52 overflow-auto rounded-lg bg-slate-950 p-3 font-mono text-[11px] text-emerald-300">
                            {cmd.stdout || t.debug.emptyOutput}
                          </pre>
                        </div>
                        {cmd.stderr && (
                          <div>
                            <p className="mb-1 text-[10px] font-bold uppercase text-rose-500">
                              {t.debugConsole.cols.stderr}
                            </p>
                            <pre className="ltr-block max-h-40 overflow-auto rounded-lg bg-slate-950 p-3 font-mono text-[11px] text-rose-300">
                              {cmd.stderr}
                            </pre>
                          </div>
                        )}
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          ))}
      </div>
    </div>
  );
};
