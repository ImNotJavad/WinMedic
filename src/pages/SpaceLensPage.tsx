import React, { useState } from "react";
import {
  Clock,
  EyeOff,
  File,
  Folder,
  FolderOpen,
  FolderSearch,
  HardDrive,
  RefreshCw,
  Trash2,
  X,
} from "lucide-react";
import { formatBytes, formatDateTime, useI18n } from "../i18n";
import { isTauriRuntime, scanSpaceLens, trashSpaceLensEntry } from "../api/tauri";
import type {
  SpaceLensEntry,
  SpaceLensPageProps,
  SpaceLensReport,
} from "../types/diagnostics";

export const SpaceLensPage: React.FC<SpaceLensPageProps> = ({
  isBusy,
  onOpenInExplorer,
  onIgnorePath,
  onRefreshAfterAction,
  onNotify,
}) => {
  const { t, lang, pick } = useI18n();
  const [report, setReport] = useState<SpaceLensReport | null>(null);
  const [scanning, setScanning] = useState(false);
  const [viewTab, setViewTab] = useState<"both" | "folders" | "files">("both");
  const [confirmEntry, setConfirmEntry] = useState<SpaceLensEntry | null>(null);
  const [trashingPath, setTrashingPath] = useState<string | null>(null);

  const busy = isBusy || scanning || trashingPath !== null;

  const runScan = async () => {
    if (!isTauriRuntime()) {
      onNotify(
        "info",
        pick(
          "Please run inside the WinMedic desktop window (Tauri) to analyze drive C:.",
          "برای تحلیل فضای درایو C: برنامه را در محیط دسکتاپ WinMedic اجرا کنید."
        )
      );
      return;
    }
    setScanning(true);
    try {
      const res = await scanSpaceLens("C:\\");
      setReport(res);
    } catch (err) {
      onNotify("error", String(err));
    } finally {
      setScanning(false);
    }
  };

  const handleConfirmTrash = async () => {
    if (!confirmEntry) return;
    const target = confirmEntry;
    setConfirmEntry(null);
    setTrashingPath(target.path);
    try {
      const res = await trashSpaceLensEntry(target.path);
      onNotify(
        res.success ? "success" : "error",
        pick(res.message_en, res.message_fa)
      );
      if (res.success) {
        await onRefreshAfterAction();
        const refreshed = await scanSpaceLens("C:\\");
        setReport(refreshed);
      }
    } catch (err) {
      onNotify("error", String(err));
    } finally {
      setTrashingPath(null);
    }
  };

  const handleIgnore = async (entry: SpaceLensEntry) => {
    await onIgnorePath(entry.path, entry.name || entry.path);
    setReport((prev) => {
      if (!prev) return prev;
      const norm = (p: string) => p.replace(/\//g, "\\").replace(/\\+$/, "").toLowerCase();
      const target = norm(entry.path);
      const keep = (e: SpaceLensEntry) => {
        const ep = norm(e.path);
        return ep !== target && !ep.startsWith(`${target}\\`);
      };
      return {
        ...prev,
        top_folders: prev.top_folders.filter(keep),
        top_files: prev.top_files.filter(keep),
      };
    });
  };

  const usedBytes = report ? Math.max(0, report.total_bytes - report.free_bytes) : 0;
  const usedPct =
    report && report.total_bytes > 0
      ? Math.min(100, Math.round((usedBytes / report.total_bytes) * 100))
      : 0;

  const renderList = (
    title: string,
    entries: SpaceLensEntry[],
    icon: React.ReactNode
  ) => (
    <div className="rounded-2xl border border-slate-200/80 bg-white/90 p-5 dark:border-slate-800 dark:bg-slate-900/80">
      <div className="mb-3.5 flex items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          {icon}
          <h4 className="text-sm font-bold text-slate-900 dark:text-white">{title}</h4>
        </div>
        <span className="rounded-full bg-slate-100 px-2.5 py-0.5 text-[11px] font-bold text-slate-600 dark:bg-slate-800 dark:text-slate-300">
          {entries.length}
        </span>
      </div>

      {entries.length === 0 ? (
        <div className="rounded-xl border border-dashed border-slate-300 p-6 text-center text-xs text-slate-500 dark:border-slate-800 dark:text-slate-400">
          {t.spaceLens.noEntries}
        </div>
      ) : (
        <div className="space-y-2.5">
          {entries.map((entry, idx) => {
            const pct = Math.max(0, Math.min(100, entry.percent_of_drive));
            return (
              <div
                key={entry.path}
                className="rounded-xl border border-slate-200/70 bg-slate-50/70 p-3 text-xs transition hover:border-sky-500/35 dark:border-slate-800 dark:bg-slate-950/60"
              >
                <div className="flex flex-wrap items-start justify-between gap-2">
                  <div className="flex min-w-0 flex-1 items-start gap-2.5">
                    <span className="flex h-6 w-6 shrink-0 items-center justify-center rounded-lg bg-slate-200/80 font-mono text-[11px] font-bold text-slate-700 dark:bg-slate-800 dark:text-slate-200">
                      {idx + 1}
                    </span>
                    <div className="min-w-0 flex-1">
                      <p className="ltr-block truncate font-bold text-slate-900 dark:text-white">
                        {entry.name}
                      </p>
                      <p className="ltr-block mt-0.5 truncate font-mono text-[11px] text-sky-600 dark:text-sky-400">
                        {entry.path}
                      </p>
                    </div>
                  </div>

                  <div className="flex shrink-0 items-center gap-2">
                    <span className="rounded-lg bg-sky-500/12 px-2.5 py-1 font-mono text-xs font-extrabold text-sky-600 dark:text-sky-300">
                      {formatBytes(entry.size_bytes, lang)}
                    </span>
                    <span className="ltr-block w-14 text-end font-mono text-[11px] font-bold text-slate-500 dark:text-slate-400">
                      {pct.toFixed(1)}%
                    </span>
                  </div>
                </div>

                {/* Proportional Drive Bar */}
                <div className="mt-2 h-1.5 w-full overflow-hidden rounded-full bg-slate-200 dark:bg-slate-800">
                  <div
                    className={`h-full rounded-full ${
                      entry.is_dir
                        ? "bg-gradient-to-r from-indigo-500 to-sky-500"
                        : "bg-gradient-to-r from-amber-500 to-orange-500"
                    }`}
                    style={{ width: `${Math.max(2, pct)}%` }}
                  />
                </div>

                <div className="mt-2.5 flex flex-wrap items-center justify-between gap-2 text-[11px] text-slate-500 dark:text-slate-400">
                  <div className="flex flex-wrap items-center gap-3">
                    {entry.item_count != null && (
                      <span>
                        {entry.item_count.toLocaleString()} {t.spaceLens.itemsUnit}
                      </span>
                    )}
                    {entry.last_modified && (
                      <span className="inline-flex items-center gap-1">
                        <Clock className="h-3 w-3" />
                        {formatDateTime(entry.last_modified, lang)}
                      </span>
                    )}
                  </div>

                  <div className="flex flex-wrap items-center gap-1.5">
                    <button
                      onClick={() => onOpenInExplorer(entry.path)}
                      className="inline-flex items-center gap-1 rounded-lg border border-slate-200 bg-white px-2.5 py-1 font-semibold text-slate-700 transition hover:border-sky-500/40 hover:text-sky-600 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200 dark:hover:text-sky-400"
                    >
                      <FolderOpen className="h-3 w-3" />
                      <span>{t.spaceLens.openExplorer}</span>
                    </button>

                    <button
                      disabled={busy}
                      onClick={() => void handleIgnore(entry)}
                      className="inline-flex items-center gap-1 rounded-lg border border-slate-200 bg-white px-2.5 py-1 font-semibold text-slate-600 transition hover:border-slate-300 hover:text-slate-800 disabled:opacity-50 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-300 dark:hover:text-white"
                    >
                      <EyeOff className="h-3 w-3" />
                      <span>{t.spaceLens.ignorePath}</span>
                    </button>

                    <button
                      disabled={busy}
                      onClick={() => setConfirmEntry(entry)}
                      className="inline-flex items-center gap-1 rounded-lg border border-rose-500/35 bg-rose-500/10 px-2.5 py-1 font-semibold text-rose-600 transition hover:bg-rose-500/20 disabled:opacity-50 dark:text-rose-300"
                    >
                      <Trash2 className="h-3 w-3" />
                      <span>{t.spaceLens.moveToTrash}</span>
                    </button>
                  </div>
                </div>
              </div>
            );
          })}
        </div>
      )}
    </div>
  );

  return (
    <div className="space-y-5">
      {/* Header Card */}
      <div className="flex flex-wrap items-center justify-between gap-4 rounded-2xl border border-slate-200/80 bg-white/90 p-5 dark:border-slate-800 dark:bg-slate-900/80">
        <div className="flex items-start gap-3">
          <div className="flex h-11 w-11 shrink-0 items-center justify-center rounded-xl border border-indigo-500/25 bg-gradient-to-br from-indigo-500/20 to-sky-500/10 text-indigo-500">
            <FolderSearch className="h-5 w-5" />
          </div>
          <div>
            <h3 className="text-base font-bold text-slate-900 dark:text-white">
              {t.spaceLens.title}
            </h3>
            <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
              {t.spaceLens.subtitle}
            </p>
          </div>
        </div>

        <button
          disabled={busy}
          onClick={() => void runScan()}
          className="inline-flex items-center gap-2 rounded-xl bg-gradient-to-r from-sky-500 to-indigo-600 px-5 py-2.5 text-xs font-extrabold text-white shadow-md shadow-sky-500/25 transition hover:from-sky-400 hover:to-indigo-500 disabled:cursor-not-allowed disabled:opacity-55"
        >
          <RefreshCw className={`h-4 w-4 ${scanning ? "animate-spin" : ""}`} />
          <span>
            {scanning
              ? t.spaceLens.scanningBtn
              : report
                ? t.spaceLens.rescanBtn
                : t.spaceLens.scanBtn}
          </span>
        </button>
      </div>

      {/* Drive Overview & Stats */}
      {report ? (
        <>
          <div className="rounded-2xl border border-slate-200/80 bg-white/90 p-5 dark:border-slate-800 dark:bg-slate-900/80">
            <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2 text-xs font-bold text-slate-800 dark:text-slate-100">
                <HardDrive className="h-4 w-4 text-sky-500" />
                <span className="ltr-block font-mono">{report.drive_root}</span>
              </div>
              <span className="ltr-block font-mono text-xs font-bold text-slate-600 dark:text-slate-300">
                {usedPct}%
              </span>
            </div>

            <div className="h-2.5 w-full overflow-hidden rounded-full bg-slate-200 dark:bg-slate-800">
              <div
                className={`h-full rounded-full transition-all ${
                  usedPct > 88 ? "bg-rose-500" : "bg-gradient-to-r from-sky-500 to-indigo-500"
                }`}
                style={{ width: `${usedPct}%` }}
              />
            </div>

            <div className="mt-4 grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
              <div className="rounded-xl border border-slate-200/70 bg-slate-50/70 p-3 dark:border-slate-800 dark:bg-slate-950/60">
                <p className="text-[11px] text-slate-500">{t.spaceLens.totalSpace}</p>
                <p className="mt-1 text-base font-extrabold text-slate-900 dark:text-white">
                  {formatBytes(report.total_bytes, lang)}
                </p>
              </div>
              <div className="rounded-xl border border-slate-200/70 bg-slate-50/70 p-3 dark:border-slate-800 dark:bg-slate-950/60">
                <p className="text-[11px] text-slate-500">{t.spaceLens.freeSpace}</p>
                <p className="mt-1 text-base font-extrabold text-emerald-500">
                  {formatBytes(report.free_bytes, lang)}
                </p>
              </div>
              <div className="rounded-xl border border-slate-200/70 bg-slate-50/70 p-3 dark:border-slate-800 dark:bg-slate-950/60">
                <p className="text-[11px] text-slate-500">{t.spaceLens.scannedSummary}</p>
                <p className="mt-1 text-sm font-bold text-slate-800 dark:text-slate-100">
                  {report.scanned_files.toLocaleString()} / {report.scanned_dirs.toLocaleString()}
                </p>
              </div>
              <div className="rounded-xl border border-slate-200/70 bg-slate-50/70 p-3 dark:border-slate-800 dark:bg-slate-950/60">
                <p className="text-[11px] text-slate-500">
                  {t.spaceLens.scanDuration} • {t.spaceLens.skippedEntries}
                </p>
                <p className="mt-1 text-sm font-bold text-slate-800 dark:text-slate-100">
                  {(report.duration_ms / 1000).toFixed(2)}s •{" "}
                  <span className="text-amber-500">
                    {report.skipped_entries.toLocaleString()}
                  </span>
                </p>
              </div>
            </div>
          </div>

          {/* View Switcher */}
          <div className="flex flex-wrap items-center gap-2">
            {(
              [
                { id: "both", label: `${t.spaceLens.topFolders} + ${t.spaceLens.topFiles}` },
                { id: "folders", label: t.spaceLens.topFolders },
                { id: "files", label: t.spaceLens.topFiles },
              ] as const
            ).map((tab) => (
              <button
                key={tab.id}
                onClick={() => setViewTab(tab.id)}
                className={`rounded-xl px-3.5 py-2 text-xs font-bold transition ${
                  viewTab === tab.id
                    ? "bg-sky-500 text-white shadow-sm"
                    : "border border-slate-200/80 bg-white text-slate-600 hover:bg-slate-100 dark:border-slate-800 dark:bg-slate-900 dark:text-slate-300 dark:hover:bg-slate-800"
                }`}
              >
                {tab.label}
              </button>
            ))}
          </div>

          {/* Top 15 Folders & Top 15 Files */}
          <div
            className={`grid gap-5 ${
              viewTab === "both" ? "xl:grid-cols-2" : "grid-cols-1"
            }`}
          >
            {(viewTab === "both" || viewTab === "folders") &&
              renderList(
                t.spaceLens.topFolders,
                report.top_folders,
                <Folder className="h-4.5 w-4.5 text-indigo-500" />
              )}

            {(viewTab === "both" || viewTab === "files") &&
              renderList(
                t.spaceLens.topFiles,
                report.top_files,
                <File className="h-4.5 w-4.5 text-amber-500" />
              )}
          </div>
        </>
      ) : (
        <div className="flex flex-col items-center justify-center rounded-3xl border border-dashed border-slate-300 bg-white/60 px-6 py-16 text-center dark:border-slate-800 dark:bg-slate-900/50">
          <FolderSearch className="h-11 w-11 text-indigo-500/80" />
          <p className="mt-3 max-w-md text-sm font-bold text-slate-700 dark:text-slate-200">
            {t.spaceLens.empty}
          </p>
          <button
            disabled={busy}
            onClick={() => void runScan()}
            className="mt-4 inline-flex items-center gap-2 rounded-xl bg-sky-500 px-5 py-2.5 text-xs font-bold text-white shadow transition hover:bg-sky-400 disabled:opacity-50"
          >
            <FolderSearch className="h-4 w-4" />
            <span>{t.spaceLens.scanBtn}</span>
          </button>
        </div>
      )}

      {/* Safe Trash Confirmation Modal */}
      {confirmEntry && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/70 p-4 backdrop-blur-sm">
          <div className="w-full max-w-md overflow-hidden rounded-2xl border border-slate-200 bg-white shadow-2xl dark:border-slate-700 dark:bg-slate-900">
            <div className="flex items-center justify-between border-b border-slate-200/80 px-5 py-3.5 dark:border-slate-800">
              <div className="flex items-center gap-2.5">
                <Trash2 className="h-5 w-5 text-rose-500" />
                <h4 className="text-sm font-bold text-slate-900 dark:text-white">
                  {t.spaceLens.moveToTrash}
                </h4>
              </div>
              <button
                onClick={() => setConfirmEntry(null)}
                className="rounded-lg p-1 text-slate-400 hover:bg-slate-100 dark:hover:bg-slate-800"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            <div className="space-y-3 p-5 text-xs">
              <p className="leading-relaxed text-slate-600 dark:text-slate-300">
                {t.spaceLens.confirmTrash}
              </p>
              <div className="rounded-xl border border-slate-200/80 bg-slate-50 p-3 dark:border-slate-800 dark:bg-slate-950">
                <p className="ltr-block truncate font-bold text-slate-900 dark:text-white">
                  {confirmEntry.name}
                </p>
                <p className="ltr-block mt-1 break-all font-mono text-[11px] text-sky-600 dark:text-sky-400">
                  {confirmEntry.path}
                </p>
                <p className="mt-1.5 font-mono text-[11px] font-bold text-slate-500">
                  {formatBytes(confirmEntry.size_bytes, lang)}
                </p>
              </div>
            </div>

            <div className="flex items-center justify-end gap-2 border-t border-slate-200/80 px-5 py-3.5 dark:border-slate-800">
              <button
                onClick={() => setConfirmEntry(null)}
                className="rounded-xl border border-slate-300 px-4 py-2 text-xs font-semibold text-slate-700 hover:bg-slate-100 dark:border-slate-700 dark:text-slate-300 dark:hover:bg-slate-800"
              >
                {t.modal.cancel}
              </button>
              <button
                onClick={() => void handleConfirmTrash()}
                className="inline-flex items-center gap-1.5 rounded-xl bg-rose-600 px-4 py-2 text-xs font-bold text-white shadow transition hover:bg-rose-500"
              >
                <Trash2 className="h-3.5 w-3.5" />
                <span>{t.spaceLens.moveToTrash}</span>
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
