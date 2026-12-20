import React, { useEffect, useRef, useState } from "react";
import {
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Loader2,
  Terminal,
  X,
  XCircle,
} from "lucide-react";
import { formatBytes, useI18n } from "../i18n";
import type { FixBatchResult, ProgressEvent } from "../types/diagnostics";

interface LiveExecutionPanelProps {
  activeProgress: ProgressEvent | null;
  liveLogs: string[];
  lastBatchResult: FixBatchResult | null;
  onDismissResult: () => void;
}

export const LiveExecutionPanel: React.FC<LiveExecutionPanelProps> = ({
  activeProgress,
  liveLogs,
  lastBatchResult,
  onDismissResult,
}) => {
  const { t, lang, pick } = useI18n();
  const [showConsole, setShowConsole] = useState(true);
  const consoleRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    if (showConsole && consoleRef.current) {
      consoleRef.current.scrollTop = consoleRef.current.scrollHeight;
    }
  }, [liveLogs, showConsole]);

  if (!activeProgress && !lastBatchResult) return null;

  const stageLabel = activeProgress?.stage
    ? activeProgress.stage.toUpperCase()
    : null;

  return (
    <div className="space-y-3">
      {activeProgress && (
        <div className="overflow-hidden rounded-2xl border border-sky-500/40 bg-sky-500/10 p-4 backdrop-blur">
          <div className="flex items-center justify-between gap-3">
            <div className="flex min-w-0 items-center gap-2.5">
              <Loader2 className="h-5 w-5 shrink-0 animate-spin text-sky-500" />
              <div className="min-w-0">
                <div className="flex flex-wrap items-center gap-2">
                  <p className="text-sm font-bold text-slate-900 dark:text-white">
                    {activeProgress.operation === "scan" ? t.live.scanning : t.live.fixing}
                  </p>
                  {stageLabel && (
                    <span className="ltr-block rounded-md border border-sky-500/30 bg-sky-500/15 px-1.5 py-0.5 font-mono text-[10px] font-bold text-sky-600 dark:text-sky-300">
                      {stageLabel}
                    </span>
                  )}
                </div>
                <p className="truncate text-xs text-slate-600 dark:text-slate-300">
                  {pick(activeProgress.message_en, activeProgress.message_fa)}
                </p>
              </div>
            </div>
            <div className="flex shrink-0 items-center gap-3">
              <span className="ltr-block font-mono text-sm font-extrabold text-sky-600 dark:text-sky-400">
                {Math.min(100, Math.max(0, Math.round(activeProgress.percent)))}%
              </span>
              <button
                onClick={() => setShowConsole((s) => !s)}
                title={t.live.liveLog}
                className="inline-flex items-center gap-1 rounded-lg bg-slate-900/10 px-2.5 py-1 text-xs font-semibold text-slate-700 dark:bg-white/10 dark:text-slate-200"
              >
                <Terminal className="h-3.5 w-3.5" />
                {showConsole ? <ChevronUp className="h-3.5 w-3.5" /> : <ChevronDown className="h-3.5 w-3.5" />}
              </button>
            </div>
          </div>

          <div className="mt-3 h-2.5 w-full overflow-hidden rounded-full bg-slate-200 dark:bg-slate-800">
            <div
              className="h-full rounded-full bg-gradient-to-r from-sky-500 via-cyan-400 to-emerald-400 transition-all duration-200"
              style={{ width: `${Math.min(100, Math.max(3, activeProgress.percent))}%` }}
            />
          </div>

          {showConsole && liveLogs.length > 0 && (
            <div
              ref={consoleRef}
              className="ltr-block mt-3 max-h-40 overflow-y-auto rounded-xl bg-slate-950 p-3 font-mono text-[11px] leading-relaxed text-emerald-300"
            >
              {liveLogs.map((line, i) => (
                <div key={i} className="whitespace-pre-wrap break-all">
                  {line}
                </div>
              ))}
            </div>
          )}
        </div>
      )}

      {!activeProgress && lastBatchResult && (
        <div className="overflow-hidden rounded-2xl border border-emerald-500/35 bg-white/95 p-4 shadow-lg dark:bg-slate-900/95">
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div>
              <h4 className="flex items-center gap-2 text-sm font-bold text-emerald-600 dark:text-emerald-400">
                <CheckCircle2 className="h-4.5 w-4.5" />
                <span>{t.live.completedTitle}</span>
              </h4>
              <p className="mt-1 text-xs text-slate-600 dark:text-slate-300">
                {pick(
                  lastBatchResult.restore_point_message_en,
                  lastBatchResult.restore_point_message_fa
                )}
              </p>
            </div>
            <div className="flex items-center gap-3">
              <div className="flex flex-wrap gap-2 text-xs">
                <span className="rounded-lg bg-emerald-500/15 px-2.5 py-1 font-bold text-emerald-600 dark:text-emerald-300">
                  {t.live.freedTotal}: {formatBytes(lastBatchResult.total_freed_bytes, lang)}
                </span>
                <span className="rounded-lg bg-sky-500/15 px-2.5 py-1 font-bold text-sky-600 dark:text-sky-300">
                  {t.live.itemsFixed}: {lastBatchResult.total_items_fixed}
                </span>
              </div>
              <button
                onClick={onDismissResult}
                className="rounded-lg p-1 text-slate-400 hover:bg-slate-100 dark:hover:bg-slate-800"
                title={t.live.closeSummary}
              >
                <X className="h-4 w-4" />
              </button>
            </div>
          </div>

          <div className="mt-3 max-h-56 space-y-1.5 overflow-y-auto">
            {lastBatchResult.results.map((r) => (
              <div
                key={r.issue_id}
                className="rounded-xl border border-slate-200/70 bg-slate-50 px-3 py-2 text-xs dark:border-slate-800 dark:bg-slate-950/60"
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="flex items-center gap-1.5 font-bold text-slate-800 dark:text-slate-100">
                    {r.success ? (
                      <CheckCircle2 className="h-3.5 w-3.5 text-emerald-500" />
                    ) : (
                      <XCircle className="h-3.5 w-3.5 text-rose-500" />
                    )}
                    {pick(r.title_en, r.title_fa)}
                  </span>
                  {r.freed_bytes > 0 && (
                    <span className="ltr-block font-mono text-[11px] font-semibold text-emerald-500">
                      +{formatBytes(r.freed_bytes, lang)}
                    </span>
                  )}
                </div>
                <p className="mt-1 text-slate-600 dark:text-slate-400">
                  {pick(r.message_en, r.message_fa)}
                </p>
                {r.raw_output && (
                  <pre className="ltr-block mt-1.5 max-h-24 overflow-y-auto rounded-lg bg-slate-900 p-2 font-mono text-[10px] text-slate-300">
                    {r.raw_output}
                  </pre>
                )}
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
};
