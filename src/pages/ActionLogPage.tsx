import React, { useState } from "react";
import { CheckCircle2, ChevronDown, ChevronUp, FileClock, XCircle } from "lucide-react";
import { formatBytes, formatDateTime, useI18n } from "../i18n";
import type { ActionLogEntry } from "../types/diagnostics";

interface ActionLogPageProps {
  logs: ActionLogEntry[];
}

export const ActionLogPage: React.FC<ActionLogPageProps> = ({ logs }) => {
  const { t, lang, pick } = useI18n();
  const [expandedId, setExpandedId] = useState<string | null>(null);

  return (
    <div className="space-y-4">
      <div className="rounded-2xl border border-slate-200/80 bg-white/90 p-5 dark:border-slate-800 dark:bg-slate-900/80">
        <div className="flex items-center gap-2.5">
          <FileClock className="h-5 w-5 text-sky-500" />
          <div>
            <h3 className="text-sm font-bold text-slate-900 dark:text-white">
              {t.logs.title}
            </h3>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              {t.logs.subtitle}
            </p>
          </div>
        </div>

        <div className="mt-4 space-y-2.5">
          {logs.length === 0 ? (
            <p className="rounded-xl border border-dashed border-slate-300 p-8 text-center text-xs text-slate-500 dark:border-slate-800 dark:text-slate-400">
              {t.logs.noLogs}
            </p>
          ) : (
            logs.map((entry) => {
              const open = expandedId === entry.id;
              return (
                <div
                  key={entry.id}
                  className="rounded-xl border border-slate-200/70 bg-slate-50/70 p-3.5 text-xs dark:border-slate-800 dark:bg-slate-950/60"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center gap-2">
                      {entry.success ? (
                        <CheckCircle2 className="h-4 w-4 shrink-0 text-emerald-500" />
                      ) : (
                        <XCircle className="h-4 w-4 shrink-0 text-rose-500" />
                      )}
                      <span className="font-bold text-slate-800 dark:text-slate-100">
                        {pick(entry.summary_en, entry.summary_fa)}
                      </span>
                    </div>
                    <span className="text-[11px] text-slate-500">
                      {formatDateTime(entry.timestamp, lang)}
                    </span>
                  </div>

                  <div className="mt-2 flex flex-wrap items-center gap-3 text-[11px] text-slate-500">
                    <span className="rounded bg-slate-200/70 px-2 py-0.5 font-mono uppercase dark:bg-slate-800">
                      {entry.action_type}
                    </span>
                    {entry.freed_bytes > 0 && (
                      <span className="font-semibold text-emerald-500">
                        {t.logs.freed}: {formatBytes(entry.freed_bytes, lang)}
                      </span>
                    )}
                    <span>
                      {entry.items_affected} {t.logs.affected}
                    </span>
                    {entry.details && (
                      <button
                        onClick={() => setExpandedId(open ? null : entry.id)}
                        className="ms-auto inline-flex items-center gap-1 font-semibold text-sky-500 hover:underline"
                      >
                        <span>{t.logs.showRaw}</span>
                        {open ? (
                          <ChevronUp className="h-3.5 w-3.5" />
                        ) : (
                          <ChevronDown className="h-3.5 w-3.5" />
                        )}
                      </button>
                    )}
                  </div>

                  {open && entry.details && (
                    <pre className="ltr-block mt-2.5 max-h-48 overflow-y-auto rounded-lg bg-slate-950 p-3 font-mono text-[11px] text-slate-300">
                      {entry.details}
                    </pre>
                  )}
                </div>
              );
            })
          )}
        </div>
      </div>
    </div>
  );
};
