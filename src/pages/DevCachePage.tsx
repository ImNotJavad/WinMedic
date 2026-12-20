import React, { useMemo, useState } from "react";
import {
  CheckCircle2,
  Code2,
  Play,
  RefreshCw,
  Search,
  ShieldCheck,
  Trash2,
} from "lucide-react";
import { IssueCard } from "../components/IssueCard";
import { formatBytes, useI18n } from "../i18n";
import type { DevCachePageProps } from "../types/diagnostics";

const DEV_TARGETS = [
  { id: "npm", label: "npm" },
  { id: "cargo", label: "Cargo" },
  { id: "nuget", label: "NuGet" },
  { id: "gradle", label: "Gradle" },
  { id: "pip", label: "pip" },
  { id: "vscode", label: "VS Code" },
];

export const DevCachePage: React.FC<DevCachePageProps> = ({
  issues,
  hasScannedCategory,
  isBusy,
  isAdmin,
  selectedIssues,
  selectedSubItemsMap,
  onToggleIssue,
  onToggleSubItem,
  onSetAllSubItems,
  onSelectMode,
  onScanCategory,
  onOpenFixModal,
  onElevate,
  onOpenInExplorer,
  onIgnoreIssue,
  onIgnoreItem,
}) => {
  const { t, lang } = useI18n();
  const [search, setSearch] = useState("");

  const devIssues = useMemo(
    () => issues.filter((i) => i.category === "dev_caches"),
    [issues]
  );

  const filteredIssues = useMemo(() => {
    const q = search.trim().toLowerCase();
    if (!q) return devIssues;
    return devIssues.filter(
      (i) =>
        i.title_en.toLowerCase().includes(q) ||
        i.title_fa.toLowerCase().includes(q) ||
        i.summary_en.toLowerCase().includes(q) ||
        i.summary_fa.toLowerCase().includes(q) ||
        i.affected_items.some(
          (a) =>
            a.label.toLowerCase().includes(q) ||
            a.path_or_key.toLowerCase().includes(q)
        )
    );
  }, [devIssues, search]);

  const selectedInCat = devIssues.filter(
    (i) => selectedIssues.has(i.id) && i.auto_fixable && i.status !== "fixed"
  );
  const totalReclaimable = devIssues
    .filter((i) => i.status !== "fixed")
    .reduce((sum, i) => sum + i.reclaimable_bytes, 0);

  const sizeForTarget = (targetKey: string) =>
    devIssues
      .filter(
        (i) =>
          i.status !== "fixed" &&
          (i.id.toLowerCase().includes(targetKey) ||
            i.title_en.toLowerCase().includes(targetKey))
      )
      .reduce((sum, i) => sum + i.reclaimable_bytes, 0);

  return (
    <div className="space-y-4">
      {/* Header & Safety Banner */}
      <div className="flex flex-wrap items-center justify-between gap-4 rounded-2xl border border-slate-200/80 bg-white/90 p-5 dark:border-slate-800 dark:bg-slate-900/80">
        <div className="flex items-start gap-3">
          <div className="flex h-11 w-11 shrink-0 items-center justify-center rounded-xl border border-cyan-500/25 bg-gradient-to-br from-cyan-500/20 to-teal-500/10 text-cyan-500">
            <Code2 className="h-5 w-5" />
          </div>
          <div>
            <h3 className="text-base font-bold text-slate-900 dark:text-white">
              {t.devCache.title}
            </h3>
            <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
              {t.devCache.subtitle}
            </p>
          </div>
        </div>

        {totalReclaimable > 0 && (
          <div className="rounded-xl border border-cyan-500/30 bg-cyan-500/10 px-4 py-2 text-center">
            <p className="text-[10px] font-semibold text-cyan-700 dark:text-cyan-300">
              {t.dashboard.reclaimableSpace}
            </p>
            <p className="text-lg font-extrabold text-cyan-600 dark:text-cyan-300">
              {formatBytes(totalReclaimable, lang)}
            </p>
          </div>
        )}
      </div>

      {/* Safety Note */}
      <div className="flex items-start gap-3 rounded-2xl border border-emerald-500/30 bg-emerald-500/10 p-4 text-xs text-emerald-800 dark:text-emerald-200">
        <ShieldCheck className="mt-0.5 h-5 w-5 shrink-0 text-emerald-500" />
        <div>
          <p className="font-bold">{t.devCache.bannerTitle}</p>
          <p className="mt-1 leading-relaxed opacity-90">{t.devCache.bannerDesc}</p>
        </div>
      </div>

      {/* Supported Toolchain Summary Chips */}
      <div className="grid grid-cols-2 gap-2.5 sm:grid-cols-3 lg:grid-cols-6">
        {DEV_TARGETS.map((target) => {
          const bytes = sizeForTarget(target.id);
          return (
            <div
              key={target.id}
              className="rounded-xl border border-slate-200/80 bg-white/90 px-3 py-2.5 text-xs dark:border-slate-800 dark:bg-slate-900/80"
            >
              <p className="ltr-block font-mono font-bold text-slate-800 dark:text-slate-100">
                {target.label}
              </p>
              <p className="mt-1 font-mono text-[11px] font-semibold text-cyan-600 dark:text-cyan-400">
                {hasScannedCategory ? formatBytes(bytes, lang) : "—"}
              </p>
            </div>
          );
        })}
      </div>

      {/* Toolbar */}
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-2xl border border-slate-200/80 bg-white/90 p-3.5 dark:border-slate-800 dark:bg-slate-900/80">
        <div className="relative min-w-56 flex-1">
          <Search className="pointer-events-none absolute top-1/2 start-3 h-4 w-4 -translate-y-1/2 text-slate-400" />
          <input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder={t.issues.searchPlaceholder}
            className="w-full rounded-xl border border-slate-200 bg-slate-50 py-2 ps-9 pe-3 text-xs text-slate-800 outline-none transition focus:border-sky-500 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
          />
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            disabled={isBusy}
            onClick={onScanCategory}
            className="inline-flex items-center gap-1.5 rounded-xl border border-slate-300 px-3 py-2 text-xs font-semibold text-slate-700 transition hover:bg-slate-100 disabled:opacity-50 dark:border-slate-700 dark:text-slate-200 dark:hover:bg-slate-800"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${isBusy ? "animate-spin" : ""}`} />
            <span>{t.devCache.scanBtn}</span>
          </button>

          {devIssues.length > 0 && (
            <>
              <button
                onClick={() => onSelectMode("dev_caches", "safe")}
                className="rounded-xl border border-emerald-500/35 bg-emerald-500/10 px-3 py-2 text-xs font-semibold text-emerald-600 transition hover:bg-emerald-500/20 dark:text-emerald-300"
              >
                {t.issues.selectSafe}
              </button>
              <button
                onClick={() => onSelectMode("dev_caches", "all")}
                className="rounded-xl border border-slate-300 px-3 py-2 text-xs font-semibold text-slate-700 transition hover:bg-slate-100 dark:border-slate-700 dark:text-slate-200 dark:hover:bg-slate-800"
              >
                {t.issues.selectAll}
              </button>
              <button
                onClick={() => onSelectMode("dev_caches", "none")}
                className="rounded-xl px-2.5 py-2 text-xs font-semibold text-slate-500 hover:text-slate-800 dark:text-slate-400 dark:hover:text-slate-200"
              >
                {t.issues.clearSelection}
              </button>
              <button
                disabled={isBusy || selectedInCat.length === 0}
                onClick={onOpenFixModal}
                className="inline-flex items-center gap-1.5 rounded-xl bg-gradient-to-r from-cyan-500 to-sky-600 px-4 py-2 text-xs font-extrabold text-white shadow-md shadow-cyan-500/25 transition hover:from-cyan-400 hover:to-sky-500 disabled:cursor-not-allowed disabled:opacity-45"
              >
                <Trash2 className="h-3.5 w-3.5" />
                <span>
                  {t.devCache.cleanSelectedBtn} ({selectedInCat.length})
                </span>
              </button>
            </>
          )}
        </div>
      </div>

      {/* Issues List */}
      {filteredIssues.length > 0 ? (
        <div className="space-y-3">
          {filteredIssues.map((issue) => (
            <IssueCard
              key={issue.id}
              issue={issue}
              checked={selectedIssues.has(issue.id)}
              onToggleIssue={onToggleIssue}
              selectedSubItems={selectedSubItemsMap[issue.id] ?? new Set()}
              onToggleSubItem={onToggleSubItem}
              onSetAllSubItems={onSetAllSubItems}
              isAdmin={isAdmin}
              onElevate={onElevate}
              onOpenInExplorer={onOpenInExplorer}
              onIgnoreIssue={onIgnoreIssue}
              onIgnoreItem={onIgnoreItem}
            />
          ))}
        </div>
      ) : (
        <div className="flex flex-col items-center justify-center rounded-3xl border border-dashed border-slate-300 bg-white/60 px-6 py-14 text-center dark:border-slate-800 dark:bg-slate-900/50">
          <CheckCircle2 className="h-10 w-10 text-emerald-500/80" />
          <p className="mt-3 text-sm font-bold text-slate-700 dark:text-slate-200">
            {hasScannedCategory ? t.issues.allClean : t.issues.noIssuesYet}
          </p>
          {!hasScannedCategory && (
            <button
              disabled={isBusy}
              onClick={onScanCategory}
              className="mt-4 inline-flex items-center gap-2 rounded-xl bg-sky-500 px-5 py-2.5 text-xs font-bold text-white shadow transition hover:bg-sky-400"
            >
              <Play className="h-3.5 w-3.5" />
              <span>{t.devCache.scanBtn}</span>
            </button>
          )}
        </div>
      )}
    </div>
  );
};
