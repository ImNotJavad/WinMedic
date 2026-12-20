import React, { useMemo, useState } from "react";
import {
  CheckCircle2,
  Clock,
  Code2,
  HardDrive,
  Play,
  RefreshCw,
  RotateCcw,
  Search,
  ShieldAlert,
  ShieldCheck,
  Wrench,
} from "lucide-react";
import { IssueCard } from "../components/IssueCard";
import { formatBytes, formatDateTime, useI18n } from "../i18n";
import type { CategoryIssuesPageProps } from "../types/diagnostics";

export const CategoryIssuesPage: React.FC<CategoryIssuesPageProps> = ({
  category,
  issues,
  hasScannedCategory,
  isBusy,
  isAdmin,
  eventlogBaselineAt,
  selectedIssues,
  selectedSubItemsMap,
  onToggleIssue,
  onToggleSubItem,
  onSetAllSubItems,
  onSelectMode,
  onScanCategory,
  onOpenFixModal,
  onRunStandaloneTool,
  onSetEventlogBaseline,
  onResetEventlogBaseline,
  onElevate,
  onOpenInExplorer,
  onIgnoreIssue,
  onIgnoreItem,
}) => {
  const { t, lang } = useI18n();
  const [search, setSearch] = useState("");

  const catIssues = useMemo(
    () => issues.filter((i) => i.category === category),
    [issues, category]
  );

  const filteredIssues = useMemo(() => {
    const q = search.trim().toLowerCase();
    if (!q) return catIssues;
    return catIssues.filter(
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
  }, [catIssues, search]);

  const selectedInCat = catIssues.filter(
    (i) => selectedIssues.has(i.id) && i.auto_fixable && i.status !== "fixed"
  );
  const totalReclaimable = catIssues
    .filter((i) => i.status !== "fixed")
    .reduce((sum, i) => sum + i.reclaimable_bytes, 0);

  return (
    <div className="space-y-4">
      {/* Category-specific Safety / Toolkit Banners */}
      {category === "core_health" && (
        <div className="space-y-3">
          <div className="rounded-2xl border border-slate-200/80 bg-white/90 p-5 dark:border-slate-800 dark:bg-slate-900/80">
            <div className="mb-3.5">
              <h3 className="text-sm font-bold text-slate-900 dark:text-white">
                {t.coreTools.title}
              </h3>
              <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
                {t.coreTools.subtitle}
              </p>
            </div>
            <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-5">
              {[
                {
                  key: "sfc_scannow",
                  title: t.coreTools.sfcTitle,
                  desc: t.coreTools.sfcDesc,
                  requiresAdmin: true,
                },
                {
                  key: "dism_restore",
                  title: t.coreTools.dismTitle,
                  desc: t.coreTools.dismDesc,
                  requiresAdmin: true,
                },
                {
                  key: "reset_wu",
                  title: t.coreTools.wuTitle,
                  desc: t.coreTools.wuDesc,
                  requiresAdmin: true,
                },
                {
                  key: "archive_clear_eventlogs",
                  title: t.coreTools.evtxClearTitle,
                  desc: t.coreTools.evtxClearDesc,
                  requiresAdmin: true,
                },
                {
                  key: "disk_cleanup",
                  title: t.coreTools.cleanmgrTitle,
                  desc: t.coreTools.cleanmgrDesc,
                  requiresAdmin: false,
                },
              ].map((tool) => {
                const blockedByAdmin = tool.requiresAdmin && !isAdmin;
                return (
                  <div
                    key={tool.key}
                    className="flex flex-col justify-between rounded-xl border border-slate-200/80 bg-slate-50/80 p-3.5 dark:border-slate-800 dark:bg-slate-950/60"
                  >
                    <div>
                      <div className="flex items-start justify-between gap-2">
                        <p className="text-xs font-bold text-slate-800 dark:text-slate-100">
                          {tool.title}
                        </p>
                        {tool.requiresAdmin && (
                          <span className="shrink-0 rounded-full border border-purple-500/30 bg-purple-500/10 px-2 py-0.5 text-[10px] font-bold text-purple-600 dark:text-purple-300">
                            {t.common.adminBadge}
                          </span>
                        )}
                      </div>
                      <p className="mt-1 text-[11px] leading-relaxed text-slate-500 dark:text-slate-400">
                        {tool.desc}
                      </p>
                    </div>
                    {blockedByAdmin ? (
                      <button
                        onClick={onElevate}
                        className="mt-3 inline-flex items-center justify-center gap-1.5 rounded-lg bg-amber-500 px-3 py-1.5 text-xs font-bold text-slate-950 transition hover:bg-amber-400"
                      >
                        <ShieldAlert className="h-3.5 w-3.5" />
                        <span>{t.header.runAsAdmin}</span>
                      </button>
                    ) : (
                      <button
                        disabled={isBusy}
                        onClick={() => onRunStandaloneTool(tool.key)}
                        className="mt-3 inline-flex items-center justify-center gap-1.5 rounded-lg border border-sky-500/35 bg-sky-500/10 px-3 py-1.5 text-xs font-bold text-sky-600 transition hover:bg-sky-500/20 disabled:opacity-50 dark:text-sky-300"
                      >
                        <Play className="h-3 w-3" />
                        <span>{t.coreTools.runTool}</span>
                      </button>
                    )}
                  </div>
                );
              })}
            </div>
          </div>

          {/* Event Log Baseline Filter Bar */}
          <div className="flex flex-wrap items-center justify-between gap-3 rounded-2xl border border-slate-200/80 bg-white/80 px-4 py-3 text-xs dark:border-slate-800 dark:bg-slate-900/70">
            <div className="flex items-center gap-2.5">
              <Clock className="h-4 w-4 text-sky-500" />
              <div>
                <span className="font-bold text-slate-800 dark:text-slate-100">
                  {t.coreTools.baselineBarTitle}:{" "}
                </span>
                <span className="text-slate-600 dark:text-slate-300">
                  {eventlogBaselineAt
                    ? `${t.coreTools.baselineSince} ${formatDateTime(eventlogBaselineAt, lang)}`
                    : t.coreTools.baseline7Days}
                </span>
              </div>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <button
                disabled={isBusy}
                onClick={onSetEventlogBaseline}
                className="inline-flex items-center gap-1.5 rounded-xl border border-emerald-500/35 bg-emerald-500/10 px-3 py-1.5 font-semibold text-emerald-600 transition hover:bg-emerald-500/20 disabled:opacity-50 dark:text-emerald-300"
              >
                <CheckCircle2 className="h-3.5 w-3.5" />
                <span>{t.coreTools.setBaselineBtn}</span>
              </button>
              {eventlogBaselineAt && (
                <button
                  disabled={isBusy}
                  onClick={onResetEventlogBaseline}
                  className="inline-flex items-center gap-1.5 rounded-xl border border-slate-300 px-3 py-1.5 font-semibold text-slate-600 transition hover:bg-slate-100 disabled:opacity-50 dark:border-slate-700 dark:text-slate-300 dark:hover:bg-slate-800"
                >
                  <RotateCcw className="h-3.5 w-3.5" />
                  <span>{t.coreTools.resetBaselineBtn}</span>
                </button>
              )}
            </div>
          </div>
        </div>
      )}

      {category === "registry" && (
        <div className="flex items-start gap-3 rounded-2xl border border-emerald-500/30 bg-emerald-500/10 p-4 text-xs text-emerald-800 dark:text-emerald-200">
          <ShieldCheck className="mt-0.5 h-5 w-5 shrink-0 text-emerald-500" />
          <div>
            <p className="font-bold">{t.registryBanner.title}</p>
            <p className="mt-1 leading-relaxed opacity-90">{t.registryBanner.desc}</p>
          </div>
        </div>
      )}

      {(category === "temp_files" || category === "deleted_leftovers") && (
        <div className="flex flex-wrap items-center justify-between gap-3 rounded-2xl border border-sky-500/30 bg-sky-500/10 p-4 text-xs text-sky-900 dark:text-sky-200">
          <div className="flex items-start gap-3">
            <HardDrive className="mt-0.5 h-5 w-5 shrink-0 text-sky-500" />
            <div>
              <p className="font-bold">{t.tempBanner.title}</p>
              <p className="mt-1 leading-relaxed opacity-90">{t.tempBanner.desc}</p>
            </div>
          </div>
          {totalReclaimable > 0 && (
            <div className="rounded-xl bg-sky-500/20 px-3.5 py-2 text-center">
              <p className="text-[10px] font-semibold opacity-80">
                {t.dashboard.reclaimableSpace}
              </p>
              <p className="text-base font-extrabold text-sky-600 dark:text-sky-300">
                {formatBytes(totalReclaimable, lang)}
              </p>
            </div>
          )}
        </div>
      )}

      {category === "dev_caches" && (
        <div className="flex flex-wrap items-center justify-between gap-3 rounded-2xl border border-cyan-500/30 bg-cyan-500/10 p-4 text-xs text-cyan-900 dark:text-cyan-200">
          <div className="flex items-start gap-3">
            <Code2 className="mt-0.5 h-5 w-5 shrink-0 text-cyan-500" />
            <div>
              <p className="font-bold">{t.devCache.bannerTitle}</p>
              <p className="mt-1 leading-relaxed opacity-90">{t.devCache.bannerDesc}</p>
            </div>
          </div>
          {totalReclaimable > 0 && (
            <div className="rounded-xl bg-cyan-500/20 px-3.5 py-2 text-center">
              <p className="text-[10px] font-semibold opacity-80">
                {t.dashboard.reclaimableSpace}
              </p>
              <p className="text-base font-extrabold text-cyan-600 dark:text-cyan-300">
                {formatBytes(totalReclaimable, lang)}
              </p>
            </div>
          )}
        </div>
      )}

      {/* Action Toolbar */}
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
            onClick={() => onScanCategory(category)}
            className="inline-flex items-center gap-1.5 rounded-xl border border-slate-300 px-3 py-2 text-xs font-semibold text-slate-700 transition hover:bg-slate-100 disabled:opacity-50 dark:border-slate-700 dark:text-slate-200 dark:hover:bg-slate-800"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${isBusy ? "animate-spin" : ""}`} />
            <span>{t.dashboard.scanCategory}</span>
          </button>

          {catIssues.length > 0 && (
            <>
              <button
                onClick={() => onSelectMode(category, "safe")}
                className="rounded-xl border border-emerald-500/35 bg-emerald-500/10 px-3 py-2 text-xs font-semibold text-emerald-600 transition hover:bg-emerald-500/20 dark:text-emerald-300"
              >
                {t.issues.selectSafe}
              </button>
              <button
                onClick={() => onSelectMode(category, "all")}
                className="rounded-xl border border-slate-300 px-3 py-2 text-xs font-semibold text-slate-700 transition hover:bg-slate-100 dark:border-slate-700 dark:text-slate-200 dark:hover:bg-slate-800"
              >
                {t.issues.selectAll}
              </button>
              <button
                onClick={() => onSelectMode(category, "none")}
                className="rounded-xl px-2.5 py-2 text-xs font-semibold text-slate-500 hover:text-slate-800 dark:text-slate-400 dark:hover:text-slate-200"
              >
                {t.issues.clearSelection}
              </button>

              <button
                disabled={isBusy || selectedInCat.length === 0}
                onClick={() => onOpenFixModal(category)}
                className="inline-flex items-center gap-1.5 rounded-xl bg-gradient-to-r from-sky-500 to-blue-600 px-4 py-2 text-xs font-extrabold text-white shadow-md shadow-sky-500/25 transition hover:from-sky-400 hover:to-blue-500 disabled:cursor-not-allowed disabled:opacity-45"
              >
                <Wrench className="h-3.5 w-3.5" />
                <span>
                  {t.issues.fixSelected} ({selectedInCat.length})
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
              onClick={() => onScanCategory(category)}
              className="mt-4 inline-flex items-center gap-2 rounded-xl bg-sky-500 px-5 py-2.5 text-xs font-bold text-white shadow transition hover:bg-sky-400"
            >
              <Play className="h-3.5 w-3.5" />
              <span>{t.dashboard.scanCategory}</span>
            </button>
          )}
        </div>
      )}
    </div>
  );
};
