import React from "react";
import {
  AlertTriangle,
  ArrowLeft,
  ArrowRight,
  Clock,
  Code2,
  Cpu,
  Database,
  EyeOff,
  FolderSearch,
  HardDrive,
  MemoryStick,
  Monitor,
  Play,
  Power,
  RefreshCw,
  Shield,
  ShieldAlert,
  Sparkles,
  Trash2,
  Wifi,
} from "lucide-react";
import { HealthScoreRing } from "../components/HealthScoreRing";
import { formatBytes, formatDateTime, formatUptime, useI18n } from "../i18n";
import {
  ALL_ISSUE_CATEGORIES,
  type DashboardPageProps,
  type DiagnosticIssue,
  type IssueCategory,
  type NavTab,
} from "../types/diagnostics";

export const DashboardPage: React.FC<DashboardPageProps> = ({
  systemOverview,
  report,
  isBusy,
  deepDism,
  ignoreRulesCount,
  onToggleDeepDism,
  onRunScan,
  onSafeClean,
  onOpenIgnoreModal,
  onNavigate,
  onElevate,
}) => {
  const { t, lang, isRtl, pick } = useI18n();
  const ArrowIcon = isRtl ? ArrowLeft : ArrowRight;

  const issues = report?.issues ?? [];
  const activeIssues = issues.filter((i) => i.status !== "fixed");
  const criticalCount = activeIssues.filter((i) => i.severity === "critical").length;
  const reclaimableBytes = activeIssues.reduce((s, i) => s + i.reclaimable_bytes, 0);
  const safeCleanItems = activeIssues.filter(
    (i) => i.auto_fixable && i.risk_level === "safe"
  );
  const safeCleanBytes = safeCleanItems.reduce((s, i) => s + i.reclaimable_bytes, 0);

  const ramPct =
    systemOverview && systemOverview.total_ram_bytes > 0
      ? Math.round((systemOverview.used_ram_bytes / systemOverview.total_ram_bytes) * 100)
      : 0;

  const driveUsed =
    systemOverview
      ? systemOverview.system_drive_total_bytes - systemOverview.system_drive_free_bytes
      : 0;
  const drivePct =
    systemOverview && systemOverview.system_drive_total_bytes > 0
      ? Math.round((driveUsed / systemOverview.system_drive_total_bytes) * 100)
      : 0;

  const categoryCards: {
    cat: IssueCategory;
    tab: NavTab;
    title: string;
    desc: string;
    icon: React.ReactNode;
    accent: string;
  }[] = [
    {
      cat: "core_health",
      tab: "core_health",
      title: t.nav.core_health,
      desc: t.categories.core_health_desc,
      icon: <Shield className="h-5 w-5" />,
      accent: "from-rose-500/20 to-orange-500/10 text-rose-500 border-rose-500/25",
    },
    {
      cat: "registry",
      tab: "registry",
      title: t.nav.registry,
      desc: t.categories.registry_desc,
      icon: <Database className="h-5 w-5" />,
      accent: "from-amber-500/20 to-yellow-500/10 text-amber-500 border-amber-500/25",
    },
    {
      cat: "temp_files",
      tab: "temp_files",
      title: t.nav.temp_files,
      desc: t.categories.temp_files_desc,
      icon: <HardDrive className="h-5 w-5" />,
      accent: "from-sky-500/20 to-cyan-500/10 text-sky-500 border-sky-500/25",
    },
    {
      cat: "deleted_leftovers",
      tab: "deleted_leftovers",
      title: t.nav.deleted_leftovers,
      desc: t.categories.deleted_leftovers_desc,
      icon: <Trash2 className="h-5 w-5" />,
      accent: "from-violet-500/20 to-purple-500/10 text-violet-500 border-violet-500/25",
    },
    {
      cat: "dev_caches",
      tab: "dev_caches",
      title: t.nav.dev_caches,
      desc: t.categories.dev_caches_desc,
      icon: <Code2 className="h-5 w-5" />,
      accent: "from-cyan-500/20 to-teal-500/10 text-cyan-500 border-cyan-500/25",
    },
  ];

  const v11ToolCards: {
    tab: NavTab;
    title: string;
    desc: string;
    icon: React.ReactNode;
    accent: string;
  }[] = [
    {
      tab: "space_lens",
      title: t.nav.space_lens,
      desc: t.spaceLens.subtitle,
      icon: <FolderSearch className="h-5 w-5" />,
      accent: "from-indigo-500/20 to-sky-500/10 text-indigo-500 border-indigo-500/25",
    },
    {
      tab: "network_doctor",
      title: t.nav.network_doctor,
      desc: t.networkDoctor.subtitle,
      icon: <Wifi className="h-5 w-5" />,
      accent: "from-emerald-500/20 to-teal-500/10 text-emerald-500 border-emerald-500/25",
    },
    {
      tab: "hardware_health",
      title: t.nav.hardware_health,
      desc: t.hardwareHealth.subtitle,
      icon: <Cpu className="h-5 w-5" />,
      accent: "from-amber-500/20 to-orange-500/10 text-amber-500 border-amber-500/25",
    },
    {
      tab: "startup_manager",
      title: t.nav.startup_manager,
      desc: t.startupManager.subtitle,
      icon: <Power className="h-5 w-5" />,
      accent: "from-purple-500/20 to-fuchsia-500/10 text-purple-500 border-purple-500/25",
    },
  ];

  const statsFor = (cat: IssueCategory) => {
    const list: DiagnosticIssue[] = activeIssues.filter((i) => i.category === cat);
    return {
      count: list.length,
      items: list.reduce((s, i) => s + i.item_count, 0),
      bytes: list.reduce((s, i) => s + i.reclaimable_bytes, 0),
    };
  };

  return (
    <div className="space-y-5">
      {/* Important System Banners */}
      {systemOverview && !systemOverview.is_admin && (
        <div className="flex flex-wrap items-center justify-between gap-3 rounded-2xl border border-amber-500/35 bg-amber-500/10 px-4 py-3 text-xs text-amber-800 dark:text-amber-200">
          <div className="flex items-start gap-2.5">
            <ShieldAlert className="mt-0.5 h-4.5 w-4.5 shrink-0 text-amber-500" />
            <p className="leading-relaxed">{t.dashboard.standardUserBanner}</p>
          </div>
          <button
            onClick={onElevate}
            className="shrink-0 rounded-xl bg-amber-500 px-3.5 py-2 font-bold text-slate-950 shadow transition hover:bg-amber-400"
          >
            {t.header.runAsAdmin}
          </button>
        </div>
      )}

      {systemOverview?.pending_reboot && (
        <div className="flex items-center gap-2.5 rounded-2xl border border-sky-500/35 bg-sky-500/10 px-4 py-3 text-xs font-medium text-sky-800 dark:text-sky-200">
          <AlertTriangle className="h-4.5 w-4.5 shrink-0 text-sky-500" />
          <p>{t.dashboard.pendingRebootBanner}</p>
        </div>
      )}

      {/* Hero Health + Action Card */}
      <div className="grid gap-5 lg:grid-cols-12">
        <div className="flex flex-col items-center justify-between gap-5 rounded-3xl border border-slate-200/80 bg-white/90 p-6 shadow-sm lg:col-span-5 dark:border-slate-800 dark:bg-slate-900/80">
          <HealthScoreRing score={report?.health_score ?? null} isScanning={isBusy} />

          <div className="w-full space-y-2.5">
            <button
              disabled={isBusy}
              onClick={() => onRunScan(ALL_ISSUE_CATEGORIES)}
              className="flex w-full items-center justify-center gap-2 rounded-2xl bg-gradient-to-r from-sky-500 to-blue-600 px-6 py-3.5 text-sm font-extrabold text-white shadow-lg shadow-sky-500/25 transition hover:from-sky-400 hover:to-blue-500 disabled:cursor-not-allowed disabled:opacity-60"
            >
              {isBusy ? (
                <RefreshCw className="h-4.5 w-4.5 animate-spin" />
              ) : (
                <Sparkles className="h-4.5 w-4.5" />
              )}
              <span>
                {isBusy
                  ? t.dashboard.scanningBtn
                  : report
                    ? t.dashboard.rescanBtn
                    : t.dashboard.fullScanBtn}
              </span>
            </button>

            {/* 1-Click Safe Clean CTA */}
            <button
              disabled={isBusy}
              onClick={onSafeClean}
              className="flex w-full items-center justify-between gap-2 rounded-2xl border border-emerald-500/40 bg-emerald-500/12 px-4 py-2.5 text-xs font-extrabold text-emerald-700 transition hover:bg-emerald-500/20 disabled:cursor-not-allowed disabled:opacity-55 dark:text-emerald-300"
            >
              <span className="flex items-center gap-2">
                <Sparkles className="h-4 w-4 text-emerald-500" />
                <span>{t.dashboard.safeCleanBtn}</span>
              </span>
              {report ? (
                <span className="rounded-full bg-emerald-500/20 px-2.5 py-0.5 text-[11px] font-bold text-emerald-700 dark:text-emerald-200">
                  {safeCleanItems.length > 0
                    ? `${safeCleanItems.length} • ${formatBytes(safeCleanBytes, lang)}`
                    : t.issues.risk_safe}
                </span>
              ) : (
                <span className="text-[11px] font-semibold opacity-80">
                  {t.issues.risk_safe}
                </span>
              )}
            </button>
            <p className="text-center text-[11px] text-slate-500 dark:text-slate-400">
              {report
                ? safeCleanItems.length > 0
                  ? `${safeCleanItems.length} ${t.dashboard.safeCleanReady}`
                  : t.dashboard.safeCleanNone
                : t.dashboard.safeCleanDesc}
            </p>

            <label className="flex cursor-pointer items-center justify-center gap-2 pt-1 text-xs text-slate-500 dark:text-slate-400">
              <input
                type="checkbox"
                checked={deepDism}
                onChange={(e) => onToggleDeepDism(e.target.checked)}
                className="h-3.5 w-3.5 accent-sky-500"
              />
              <span>{t.dashboard.deepDismLabel}</span>
            </label>

            <div className="flex flex-wrap items-center justify-between gap-2 border-t border-slate-200/70 pt-2.5 text-[11px] text-slate-400 dark:border-slate-800">
              <span>
                {report
                  ? `${t.dashboard.lastScan}: ${formatDateTime(report.scanned_at, lang)} (${(
                      report.duration_ms / 1000
                    ).toFixed(1)}s)`
                  : t.dashboard.notScannedYet}
              </span>
              <button
                type="button"
                onClick={onOpenIgnoreModal}
                className="inline-flex items-center gap-1.5 rounded-lg border border-slate-200 px-2.5 py-1 text-[11px] font-semibold text-slate-600 transition hover:border-sky-500/40 hover:text-sky-600 dark:border-slate-700 dark:text-slate-300 dark:hover:text-sky-400"
              >
                <EyeOff className="h-3.5 w-3.5" />
                <span>{t.dashboard.ignoreListBtn}</span>
                {ignoreRulesCount > 0 && (
                  <span className="rounded-full bg-sky-500/15 px-1.5 py-0.5 text-[10px] font-bold text-sky-600 dark:text-sky-300">
                    {ignoreRulesCount}
                  </span>
                )}
              </button>
            </div>

            {report && (report.ignored_count ?? 0) > 0 && (
              <p className="text-center text-[11px] text-slate-400">
                {report.ignored_count} {t.dashboard.ignoredBadge}
              </p>
            )}
          </div>
        </div>

        {/* Metrics & System Snapshot */}
        <div className="flex flex-col gap-4 lg:col-span-7">
          {/* 3 Highlight KPIs */}
          <div className="grid gap-3 sm:grid-cols-3">
            <div className="rounded-2xl border border-slate-200/80 bg-white/90 p-4 dark:border-slate-800 dark:bg-slate-900/80">
              <p className="text-xs font-medium text-slate-500 dark:text-slate-400">
                {t.dashboard.reclaimableSpace}
              </p>
              <p className="mt-1.5 text-2xl font-extrabold text-sky-500">
                {formatBytes(reclaimableBytes, lang)}
              </p>
            </div>
            <div className="rounded-2xl border border-slate-200/80 bg-white/90 p-4 dark:border-slate-800 dark:bg-slate-900/80">
              <p className="text-xs font-medium text-slate-500 dark:text-slate-400">
                {t.dashboard.issuesFound}
              </p>
              <p className="mt-1.5 text-2xl font-extrabold text-slate-900 dark:text-white">
                {report ? activeIssues.length : "—"}
              </p>
            </div>
            <div className="rounded-2xl border border-slate-200/80 bg-white/90 p-4 dark:border-slate-800 dark:bg-slate-900/80">
              <p className="text-xs font-medium text-slate-500 dark:text-slate-400">
                {t.dashboard.criticalIssues}
              </p>
              <p
                className={`mt-1.5 text-2xl font-extrabold ${
                  criticalCount > 0 ? "text-rose-500" : "text-emerald-500"
                }`}
              >
                {report ? criticalCount : "—"}
              </p>
            </div>
          </div>

          {/* Live System Specs */}
          <div className="flex-1 rounded-2xl border border-slate-200/80 bg-white/90 p-5 dark:border-slate-800 dark:bg-slate-900/80">
            <h3 className="mb-3.5 text-xs font-bold uppercase tracking-wider text-slate-500 dark:text-slate-400">
              {t.dashboard.systemSpecs}
            </h3>
            {systemOverview ? (
              <div className="grid gap-3.5 sm:grid-cols-2">
                <div className="flex items-start gap-2.5">
                  <Monitor className="mt-0.5 h-4 w-4 text-sky-500" />
                  <div className="min-w-0">
                    <p className="text-[11px] text-slate-400">{t.dashboard.osLabel}</p>
                    <p className="ltr-block truncate text-xs font-bold text-slate-800 dark:text-slate-100">
                      {systemOverview.os_name} {systemOverview.os_version}
                    </p>
                    <p className="ltr-block font-mono text-[10px] text-slate-500">
                      Build {systemOverview.os_build} • {systemOverview.hostname}
                    </p>
                  </div>
                </div>

                <div className="flex items-start gap-2.5">
                  <Cpu className="mt-0.5 h-4 w-4 text-violet-500" />
                  <div className="min-w-0">
                    <p className="text-[11px] text-slate-400">{t.dashboard.cpuLabel}</p>
                    <p className="ltr-block truncate text-xs font-bold text-slate-800 dark:text-slate-100">
                      {systemOverview.cpu_brand}
                    </p>
                    <p className="text-[10px] text-slate-500">
                      {systemOverview.cpu_cores} {t.dashboard.cores}
                    </p>
                  </div>
                </div>

                <div className="flex items-start gap-2.5">
                  <MemoryStick className="mt-0.5 h-4 w-4 text-emerald-500" />
                  <div className="min-w-0 flex-1">
                    <div className="flex items-center justify-between text-[11px]">
                      <span className="text-slate-400">{t.dashboard.ramLabel}</span>
                      <span className="font-mono font-bold text-slate-600 dark:text-slate-300">
                        {ramPct}%
                      </span>
                    </div>
                    <div className="mt-1 h-1.5 w-full overflow-hidden rounded-full bg-slate-200 dark:bg-slate-800">
                      <div
                        className="h-full rounded-full bg-emerald-500"
                        style={{ width: `${ramPct}%` }}
                      />
                    </div>
                    <p className="mt-1 text-[10px] text-slate-500">
                      {formatBytes(systemOverview.used_ram_bytes, lang)} {t.dashboard.usedOf}{" "}
                      {formatBytes(systemOverview.total_ram_bytes, lang)}
                    </p>
                  </div>
                </div>

                <div className="flex items-start gap-2.5">
                  <HardDrive className="mt-0.5 h-4 w-4 text-amber-500" />
                  <div className="min-w-0 flex-1">
                    <div className="flex items-center justify-between text-[11px]">
                      <span className="text-slate-400">{t.dashboard.driveCLabel}</span>
                      <span className="font-mono font-bold text-slate-600 dark:text-slate-300">
                        {drivePct}%
                      </span>
                    </div>
                    <div className="mt-1 h-1.5 w-full overflow-hidden rounded-full bg-slate-200 dark:bg-slate-800">
                      <div
                        className={`h-full rounded-full ${
                          drivePct > 88 ? "bg-rose-500" : "bg-sky-500"
                        }`}
                        style={{ width: `${drivePct}%` }}
                      />
                    </div>
                    <p className="mt-1 text-[10px] text-slate-500">
                      {formatBytes(systemOverview.system_drive_free_bytes, lang)}{" "}
                      {t.dashboard.freeOf}{" "}
                      {formatBytes(systemOverview.system_drive_total_bytes, lang)}
                    </p>
                  </div>
                </div>

                <div className="flex items-center gap-2 text-xs text-slate-500 sm:col-span-2">
                  <Clock className="h-3.5 w-3.5 text-slate-400" />
                  <span>
                    {t.dashboard.uptimeLabel}:{" "}
                    <strong className="text-slate-700 dark:text-slate-200">
                      {formatUptime(systemOverview.uptime_seconds, lang)}
                    </strong>
                  </span>
                </div>
              </div>
            ) : (
              <div className="animate-pulse space-y-2">
                <div className="h-4 w-1/2 rounded bg-slate-200 dark:bg-slate-800" />
                <div className="h-4 w-2/3 rounded bg-slate-200 dark:bg-slate-800" />
              </div>
            )}
          </div>
        </div>
      </div>

      {/* Category Module Cards (All 5 Diagnostic/Cleanup Categories) */}
      <div>
        <h3 className="mb-3 text-sm font-bold text-slate-800 dark:text-slate-200">
          {t.dashboard.quickCategoryTitle}
        </h3>
        <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-3">
          {categoryCards.map((card) => {
            const st = statsFor(card.cat);
            return (
              <div
                key={card.cat}
                className="flex flex-col justify-between rounded-2xl border border-slate-200/80 bg-white/90 p-5 transition hover:border-sky-500/40 hover:shadow-md dark:border-slate-800 dark:bg-slate-900/80"
              >
                <div>
                  <div className="flex items-start justify-between gap-3">
                    <div
                      className={`flex h-10 w-10 items-center justify-center rounded-xl border bg-gradient-to-br ${card.accent}`}
                    >
                      {card.icon}
                    </div>
                    {report && (
                      <div className="flex items-center gap-1.5 text-xs">
                        {st.bytes > 0 && (
                          <span className="rounded-lg bg-sky-500/10 px-2 py-0.5 font-bold text-sky-500">
                            {formatBytes(st.bytes, lang)}
                          </span>
                        )}
                        <span className="rounded-lg bg-slate-100 px-2 py-0.5 font-bold text-slate-600 dark:bg-slate-800 dark:text-slate-300">
                          {st.count} {t.issues.itemsCount}
                        </span>
                      </div>
                    )}
                  </div>
                  <h4 className="mt-3 text-base font-bold text-slate-900 dark:text-white">
                    {card.title}
                  </h4>
                  <p className="mt-1 text-xs leading-relaxed text-slate-500 dark:text-slate-400">
                    {card.desc}
                  </p>
                </div>

                <div className="mt-4 flex items-center justify-between gap-2 border-t border-slate-200/70 pt-3 dark:border-slate-800/80">
                  <button
                    disabled={isBusy}
                    onClick={() => onRunScan([card.cat])}
                    className="inline-flex items-center gap-1.5 rounded-xl border border-slate-300 px-3 py-1.5 text-xs font-semibold text-slate-700 transition hover:bg-slate-100 disabled:opacity-50 dark:border-slate-700 dark:text-slate-200 dark:hover:bg-slate-800"
                  >
                    <Play className="h-3.5 w-3.5" />
                    <span>{t.dashboard.scanCategory}</span>
                  </button>
                  <button
                    onClick={() => onNavigate(card.tab)}
                    className="inline-flex items-center gap-1 text-xs font-bold text-sky-600 hover:text-sky-500 dark:text-sky-400"
                  >
                    <span>{t.dashboard.openSection}</span>
                    <ArrowIcon className="h-3.5 w-3.5" />
                  </button>
                </div>
              </div>
            );
          })}
        </div>
      </div>

      {/* Quick Diagnostic & System Tools */}
      <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
        {v11ToolCards.map((tool) => (
          <button
            key={tool.tab}
            onClick={() => onNavigate(tool.tab)}
            className="group flex flex-col justify-between rounded-2xl border border-slate-200/80 bg-white/90 p-4 text-start transition hover:border-sky-500/40 hover:shadow-md dark:border-slate-800 dark:bg-slate-900/80"
          >
            <div>
              <div
                className={`flex h-9 w-9 items-center justify-center rounded-xl border bg-gradient-to-br ${tool.accent}`}
              >
                {tool.icon}
              </div>
              <h4 className="mt-3 text-sm font-bold text-slate-900 dark:text-white">
                {tool.title}
              </h4>
              <p className="mt-1 line-clamp-2 text-[11px] leading-relaxed text-slate-500 dark:text-slate-400">
                {tool.desc}
              </p>
            </div>
            <div className="mt-3 flex items-center gap-1 text-[11px] font-bold text-sky-600 group-hover:text-sky-500 dark:text-sky-400">
              <span>{t.dashboard.openSection}</span>
              <ArrowIcon className="h-3 w-3" />
            </div>
          </button>
        ))}
      </div>

      {/* Top Detected Issues Preview */}
      {activeIssues.length > 0 && (
        <div className="rounded-2xl border border-slate-200/80 bg-white/90 p-5 dark:border-slate-800 dark:bg-slate-900/80">
          <h3 className="mb-3 text-sm font-bold text-slate-900 dark:text-white">
            {t.dashboard.topFindingsTitle}
          </h3>
          <div className="space-y-2">
            {[...activeIssues]
              .sort((a, b) => {
                const rank = (s: string) => (s === "critical" ? 3 : s === "warning" ? 2 : 1);
                return rank(b.severity) - rank(a.severity) || b.reclaimable_bytes - a.reclaimable_bytes;
              })
              .slice(0, 6)
              .map((iss) => (
                <div
                  key={iss.id}
                  className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-slate-200/70 bg-slate-50/70 px-3.5 py-2.5 text-xs dark:border-slate-800 dark:bg-slate-950/60"
                >
                  <div className="min-w-0 flex-1">
                    <div className="flex items-center gap-2">
                      <span
                        className={`h-2 w-2 shrink-0 rounded-full ${
                          iss.severity === "critical"
                            ? "bg-rose-500"
                            : iss.severity === "warning"
                              ? "bg-amber-500"
                              : "bg-sky-500"
                        }`}
                      />
                      <span className="truncate font-bold text-slate-800 dark:text-slate-100">
                        {pick(iss.title_en, iss.title_fa)}
                      </span>
                    </div>
                    <p className="mt-0.5 truncate text-[11px] text-slate-500 dark:text-slate-400">
                      {pick(iss.summary_en, iss.summary_fa)}
                    </p>
                  </div>
                  <div className="flex shrink-0 items-center gap-2.5">
                    {iss.reclaimable_bytes > 0 && (
                      <span className="rounded-lg bg-sky-500/10 px-2 py-0.5 font-mono text-[11px] font-bold text-sky-500">
                        {formatBytes(iss.reclaimable_bytes, lang)}
                      </span>
                    )}
                    <button
                      onClick={() => onNavigate(iss.category)}
                      className="rounded-lg bg-slate-200/80 px-2.5 py-1 font-bold text-slate-700 transition hover:bg-sky-500 hover:text-white dark:bg-slate-800 dark:text-slate-200 dark:hover:bg-sky-500"
                    >
                      {t.dashboard.viewInTab}
                    </button>
                  </div>
                </div>
              ))}
          </div>
        </div>
      )}
    </div>
  );
};
