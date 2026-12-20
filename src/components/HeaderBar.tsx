import React from "react";
import {
  Download,
  EyeOff,
  Globe,
  Moon,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Sun,
} from "lucide-react";
import { useI18n } from "../i18n";
import type { NavTab } from "../types/diagnostics";

interface HeaderBarProps {
  activeTab: NavTab;
  isAdmin: boolean;
  hasReport: boolean;
  darkMode: boolean;
  ignoreRulesCount?: number;
  onToggleTheme: () => void;
  onElevate: () => void;
  onExportReport: () => void;
  onRefreshSystem: () => void;
  onOpenIgnoreModal?: () => void;
}

export const HeaderBar: React.FC<HeaderBarProps> = ({
  activeTab,
  isAdmin,
  hasReport,
  darkMode,
  ignoreRulesCount = 0,
  onToggleTheme,
  onElevate,
  onExportReport,
  onRefreshSystem,
  onOpenIgnoreModal,
}) => {
  const { t, toggleLang } = useI18n();

  const tabSubtitle: Record<NavTab, string> = {
    dashboard: t.appTagline,
    core_health: t.categories.core_health_desc,
    registry: t.categories.registry_desc,
    temp_files: t.categories.temp_files_desc,
    deleted_leftovers: t.categories.deleted_leftovers_desc,
    dev_caches: t.categories.dev_caches_desc,
    space_lens: t.spaceLens.subtitle,
    network_doctor: t.networkDoctor.subtitle,
    hardware_health: t.hardwareHealth.subtitle,
    startup_manager: t.startupManager.subtitle,
    backups: t.backups.restorePointsTitle,
    logs: t.logs.subtitle,
    debug: t.debugConsole.subtitle,
  };

  return (
    <header className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-200/80 bg-white/75 px-6 py-3.5 backdrop-blur-xl dark:border-slate-800/80 dark:bg-slate-900/75">
      <div className="min-w-0 max-w-2xl">
        <h2 className="text-lg font-bold text-slate-900 dark:text-white">
          {t.nav[activeTab]}
        </h2>
        <p className="truncate text-xs text-slate-500 dark:text-slate-400">
          {tabSubtitle[activeTab]}
        </p>
      </div>

      <div className="flex flex-wrap items-center gap-2">
        {isAdmin ? (
          <span className="inline-flex items-center gap-1.5 rounded-lg border border-emerald-500/35 bg-emerald-500/10 px-3 py-1.5 text-xs font-semibold text-emerald-700 dark:text-emerald-300">
            <ShieldCheck className="h-3.5 w-3.5" />
            <span>{t.header.adminMode}</span>
          </span>
        ) : (
          <div className="flex items-center gap-1.5">
            <span className="hidden items-center gap-1 rounded-lg border border-slate-300/80 bg-slate-100/80 px-2.5 py-1.5 text-xs font-medium text-slate-600 sm:inline-flex dark:border-slate-700 dark:bg-slate-800/80 dark:text-slate-300">
              {t.header.standardMode}
            </span>
            <button
              onClick={onElevate}
              className="inline-flex items-center gap-1.5 rounded-lg border border-amber-500/40 bg-amber-500/15 px-3 py-1.5 text-xs font-semibold text-amber-700 transition hover:bg-amber-500/25 dark:text-amber-300"
            >
              <ShieldAlert className="h-3.5 w-3.5" />
              <span>{t.header.runAsAdmin}</span>
            </button>
          </div>
        )}

        {onOpenIgnoreModal && (
          <button
            onClick={onOpenIgnoreModal}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-semibold text-slate-700 transition hover:bg-slate-50 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200 dark:hover:bg-slate-700"
          >
            <EyeOff className="h-3.5 w-3.5" />
            <span>{t.header.ignoreList}</span>
            {ignoreRulesCount > 0 && (
              <span className="rounded-full bg-sky-500/15 px-1.5 py-0.5 text-[10px] font-bold text-sky-600 dark:text-sky-300">
                {ignoreRulesCount}
              </span>
            )}
          </button>
        )}

        {hasReport && (
          <button
            onClick={onExportReport}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-semibold text-slate-700 transition hover:bg-slate-50 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200 dark:hover:bg-slate-700"
          >
            <Download className="h-3.5 w-3.5" />
            <span>{t.header.exportReport}</span>
          </button>
        )}

        <button
          onClick={onRefreshSystem}
          title={t.header.refreshSystem}
          className="inline-flex items-center justify-center rounded-lg border border-slate-300 bg-white p-1.5 text-slate-600 transition hover:bg-slate-50 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-300 dark:hover:bg-slate-700"
        >
          <RefreshCw className="h-4 w-4" />
        </button>

        <button
          onClick={onToggleTheme}
          title={darkMode ? t.header.lightMode : t.header.darkMode}
          className="inline-flex items-center justify-center rounded-lg border border-slate-300 bg-white p-1.5 text-slate-600 transition hover:bg-slate-50 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-300 dark:hover:bg-slate-700"
        >
          {darkMode ? <Sun className="h-4 w-4" /> : <Moon className="h-4 w-4" />}
        </button>

        <button
          onClick={toggleLang}
          className="inline-flex items-center gap-1.5 rounded-lg border border-sky-500/30 bg-sky-500/10 px-3 py-1.5 text-xs font-bold text-sky-600 transition hover:bg-sky-500/20 dark:text-sky-300"
        >
          <Globe className="h-3.5 w-3.5" />
          <span>{t.header.switchLang}</span>
        </button>
      </div>
    </header>
  );
};
