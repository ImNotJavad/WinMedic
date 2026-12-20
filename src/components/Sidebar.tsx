import React from "react";
import {
  Activity,
  Bug,
  Code2,
  Cpu,
  Database,
  EyeOff,
  FileClock,
  FolderSearch,
  HardDrive,
  History,
  Power,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Trash2,
  Wifi,
} from "lucide-react";
import { useI18n } from "../i18n";
import type { DiagnosticIssue, NavTab } from "../types/diagnostics";

interface SidebarProps {
  activeTab: NavTab;
  onSelectTab: (tab: NavTab) => void;
  issues: DiagnosticIssue[];
  isAdmin: boolean;
  backupsCount: number;
  ignoreRulesCount?: number;
  onOpenIgnoreModal?: () => void;
}

interface NavItemDef {
  id: NavTab;
  label: string;
  icon: React.ReactNode;
  badge?: number;
  badgeColor?: string;
}

interface NavGroupDef {
  title: string;
  items: NavItemDef[];
}

export const Sidebar: React.FC<SidebarProps> = ({
  activeTab,
  onSelectTab,
  issues,
  isAdmin,
  backupsCount,
  ignoreRulesCount = 0,
  onOpenIgnoreModal,
}) => {
  const { t } = useI18n();

  const countFor = (cat: DiagnosticIssue["category"]) =>
    issues.filter((i) => i.category === cat && i.status !== "fixed").length;

  const navGroups: NavGroupDef[] = [
    {
      title: t.navGroups.overview,
      items: [
        {
          id: "dashboard",
          label: t.nav.dashboard,
          icon: <Activity className="h-4 w-4" />,
        },
      ],
    },
    {
      title: t.navGroups.cleaners,
      items: [
        {
          id: "core_health",
          label: t.nav.core_health,
          icon: <Shield className="h-4 w-4" />,
          badge: countFor("core_health"),
          badgeColor: "bg-rose-500/20 text-rose-500 dark:text-rose-400 border-rose-500/30",
        },
        {
          id: "registry",
          label: t.nav.registry,
          icon: <Database className="h-4 w-4" />,
          badge: countFor("registry"),
          badgeColor: "bg-amber-500/20 text-amber-600 dark:text-amber-400 border-amber-500/30",
        },
        {
          id: "temp_files",
          label: t.nav.temp_files,
          icon: <HardDrive className="h-4 w-4" />,
          badge: countFor("temp_files"),
          badgeColor: "bg-sky-500/20 text-sky-600 dark:text-sky-400 border-sky-500/30",
        },
        {
          id: "deleted_leftovers",
          label: t.nav.deleted_leftovers,
          icon: <Trash2 className="h-4 w-4" />,
          badge: countFor("deleted_leftovers"),
          badgeColor: "bg-violet-500/20 text-violet-600 dark:text-violet-400 border-violet-500/30",
        },
        {
          id: "dev_caches",
          label: t.nav.dev_caches,
          icon: <Code2 className="h-4 w-4" />,
          badge: countFor("dev_caches"),
          badgeColor: "bg-cyan-500/20 text-cyan-600 dark:text-cyan-400 border-cyan-500/30",
        },
        {
          id: "space_lens",
          label: t.nav.space_lens,
          icon: <FolderSearch className="h-4 w-4" />,
        },
      ],
    },
    {
      title: t.navGroups.diagnostics,
      items: [
        {
          id: "network_doctor",
          label: t.nav.network_doctor,
          icon: <Wifi className="h-4 w-4" />,
        },
        {
          id: "hardware_health",
          label: t.nav.hardware_health,
          icon: <Cpu className="h-4 w-4" />,
        },
        {
          id: "startup_manager",
          label: t.nav.startup_manager,
          icon: <Power className="h-4 w-4" />,
        },
      ],
    },
    {
      title: t.navGroups.tools,
      items: [
        {
          id: "backups",
          label: t.nav.backups,
          icon: <History className="h-4 w-4" />,
          badge: backupsCount,
          badgeColor: "bg-emerald-500/20 text-emerald-600 dark:text-emerald-400 border-emerald-500/30",
        },
        {
          id: "logs",
          label: t.nav.logs,
          icon: <FileClock className="h-4 w-4" />,
        },
        {
          id: "debug",
          label: t.nav.debug,
          icon: <Bug className="h-4 w-4" />,
        },
      ],
    },
  ];

  return (
    <aside className="flex w-68 shrink-0 flex-col border-e border-slate-200/80 bg-white/90 backdrop-blur-xl dark:border-slate-800/80 dark:bg-slate-900/85">
      {/* Brand header */}
      <div className="flex items-center gap-3 border-b border-slate-200/70 px-5 py-4 dark:border-slate-800/70">
        <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-gradient-to-br from-sky-500 to-blue-600 shadow-lg shadow-sky-500/25">
          <ShieldCheck className="h-5 w-5 text-white" />
        </div>
        <div className="min-w-0">
          <h1 className="truncate text-base font-extrabold tracking-tight text-slate-900 dark:text-white">
            {t.appName}
          </h1>
          <p className="truncate text-[11px] font-medium text-slate-500 dark:text-slate-400">
            {t.sidebar.versionTag}
          </p>
        </div>
      </div>

      {/* Navigation */}
      <nav className="flex-1 space-y-4 overflow-y-auto px-3 py-3.5">
        {navGroups.map((group) => (
          <div key={group.title} className="space-y-1">
            <p className="px-3 pb-1 text-[10px] font-bold uppercase tracking-wider text-slate-400 dark:text-slate-500">
              {group.title}
            </p>
            {group.items.map((item) => {
              const active = activeTab === item.id;
              return (
                <button
                  key={item.id}
                  onClick={() => onSelectTab(item.id)}
                  className={`group flex w-full items-center justify-between gap-2 rounded-xl px-3.5 py-2 text-xs font-semibold transition-all ${
                    active
                      ? "bg-sky-500/15 text-sky-600 shadow-sm ring-1 ring-sky-500/30 dark:bg-sky-500/15 dark:text-sky-300"
                      : "text-slate-600 hover:bg-slate-100 hover:text-slate-900 dark:text-slate-300 dark:hover:bg-slate-800/70 dark:hover:text-white"
                  }`}
                >
                  <span className="flex items-center gap-2.5 truncate">
                    <span
                      className={
                        active
                          ? "text-sky-500 dark:text-sky-400"
                          : "text-slate-400 group-hover:text-slate-600 dark:group-hover:text-slate-200"
                      }
                    >
                      {item.icon}
                    </span>
                    <span className="truncate">{item.label}</span>
                  </span>
                  {typeof item.badge === "number" && item.badge > 0 && (
                    <span
                      className={`rounded-full border px-2 py-0.5 text-[10px] font-bold ${
                        item.badgeColor ||
                        "border-slate-500/30 bg-slate-500/20 text-slate-500 dark:text-slate-300"
                      }`}
                    >
                      {item.badge}
                    </span>
                  )}
                </button>
              );
            })}
          </div>
        ))}
      </nav>

      {/* Footer status & Ignore List shortcut */}
      <div className="space-y-2.5 border-t border-slate-200/70 p-3.5 dark:border-slate-800/70">
        {onOpenIgnoreModal && (
          <button
            onClick={onOpenIgnoreModal}
            className="flex w-full items-center justify-between gap-2 rounded-xl border border-slate-200/80 bg-slate-50/80 px-3 py-2 text-xs font-semibold text-slate-700 transition hover:border-sky-500/40 hover:bg-sky-500/10 hover:text-sky-600 dark:border-slate-800 dark:bg-slate-950/60 dark:text-slate-300 dark:hover:text-sky-300"
          >
            <span className="flex items-center gap-2 truncate">
              <EyeOff className="h-3.5 w-3.5 shrink-0 text-slate-400" />
              <span className="truncate">{t.sidebar.ignoreList}</span>
            </span>
            {ignoreRulesCount > 0 && (
              <span className="rounded-full border border-sky-500/30 bg-sky-500/15 px-2 py-0.5 text-[10px] font-bold text-sky-600 dark:text-sky-300">
                {ignoreRulesCount}
              </span>
            )}
          </button>
        )}

        <div
          className={`flex items-center gap-2.5 rounded-xl border px-3 py-2 text-xs font-semibold ${
            isAdmin
              ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-600 dark:text-emerald-300"
              : "border-amber-500/30 bg-amber-500/10 text-amber-700 dark:text-amber-300"
          }`}
        >
          {isAdmin ? (
            <ShieldCheck className="h-4 w-4 shrink-0" />
          ) : (
            <ShieldAlert className="h-4 w-4 shrink-0" />
          )}
          <div className="min-w-0">
            <p className="truncate">{isAdmin ? t.header.adminMode : t.header.standardMode}</p>
            <p className="truncate text-[10px] font-normal opacity-80">
              {isAdmin ? t.sidebar.adminSub : t.sidebar.standardSub}
            </p>
          </div>
        </div>
        <div className="flex items-center justify-center gap-1.5 text-[11px] text-slate-400">
          <ShieldCheck className="h-3.5 w-3.5 text-emerald-500/80" />
          <span>{t.sidebar.engineNote}</span>
        </div>
        <p className="text-center text-[10px] text-slate-400/80 dark:text-slate-500">
          {t.sidebar.builtWithNote}
        </p>
      </div>
    </aside>
  );
};
