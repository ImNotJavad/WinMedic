import React, { useCallback, useEffect, useMemo, useState } from "react";
import {
  AlertTriangle,
  Power,
  RefreshCw,
  Search,
  ShieldAlert,
} from "lucide-react";
import {
  isTauriRuntime,
  listStartupItems,
  toggleStartupItem,
} from "../api/tauri";
import { useI18n } from "../i18n";
import type {
  StartupItem,
  StartupManagerPageProps,
  StartupSource,
} from "../types/diagnostics";

export const StartupManagerPage: React.FC<StartupManagerPageProps> = ({
  isAdmin,
  onElevate,
  onRefreshAfterAction,
  onNotify,
}) => {
  const { t, pick } = useI18n();
  const [items, setItems] = useState<StartupItem[]>([]);
  const [loading, setLoading] = useState(false);
  const [togglingId, setTogglingId] = useState<string | null>(null);
  const [search, setSearch] = useState("");
  const [sourceFilter, setSourceFilter] = useState<"all" | StartupSource>("all");

  const loadItems = useCallback(async () => {
    if (!isTauriRuntime()) return;
    setLoading(true);
    try {
      const res = await listStartupItems();
      setItems(res);
    } catch (err) {
      onNotify("error", String(err));
    } finally {
      setLoading(false);
    }
  }, [onNotify]);

  useEffect(() => {
    void loadItems();
  }, [loadItems]);

  const sourceLabel = (src: StartupSource) => {
    switch (src) {
      case "registry_hkcu":
        return t.startupManager.sourceRegistryHkcu;
      case "registry_hklm":
        return t.startupManager.sourceRegistryHklm;
      case "startup_folder_user":
        return t.startupManager.sourceStartupFolderUser;
      case "startup_folder_common":
        return t.startupManager.sourceStartupFolderCommon;
      case "task_scheduler":
        return t.startupManager.sourceTaskScheduler;
    }
  };

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return items.filter((item) => {
      if (sourceFilter !== "all" && item.source !== sourceFilter) return false;
      if (!q) return true;
      return (
        item.name.toLowerCase().includes(q) ||
        item.command.toLowerCase().includes(q) ||
        item.location.toLowerCase().includes(q) ||
        item.publisher_or_path.toLowerCase().includes(q)
      );
    });
  }, [items, search, sourceFilter]);

  const enabledCount = items.filter((i) => i.enabled).length;
  const disabledCount = items.length - enabledCount;

  const handleToggle = async (item: StartupItem) => {
    if (!isTauriRuntime() || togglingId) return;
    if (item.requires_admin && !isAdmin) {
      onNotify(
        "info",
        pick(
          "Administrator privileges are required to toggle this startup entry.",
          "برای تغییر وضعیت این برنامه استارتاپ نیاز به دسترسی مدیر است."
        )
      );
      return;
    }
    setTogglingId(item.id);
    try {
      const updated = await toggleStartupItem(item.id, !item.enabled);
      setItems((prev) => prev.map((x) => (x.id === updated.id ? updated : x)));
      onNotify(
        "success",
        pick(
          `${updated.name} ${updated.enabled ? "enabled" : "disabled"}.`,
          `${updated.name} ${updated.enabled ? "فعال شد" : "غیرفعال شد"}.`
        )
      );
      await onRefreshAfterAction();
    } catch (err) {
      onNotify("error", String(err));
    } finally {
      setTogglingId(null);
    }
  };

  return (
    <div className="space-y-5">
      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-4 rounded-2xl border border-slate-200/80 bg-white/90 p-5 dark:border-slate-800 dark:bg-slate-900/80">
        <div className="flex items-start gap-3">
          <div className="flex h-11 w-11 shrink-0 items-center justify-center rounded-xl border border-purple-500/25 bg-gradient-to-br from-purple-500/20 to-fuchsia-500/10 text-purple-500">
            <Power className="h-5 w-5" />
          </div>
          <div>
            <h3 className="text-base font-bold text-slate-900 dark:text-white">
              {t.startupManager.title}
            </h3>
            <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
              {t.startupManager.subtitle}
            </p>
          </div>
        </div>

        <button
          disabled={loading}
          onClick={() => void loadItems()}
          className="inline-flex items-center gap-2 rounded-xl bg-gradient-to-r from-sky-500 to-blue-600 px-4 py-2.5 text-xs font-extrabold text-white shadow-md shadow-sky-500/25 transition hover:from-sky-400 hover:to-blue-500 disabled:opacity-55"
        >
          <RefreshCw className={`h-4 w-4 ${loading ? "animate-spin" : ""}`} />
          <span>{t.startupManager.refreshBtn}</span>
        </button>
      </div>

      {/* Summary Counts */}
      <div className="grid grid-cols-3 gap-3">
        <div className="rounded-2xl border border-slate-200/80 bg-white/90 p-4 dark:border-slate-800 dark:bg-slate-900/80">
          <p className="text-xs text-slate-500 dark:text-slate-400">
            {t.startupManager.totalCount}
          </p>
          <p className="mt-1 text-2xl font-extrabold text-slate-900 dark:text-white">
            {items.length}
          </p>
        </div>
        <div className="rounded-2xl border border-slate-200/80 bg-white/90 p-4 dark:border-slate-800 dark:bg-slate-900/80">
          <p className="text-xs text-slate-500 dark:text-slate-400">
            {t.startupManager.enabledCount}
          </p>
          <p className="mt-1 text-2xl font-extrabold text-emerald-500">
            {enabledCount}
          </p>
        </div>
        <div className="rounded-2xl border border-slate-200/80 bg-white/90 p-4 dark:border-slate-800 dark:bg-slate-900/80">
          <p className="text-xs text-slate-500 dark:text-slate-400">
            {t.startupManager.disabledCount}
          </p>
          <p className="mt-1 text-2xl font-extrabold text-slate-500 dark:text-slate-300">
            {disabledCount}
          </p>
        </div>
      </div>

      {/* Filters Toolbar */}
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-2xl border border-slate-200/80 bg-white/90 p-3.5 dark:border-slate-800 dark:bg-slate-900/80">
        <div className="relative min-w-56 flex-1">
          <Search className="pointer-events-none absolute top-1/2 start-3 h-4 w-4 -translate-y-1/2 text-slate-400" />
          <input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder={t.startupManager.searchPlaceholder}
            className="w-full rounded-xl border border-slate-200 bg-slate-50 py-2 ps-9 pe-3 text-xs text-slate-800 outline-none focus:border-sky-500 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
          />
        </div>

        <select
          value={sourceFilter}
          onChange={(e) => setSourceFilter(e.target.value as "all" | StartupSource)}
          className="rounded-xl border border-slate-200 bg-slate-50 px-3 py-2 text-xs font-semibold text-slate-700 outline-none focus:border-sky-500 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-200"
        >
          <option value="all">{t.startupManager.sourceAll}</option>
          <option value="registry_hkcu">{t.startupManager.sourceRegistryHkcu}</option>
          <option value="registry_hklm">{t.startupManager.sourceRegistryHklm}</option>
          <option value="startup_folder_user">
            {t.startupManager.sourceStartupFolderUser}
          </option>
          <option value="startup_folder_common">
            {t.startupManager.sourceStartupFolderCommon}
          </option>
          <option value="task_scheduler">{t.startupManager.sourceTaskScheduler}</option>
        </select>
      </div>

      {/* Startup Items List */}
      {filtered.length === 0 ? (
        <div className="rounded-3xl border border-dashed border-slate-300 bg-white/60 p-12 text-center text-xs font-bold text-slate-500 dark:border-slate-800 dark:bg-slate-900/50 dark:text-slate-400">
          {t.startupManager.noItems}
        </div>
      ) : (
        <div className="space-y-2.5">
          {filtered.map((item) => {
            const adminBlocked = item.requires_admin && !isAdmin;
            const isToggling = togglingId === item.id;
            return (
              <div
                key={item.id}
                className="flex flex-wrap items-center justify-between gap-4 rounded-2xl border border-slate-200/80 bg-white/90 p-4 text-xs transition hover:border-slate-300 dark:border-slate-800 dark:bg-slate-900/80 dark:hover:border-slate-700"
              >
                <div className="min-w-0 flex-1 space-y-1.5">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="ltr-block truncate text-sm font-bold text-slate-900 dark:text-white">
                      {item.name}
                    </span>

                    <span className="rounded-full border border-sky-500/30 bg-sky-500/10 px-2 py-0.5 text-[10px] font-bold text-sky-600 dark:text-sky-300">
                      {sourceLabel(item.source)}
                    </span>

                    <span
                      className={`rounded-full border px-2 py-0.5 text-[10px] font-bold ${
                        item.enabled
                          ? "border-emerald-500/30 bg-emerald-500/15 text-emerald-600 dark:text-emerald-300"
                          : "border-slate-400/30 bg-slate-500/15 text-slate-500 dark:text-slate-400"
                      }`}
                    >
                      {item.enabled
                        ? t.startupManager.enabledBadge
                        : t.startupManager.disabledBadge}
                    </span>

                    {!item.target_exists && (
                      <span className="inline-flex items-center gap-1 rounded-full border border-amber-500/30 bg-amber-500/15 px-2 py-0.5 text-[10px] font-bold text-amber-600 dark:text-amber-300">
                        <AlertTriangle className="h-3 w-3" />
                        {t.startupManager.missingTargetBadge}
                      </span>
                    )}

                    {item.requires_admin && (
                      <span className="inline-flex items-center gap-1 rounded-full border border-purple-500/30 bg-purple-500/10 px-2 py-0.5 text-[10px] font-bold text-purple-600 dark:text-purple-300">
                        <ShieldAlert className="h-3 w-3" />
                        {t.startupManager.adminBadge}
                      </span>
                    )}
                  </div>

                  <p className="ltr-block truncate font-mono text-[11px] text-sky-600 dark:text-sky-400">
                    {item.command}
                  </p>

                  <p className="ltr-block truncate font-mono text-[10px] text-slate-400">
                    {item.location}
                  </p>
                </div>

                <div className="flex shrink-0 items-center gap-2.5">
                  {adminBlocked ? (
                    <button
                      onClick={onElevate}
                      className="inline-flex items-center gap-1.5 rounded-xl bg-amber-500 px-3 py-1.5 text-xs font-bold text-slate-950 transition hover:bg-amber-400"
                    >
                      <ShieldAlert className="h-3.5 w-3.5" />
                      <span>{t.header.runAsAdmin}</span>
                    </button>
                  ) : (
                    <button
                      type="button"
                      role="switch"
                      aria-checked={item.enabled}
                      disabled={isToggling}
                      onClick={() => void handleToggle(item)}
                      className="inline-flex items-center gap-2.5 rounded-xl border border-slate-200 bg-slate-50 px-3 py-1.5 font-semibold text-slate-700 transition hover:border-sky-500/40 disabled:opacity-50 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-200"
                    >
                      <span
                        className={`relative inline-flex h-5 w-9 shrink-0 items-center rounded-full transition-colors ${
                          item.enabled ? "bg-emerald-500" : "bg-slate-400 dark:bg-slate-700"
                        }`}
                      >
                        <span
                          className={`inline-block h-3.5 w-3.5 transform rounded-full bg-white shadow transition-transform ${
                            item.enabled
                              ? "ltr:translate-x-4.5 rtl:-translate-x-4.5"
                              : "ltr:translate-x-1 rtl:-translate-x-1"
                          }`}
                        />
                      </span>
                      <span className="text-[11px] font-bold">
                        {item.enabled
                          ? t.startupManager.disableBtn
                          : t.startupManager.enableBtn}
                      </span>
                    </button>
                  )}
                </div>
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
};
