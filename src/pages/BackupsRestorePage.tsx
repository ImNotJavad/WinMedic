import React, { useState } from "react";
import {
  CheckCircle2,
  FolderOpen,
  History,
  PlusCircle,
  RefreshCw,
  RotateCcw,
  ShieldCheck,
  Trash2,
} from "lucide-react";
import { formatDateTime, useI18n } from "../i18n";
import type { BackupEntry, RestorePointInfo } from "../types/diagnostics";

interface BackupsRestorePageProps {
  backups: BackupEntry[];
  restorePoints: RestorePointInfo[];
  isAdmin: boolean;
  isBusy: boolean;
  onRefresh: () => void;
  onCreateRestorePoint: (desc: string) => void;
  onRestoreBackup: (id: string) => void;
  onDeleteBackup: (id: string) => void;
  onOpenBackupsFolder: () => void;
}

export const BackupsRestorePage: React.FC<BackupsRestorePageProps> = ({
  backups,
  restorePoints,
  isAdmin,
  isBusy,
  onRefresh,
  onCreateRestorePoint,
  onRestoreBackup,
  onDeleteBackup,
  onOpenBackupsFolder,
}) => {
  const { t, lang, pick } = useI18n();
  const [rpDesc, setRpDesc] = useState("WinMedic Manual Safety Checkpoint");

  return (
    <div className="space-y-6">
      {/* System Restore Points Section */}
      <div className="rounded-2xl border border-slate-200/80 bg-white/90 p-5 dark:border-slate-800 dark:bg-slate-900/80">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2.5">
            <ShieldCheck className="h-5 w-5 text-emerald-500" />
            <h3 className="text-sm font-bold text-slate-900 dark:text-white">
              {t.backups.restorePointsTitle}
            </h3>
          </div>
          <button
            onClick={onRefresh}
            className="inline-flex items-center gap-1.5 rounded-xl border border-slate-300 px-3 py-1.5 text-xs font-semibold text-slate-600 hover:bg-slate-100 dark:border-slate-700 dark:text-slate-300 dark:hover:bg-slate-800"
          >
            <RefreshCw className="h-3.5 w-3.5" />
            <span>{t.header.refreshSystem}</span>
          </button>
        </div>

        <div className="mt-4 flex flex-wrap gap-2.5">
          <input
            type="text"
            value={rpDesc}
            onChange={(e) => setRpDesc(e.target.value)}
            placeholder={t.backups.rpDescriptionPlaceholder}
            className="min-w-60 flex-1 rounded-xl border border-slate-200 bg-slate-50 px-3.5 py-2 text-xs text-slate-800 outline-none focus:border-sky-500 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
          />
          <button
            disabled={isBusy || !isAdmin || !rpDesc.trim()}
            onClick={() => onCreateRestorePoint(rpDesc.trim())}
            className="inline-flex items-center gap-1.5 rounded-xl bg-emerald-600 px-4 py-2 text-xs font-bold text-white shadow transition hover:bg-emerald-500 disabled:cursor-not-allowed disabled:opacity-45"
          >
            <PlusCircle className="h-4 w-4" />
            <span>{t.backups.createRpNow}</span>
          </button>
        </div>

        <div className="mt-4 space-y-2">
          {restorePoints.length === 0 ? (
            <p className="rounded-xl border border-dashed border-slate-300 p-4 text-center text-xs text-slate-500 dark:border-slate-800 dark:text-slate-400">
              {t.backups.noRestorePoints}
            </p>
          ) : (
            restorePoints.map((rp) => (
              <div
                key={rp.sequence_number}
                className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-slate-200/70 bg-slate-50/70 px-4 py-2.5 text-xs dark:border-slate-800 dark:bg-slate-950/60"
              >
                <div>
                  <p className="font-bold text-slate-800 dark:text-slate-100">
                    #{rp.sequence_number} — {rp.description}
                  </p>
                  <p className="text-[11px] text-slate-500">
                    {formatDateTime(rp.creation_time, lang)}
                  </p>
                </div>
                <span className="rounded-lg bg-emerald-500/15 px-2.5 py-1 font-mono text-[11px] font-semibold text-emerald-600 dark:text-emerald-300">
                  Windows Restore Point
                </span>
              </div>
            ))
          )}
        </div>
      </div>

      {/* Automatic Registry .reg Backups */}
      <div className="rounded-2xl border border-slate-200/80 bg-white/90 p-5 dark:border-slate-800 dark:bg-slate-900/80">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2.5">
            <History className="h-5 w-5 text-sky-500" />
            <h3 className="text-sm font-bold text-slate-900 dark:text-white">
              {t.backups.regBackupsTitle} ({backups.length})
            </h3>
          </div>
          <button
            onClick={onOpenBackupsFolder}
            className="inline-flex items-center gap-1.5 rounded-xl border border-slate-300 px-3 py-1.5 text-xs font-semibold text-slate-700 hover:bg-slate-100 dark:border-slate-700 dark:text-slate-200 dark:hover:bg-slate-800"
          >
            <FolderOpen className="h-3.5 w-3.5" />
            <span>{t.backups.openFolder}</span>
          </button>
        </div>

        <div className="mt-4 space-y-2.5">
          {backups.length === 0 ? (
            <p className="rounded-xl border border-dashed border-slate-300 p-6 text-center text-xs text-slate-500 dark:border-slate-800 dark:text-slate-400">
              {t.backups.noRegBackups}
            </p>
          ) : (
            backups.map((b) => (
              <div
                key={b.id}
                className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-slate-200/70 bg-slate-50/70 p-3.5 text-xs dark:border-slate-800 dark:bg-slate-950/60"
              >
                <div className="min-w-0 flex-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-bold text-slate-800 dark:text-slate-100">
                      {pick(b.description_en, b.description_fa)}
                    </span>
                    {b.restored_at && (
                      <span className="inline-flex items-center gap-1 rounded-full bg-emerald-500/15 px-2 py-0.5 text-[10px] font-bold text-emerald-500">
                        <CheckCircle2 className="h-3 w-3" />
                        {t.backups.restoredBadge}
                      </span>
                    )}
                  </div>
                  <p className="ltr-block mt-1 truncate font-mono text-[11px] text-sky-600 dark:text-sky-400">
                    {b.hive}\{b.subkey}
                  </p>
                  <p className="mt-1 text-[11px] text-slate-500">
                    {t.backups.createdAt}: {formatDateTime(b.created_at, lang)} •{" "}
                    {t.backups.entries}: {b.item_count}
                  </p>
                </div>

                <div className="flex shrink-0 items-center gap-2">
                  {b.kind === "registry" ? (
                    <button
                      disabled={isBusy}
                      onClick={() => onRestoreBackup(b.id)}
                      className="inline-flex items-center gap-1.5 rounded-xl bg-sky-500/15 px-3 py-1.5 font-bold text-sky-600 transition hover:bg-sky-500/25 disabled:opacity-50 dark:text-sky-300"
                    >
                      <RotateCcw className="h-3.5 w-3.5" />
                      <span>{t.backups.restoreBtn}</span>
                    </button>
                  ) : (
                    <button
                      disabled={isBusy}
                      onClick={onOpenBackupsFolder}
                      className="inline-flex items-center gap-1.5 rounded-xl bg-emerald-500/15 px-3 py-1.5 font-bold text-emerald-600 transition hover:bg-emerald-500/25 disabled:opacity-50 dark:text-emerald-300"
                    >
                      <FolderOpen className="h-3.5 w-3.5" />
                      <span>.evtx</span>
                    </button>
                  )}
                  <button
                    disabled={isBusy}
                    onClick={() => onDeleteBackup(b.id)}
                    className="inline-flex items-center gap-1 rounded-xl border border-rose-500/30 px-2.5 py-1.5 font-semibold text-rose-500 transition hover:bg-rose-500/10"
                    title={t.backups.deleteBtn}
                  >
                    <Trash2 className="h-3.5 w-3.5" />
                  </button>
                </div>
              </div>
            ))
          )}
        </div>
      </div>
    </div>
  );
};
