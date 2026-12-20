import React, { useEffect, useState } from "react";
import { ShieldAlert, ShieldCheck, Sparkles, X } from "lucide-react";
import { formatBytes, useI18n } from "../i18n";
import type { DiagnosticIssue, FixModalContext, RiskLevel } from "../types/diagnostics";

interface FixConfirmModalProps {
  open: boolean;
  modalContext?: FixModalContext | null;
  selectedIssues: DiagnosticIssue[];
  isAdmin: boolean;
  onClose: () => void;
  onElevate: () => void;
  onConfirm: (opts: { createRestorePoint: boolean; backupRegistry: boolean }) => void;
}

export const FixConfirmModal: React.FC<FixConfirmModalProps> = ({
  open,
  modalContext,
  selectedIssues,
  isAdmin,
  onClose,
  onElevate,
  onConfirm,
}) => {
  const { t, lang, pick } = useI18n();

  const isSafeClean = modalContext?.mode === "safe_clean";
  const hasSensitive = selectedIssues.some(
    (i) =>
      i.category === "core_health" ||
      i.category === "registry" ||
      i.risk_level !== "safe"
  );
  const hasRegistry = selectedIssues.some((i) => i.category === "registry");
  const needsAdmin = selectedIssues.some((i) => i.requires_admin);
  const totalBytes = selectedIssues.reduce((sum, i) => sum + i.reclaimable_bytes, 0);

  const [createRestorePoint, setCreateRestorePoint] = useState(false);
  const [backupRegistry, setBackupRegistry] = useState(true);

  useEffect(() => {
    if (open) {
      setCreateRestorePoint(hasSensitive && isAdmin);
      setBackupRegistry(true);
    }
  }, [open, hasSensitive, isAdmin]);

  if (!open) return null;

  const getRiskBadge = (level: RiskLevel) => {
    if (level === "safe") {
      return {
        cls: "bg-emerald-500/15 text-emerald-600 dark:text-emerald-400",
        label: t.issues.risk_safe,
      };
    }
    if (level === "moderate") {
      return {
        cls: "bg-amber-500/15 text-amber-600 dark:text-amber-400",
        label: t.issues.risk_moderate,
      };
    }
    return {
      cls: "bg-rose-500/15 text-rose-600 dark:text-rose-400",
      label: t.issues.risk_advanced,
    };
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/70 p-4 backdrop-blur-sm">
      <div className="w-full max-w-xl overflow-hidden rounded-2xl border border-slate-200 bg-white shadow-2xl dark:border-slate-700/80 dark:bg-slate-900">
        {/* Header */}
        <div className="flex items-start justify-between border-b border-slate-200/80 px-5 py-4 dark:border-slate-800">
          <div className="flex items-center gap-3">
            <div
              className={`flex h-10 w-10 items-center justify-center rounded-xl ${
                isSafeClean
                  ? "bg-emerald-500/15 text-emerald-500"
                  : "bg-sky-500/15 text-sky-500"
              }`}
            >
              {isSafeClean ? (
                <Sparkles className="h-5 w-5" />
              ) : (
                <ShieldCheck className="h-5 w-5" />
              )}
            </div>
            <div>
              <h3 className="text-base font-bold text-slate-900 dark:text-white">
                {isSafeClean ? t.modal.safeCleanTitle : t.modal.title}
              </h3>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                {isSafeClean ? t.modal.safeCleanSubtitle : t.modal.subtitle}
              </p>
            </div>
          </div>
          <button
            onClick={onClose}
            className="rounded-lg p-1 text-slate-400 hover:bg-slate-100 hover:text-slate-700 dark:hover:bg-slate-800 dark:hover:text-slate-200"
          >
            <X className="h-5 w-5" />
          </button>
        </div>

        {/* Body */}
        <div className="max-h-[65vh] space-y-4 overflow-y-auto p-5">
          {needsAdmin && !isAdmin && (
            <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-amber-500/40 bg-amber-500/10 p-3.5 text-xs text-amber-700 dark:text-amber-300">
              <div className="flex items-start gap-2">
                <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0" />
                <p>{t.modal.adminWarning}</p>
              </div>
              <button
                onClick={onElevate}
                className="rounded-lg bg-amber-500 px-3 py-1.5 font-bold text-slate-950 transition hover:bg-amber-400"
              >
                {t.header.runAsAdmin}
              </button>
            </div>
          )}

          <div>
            <p className="mb-2 text-xs font-bold text-slate-700 dark:text-slate-300">
              {t.modal.selectedActions} ({selectedIssues.length})
            </p>
            {selectedIssues.length === 0 ? (
              <div className="rounded-xl border border-dashed border-slate-300 p-4 text-center text-xs text-slate-500 dark:border-slate-700 dark:text-slate-400">
                {t.modal.safeCleanEmpty}
              </div>
            ) : (
              <div className="max-h-48 space-y-1.5 overflow-y-auto rounded-xl border border-slate-200/70 bg-slate-50 p-2.5 dark:border-slate-800 dark:bg-slate-950/60">
                {selectedIssues.map((iss) => {
                  const badge = getRiskBadge(iss.risk_level);
                  return (
                    <div
                      key={iss.id}
                      className="flex items-center justify-between gap-2 rounded-lg bg-white px-3 py-2 text-xs dark:bg-slate-900"
                    >
                      <div className="min-w-0 flex-1">
                        <span className="block truncate font-semibold text-slate-800 dark:text-slate-100">
                          {pick(iss.title_en, iss.title_fa)}
                        </span>
                        {isSafeClean && (
                          <span className="text-[10px] text-slate-400">
                            {t.nav[iss.category]}
                          </span>
                        )}
                      </div>
                      <div className="flex shrink-0 items-center gap-2">
                        {iss.requires_admin && (
                          <span className="rounded-full bg-purple-500/15 px-1.5 py-0.5 text-[10px] font-semibold text-purple-600 dark:text-purple-300">
                            {t.common.adminBadge}
                          </span>
                        )}
                        {iss.reclaimable_bytes > 0 && (
                          <span className="ltr-block font-mono text-[11px] text-sky-500">
                            {formatBytes(iss.reclaimable_bytes, lang)}
                          </span>
                        )}
                        <span
                          className={`rounded-full px-2 py-0.5 text-[10px] font-bold ${badge.cls}`}
                        >
                          {badge.label}
                        </span>
                      </div>
                    </div>
                  );
                })}
              </div>
            )}
          </div>

          {totalBytes > 0 && (
            <div className="flex items-center justify-between rounded-xl border border-sky-500/20 bg-sky-500/10 px-4 py-2.5 text-xs">
              <span className="font-semibold text-sky-700 dark:text-sky-300">
                {t.modal.estimatedSpace}
              </span>
              <span className="text-sm font-extrabold text-sky-600 dark:text-sky-300">
                {formatBytes(totalBytes, lang)}
              </span>
            </div>
          )}

          {/* Safety toggles */}
          <div className="space-y-2.5 rounded-xl border border-slate-200/80 bg-slate-50/80 p-3.5 dark:border-slate-800 dark:bg-slate-950/60">
            <label className="flex cursor-pointer items-start gap-2.5 text-xs">
              <input
                type="checkbox"
                checked={createRestorePoint}
                onChange={(e) => setCreateRestorePoint(e.target.checked)}
                className="mt-0.5 h-4 w-4 accent-emerald-500"
              />
              <div>
                <p className="font-bold text-slate-800 dark:text-slate-100">
                  {t.modal.createRestorePoint}
                </p>
                <p className="mt-0.5 text-[11px] text-slate-500 dark:text-slate-400">
                  {t.modal.createRestorePointHint}
                </p>
              </div>
            </label>

            {hasRegistry && (
              <label className="flex cursor-pointer items-start gap-2.5 border-t border-slate-200/70 pt-2.5 text-xs dark:border-slate-800">
                <input
                  type="checkbox"
                  checked={backupRegistry}
                  onChange={(e) => setBackupRegistry(e.target.checked)}
                  className="mt-0.5 h-4 w-4 accent-emerald-500"
                />
                <div>
                  <p className="font-bold text-slate-800 dark:text-slate-100">
                    {t.modal.backupRegistry}
                  </p>
                  <p className="mt-0.5 text-[11px] text-slate-500 dark:text-slate-400">
                    {t.modal.backupRegistryHint}
                  </p>
                </div>
              </label>
            )}
          </div>
        </div>

        {/* Footer */}
        <div className="flex items-center justify-end gap-2.5 border-t border-slate-200/80 px-5 py-3.5 dark:border-slate-800">
          <button
            onClick={onClose}
            className="rounded-xl border border-slate-300 px-4 py-2 text-xs font-semibold text-slate-700 transition hover:bg-slate-100 dark:border-slate-700 dark:text-slate-300 dark:hover:bg-slate-800"
          >
            {t.modal.cancel}
          </button>
          <button
            disabled={selectedIssues.length === 0}
            onClick={() => onConfirm({ createRestorePoint, backupRegistry })}
            className={`inline-flex items-center gap-2 rounded-xl px-5 py-2 text-xs font-bold text-white shadow-lg transition disabled:cursor-not-allowed disabled:opacity-45 ${
              isSafeClean
                ? "bg-gradient-to-r from-emerald-500 to-teal-600 shadow-emerald-500/25 hover:from-emerald-400 hover:to-teal-500"
                : "bg-gradient-to-r from-sky-500 to-blue-600 shadow-sky-500/25 hover:from-sky-400 hover:to-blue-500"
            }`}
          >
            {isSafeClean ? (
              <Sparkles className="h-4 w-4" />
            ) : (
              <ShieldCheck className="h-4 w-4" />
            )}
            <span>{t.modal.confirmFix}</span>
          </button>
        </div>
      </div>
    </div>
  );
};
