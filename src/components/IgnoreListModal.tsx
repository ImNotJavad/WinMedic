import React, { useState } from "react";
import { EyeOff, Plus, Trash2, X } from "lucide-react";
import { formatDateTime, useI18n } from "../i18n";
import type { IgnoreListModalProps, IgnoreTargetKind } from "../types/diagnostics";

export const IgnoreListModal: React.FC<IgnoreListModalProps> = ({
  open,
  rules,
  isBusy,
  onClose,
  onAddRule,
  onRemoveRule,
}) => {
  const { t, lang } = useI18n();
  const [kind, setKind] = useState<IgnoreTargetKind>("path");
  const [pattern, setPattern] = useState("");
  const [label, setLabel] = useState("");
  const [submitting, setSubmitting] = useState(false);

  if (!open) return null;

  const kindMeta = (k: IgnoreTargetKind) => {
    switch (k) {
      case "issue_id":
        return {
          label: t.ignoreModal.kindIssueId,
          cls: "border-violet-500/30 bg-violet-500/15 text-violet-600 dark:text-violet-300",
        };
      case "path":
        return {
          label: t.ignoreModal.kindPath,
          cls: "border-sky-500/30 bg-sky-500/15 text-sky-600 dark:text-sky-300",
        };
      case "registry_key":
        return {
          label: t.ignoreModal.kindRegistryKey,
          cls: "border-amber-500/30 bg-amber-500/15 text-amber-600 dark:text-amber-300",
        };
      case "event_signature":
        return {
          label: t.ignoreModal.kindEventSignature,
          cls: "border-rose-500/30 bg-rose-500/15 text-rose-600 dark:text-rose-300",
        };
    }
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    const trimmed = pattern.trim();
    if (!trimmed || submitting || isBusy) return;
    setSubmitting(true);
    try {
      await onAddRule(kind, trimmed, label.trim() || trimmed);
      setPattern("");
      setLabel("");
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-labelledby="ignore-modal-title"
      className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/70 p-4 backdrop-blur-sm"
    >
      <div className="flex max-h-[85vh] w-full max-w-2xl flex-col overflow-hidden rounded-2xl border border-slate-200 bg-white shadow-2xl dark:border-slate-700/80 dark:bg-slate-900">
        {/* Header */}
        <div className="flex items-start justify-between border-b border-slate-200/80 px-5 py-4 dark:border-slate-800">
          <div className="flex items-center gap-3">
            <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-sky-500/15 text-sky-500">
              <EyeOff className="h-5 w-5" />
            </div>
            <div>
              <div className="flex items-center gap-2">
                <h3
                  id="ignore-modal-title"
                  className="text-base font-bold text-slate-900 dark:text-white"
                >
                  {t.ignoreModal.title}
                </h3>
                <span className="rounded-full bg-slate-100 px-2 py-0.5 text-[11px] font-bold text-slate-600 dark:bg-slate-800 dark:text-slate-300">
                  {rules.length} {t.ignoreModal.countLabel}
                </span>
              </div>
              <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
                {t.ignoreModal.subtitle}
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label={t.modal.cancel}
            className="rounded-lg p-1 text-slate-400 hover:bg-slate-100 hover:text-slate-700 dark:hover:bg-slate-800 dark:hover:text-slate-200"
          >
            <X className="h-5 w-5" />
          </button>
        </div>

        {/* Body */}
        <div className="flex-1 space-y-4 overflow-y-auto p-5">
          {/* Inline Add Form */}
          <form
            onSubmit={handleSubmit}
            className="space-y-3 rounded-xl border border-slate-200/80 bg-slate-50/80 p-4 dark:border-slate-800 dark:bg-slate-950/60"
          >
            <p className="text-xs font-bold text-slate-800 dark:text-slate-100">
              {t.ignoreModal.addRuleTitle}
            </p>
            <div className="grid gap-2.5 sm:grid-cols-3">
              <div>
                <label className="mb-1 block text-[11px] font-semibold text-slate-500 dark:text-slate-400">
                  {t.ignoreModal.kindLabel}
                </label>
                <select
                  value={kind}
                  onChange={(e) => setKind(e.target.value as IgnoreTargetKind)}
                  className="w-full rounded-xl border border-slate-200 bg-white px-3 py-2 text-xs text-slate-800 outline-none focus:border-sky-500 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-100"
                >
                  <option value="path">{t.ignoreModal.kindPath}</option>
                  <option value="registry_key">{t.ignoreModal.kindRegistryKey}</option>
                  <option value="issue_id">{t.ignoreModal.kindIssueId}</option>
                  <option value="event_signature">{t.ignoreModal.kindEventSignature}</option>
                </select>
              </div>
              <div className="sm:col-span-2">
                <label className="mb-1 block text-[11px] font-semibold text-slate-500 dark:text-slate-400">
                  {t.ignoreModal.patternLabel}
                </label>
                <input
                  type="text"
                  value={pattern}
                  onChange={(e) => setPattern(e.target.value)}
                  placeholder={t.ignoreModal.patternPlaceholder}
                  className="ltr-block w-full rounded-xl border border-slate-200 bg-white px-3 py-2 font-mono text-xs text-slate-800 outline-none focus:border-sky-500 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-100"
                />
              </div>
            </div>

            <div className="flex flex-wrap items-center gap-2.5">
              <input
                type="text"
                value={label}
                onChange={(e) => setLabel(e.target.value)}
                placeholder={t.ignoreModal.labelPlaceholder}
                className="min-w-48 flex-1 rounded-xl border border-slate-200 bg-white px-3 py-2 text-xs text-slate-800 outline-none focus:border-sky-500 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-100"
              />
              <button
                type="submit"
                disabled={!pattern.trim() || submitting || isBusy}
                className="inline-flex items-center gap-1.5 rounded-xl bg-sky-500 px-4 py-2 text-xs font-bold text-white shadow transition hover:bg-sky-400 disabled:cursor-not-allowed disabled:opacity-50"
              >
                <Plus className="h-3.5 w-3.5" />
                <span>{t.ignoreModal.addBtn}</span>
              </button>
            </div>
          </form>

          {/* Active Rules List */}
          {rules.length === 0 ? (
            <div className="rounded-xl border border-dashed border-slate-300 p-8 text-center text-xs text-slate-500 dark:border-slate-800 dark:text-slate-400">
              {t.ignoreModal.empty}
            </div>
          ) : (
            <div className="space-y-2">
              {rules.map((rule) => {
                const meta = kindMeta(rule.kind);
                return (
                  <div
                    key={rule.id}
                    className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-slate-200/80 bg-slate-50/70 p-3 text-xs dark:border-slate-800 dark:bg-slate-950/60"
                  >
                    <div className="min-w-0 flex-1">
                      <div className="flex flex-wrap items-center gap-2">
                        <span
                          className={`rounded-full border px-2 py-0.5 text-[10px] font-bold ${meta.cls}`}
                        >
                          {meta.label}
                        </span>
                        <span className="truncate font-bold text-slate-800 dark:text-slate-100">
                          {rule.label || rule.pattern}
                        </span>
                      </div>
                      <p className="ltr-block mt-1 truncate font-mono text-[11px] text-sky-600 dark:text-sky-400">
                        {rule.pattern}
                      </p>
                      <p className="mt-0.5 text-[10px] text-slate-400">
                        {formatDateTime(rule.created_at, lang)}
                      </p>
                    </div>

                    <button
                      disabled={isBusy}
                      onClick={() => void onRemoveRule(rule.id)}
                      title={t.ignoreModal.removeBtn}
                      className="inline-flex items-center gap-1.5 rounded-xl border border-rose-500/30 bg-rose-500/10 px-3 py-1.5 text-xs font-semibold text-rose-600 transition hover:bg-rose-500/20 disabled:opacity-50 dark:text-rose-300"
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                      <span>{t.ignoreModal.removeBtn}</span>
                    </button>
                  </div>
                );
              })}
            </div>
          )}

          <p className="text-[11px] text-slate-400">{t.ignoreModal.rescanNote}</p>
        </div>
      </div>
    </div>
  );
};
