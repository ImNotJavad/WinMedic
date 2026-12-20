import React, { useState } from "react";
import {
  AlertOctagon,
  AlertTriangle,
  CalendarClock,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Clock,
  EyeOff,
  FolderOpen,
  Info,
  Lock,
  ShieldAlert,
  Terminal,
  Trash2,
  Wrench,
} from "lucide-react";
import { formatBytes, formatDateTime, useI18n } from "../i18n";
import type { AffectedItem, DiagnosticIssue, LeftoverConfidence } from "../types/diagnostics";

interface IssueCardProps {
  issue: DiagnosticIssue;
  checked: boolean;
  onToggleIssue: (issueId: string) => void;
  selectedSubItems: Set<string>;
  onToggleSubItem: (issueId: string, itemId: string) => void;
  onSetAllSubItems: (issueId: string, all: boolean) => void;
  isAdmin?: boolean;
  onElevate?: () => void;
  onOpenInExplorer?: (path: string) => void;
  onIgnoreIssue?: (issue: DiagnosticIssue) => void;
  onIgnoreItem?: (issue: DiagnosticIssue, item: AffectedItem) => void;
}

export const IssueCard: React.FC<IssueCardProps> = ({
  issue,
  checked,
  onToggleIssue,
  selectedSubItems,
  onToggleSubItem,
  onSetAllSubItems,
  isAdmin = true,
  onElevate,
  onOpenInExplorer,
  onIgnoreIssue,
  onIgnoreItem,
}) => {
  const { t, lang, pick } = useI18n();
  const [expanded, setExpanded] = useState(false);

  const isFixed = issue.status === "fixed";
  const hasSelectableSubItems = issue.affected_items.some((i) => i.selectable);
  const isRecycleBinFix = issue.fix_action.type === "move_to_recycle_bin";

  const severityBadge =
    issue.severity === "critical"
      ? {
          icon: <AlertOctagon className="h-3.5 w-3.5" />,
          cls: "border-rose-500/30 bg-rose-500/15 text-rose-500 dark:text-rose-300",
          label: t.issues.severity_critical,
        }
      : issue.severity === "warning"
        ? {
            icon: <AlertTriangle className="h-3.5 w-3.5" />,
            cls: "border-amber-500/30 bg-amber-500/15 text-amber-600 dark:text-amber-300",
            label: t.issues.severity_warning,
          }
        : {
            icon: <Info className="h-3.5 w-3.5" />,
            cls: "border-sky-500/30 bg-sky-500/15 text-sky-600 dark:text-sky-300",
            label: t.issues.severity_info,
          };

  const riskBadge =
    issue.risk_level === "safe"
      ? {
          cls: "border-emerald-500/30 bg-emerald-500/10 text-emerald-600 dark:text-emerald-300",
          label: t.issues.risk_safe,
        }
      : issue.risk_level === "moderate"
        ? {
            cls: "border-amber-500/30 bg-amber-500/10 text-amber-600 dark:text-amber-300",
            label: t.issues.risk_moderate,
          }
        : {
            cls: "border-rose-500/30 bg-rose-500/10 text-rose-600 dark:text-rose-300",
            label: t.issues.risk_advanced,
          };

  const confidenceBadge = (conf: LeftoverConfidence) => {
    if (conf === "high") {
      return {
        cls: "border-emerald-500/30 bg-emerald-500/10 text-emerald-600 dark:text-emerald-300",
        label: t.issues.confidenceHigh,
      };
    }
    if (conf === "medium") {
      return {
        cls: "border-amber-500/30 bg-amber-500/10 text-amber-600 dark:text-amber-300",
        label: t.issues.confidenceMedium,
      };
    }
    return {
      cls: "border-slate-400/30 bg-slate-500/10 text-slate-600 dark:text-slate-300",
      label: t.issues.confidenceLow,
    };
  };

  return (
    <div
      className={`overflow-hidden rounded-2xl border transition-all ${
        isFixed
          ? "border-emerald-500/30 bg-emerald-500/5 opacity-80"
          : checked
            ? "border-sky-500/50 bg-white shadow-md shadow-sky-500/5 dark:bg-slate-900/90"
            : "border-slate-200/80 bg-white/90 hover:border-slate-300 dark:border-slate-800 dark:bg-slate-900/70 dark:hover:border-slate-700"
      }`}
    >
      {/* Top row */}
      <div className="flex items-start gap-3.5 p-4">
        <div className="pt-0.5">
          {issue.auto_fixable && !isFixed ? (
            <input
              type="checkbox"
              checked={checked}
              onChange={() => onToggleIssue(issue.id)}
              className="h-4.5 w-4.5 cursor-pointer rounded border-slate-400 text-sky-500 accent-sky-500 focus:ring-sky-500"
            />
          ) : isFixed ? (
            <CheckCircle2 className="h-5 w-5 text-emerald-500" />
          ) : (
            <Info className="h-5 w-5 text-slate-400" />
          )}
        </div>

        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-2">
            <h3 className="text-sm font-bold text-slate-900 dark:text-white">
              {pick(issue.title_en, issue.title_fa)}
            </h3>

            <span
              className={`inline-flex items-center gap-1 rounded-full border px-2 py-0.5 text-[11px] font-semibold ${severityBadge.cls}`}
            >
              {severityBadge.icon}
              {severityBadge.label}
            </span>

            <span
              className={`inline-flex items-center rounded-full border px-2 py-0.5 text-[11px] font-semibold ${riskBadge.cls}`}
            >
              {riskBadge.label}
            </span>

            {isRecycleBinFix && (
              <span className="inline-flex items-center gap-1 rounded-full border border-emerald-500/30 bg-emerald-500/10 px-2 py-0.5 text-[11px] font-semibold text-emerald-600 dark:text-emerald-300">
                <Trash2 className="h-3 w-3" />
                {t.issues.recycleBinSafe}
              </span>
            )}

            {issue.requires_admin && (
              <span className="inline-flex items-center gap-1 rounded-full border border-purple-500/30 bg-purple-500/10 px-2 py-0.5 text-[11px] font-semibold text-purple-600 dark:text-purple-300">
                <ShieldAlert className="h-3 w-3" />
                {t.issues.requiresAdmin}
              </span>
            )}

            {issue.status === "fixed" && (
              <span className="inline-flex items-center gap-1 rounded-full border border-emerald-500/30 bg-emerald-500/15 px-2 py-0.5 text-[11px] font-bold text-emerald-500">
                <CheckCircle2 className="h-3 w-3" />
                {t.issues.statusFixed}
              </span>
            )}
            {issue.status === "partial" && (
              <span className="inline-flex items-center rounded-full border border-amber-500/30 bg-amber-500/15 px-2 py-0.5 text-[11px] font-bold text-amber-500">
                {t.issues.statusPartial}
              </span>
            )}
            {issue.status === "failed" && (
              <span className="inline-flex items-center rounded-full border border-rose-500/30 bg-rose-500/15 px-2 py-0.5 text-[11px] font-bold text-rose-500">
                {t.issues.statusFailed}
              </span>
            )}
          </div>

          <p className="mt-1.5 text-xs leading-relaxed text-slate-600 dark:text-slate-300">
            {pick(issue.summary_en, issue.summary_fa)}
          </p>

          {issue.requires_admin && !isAdmin && !isFixed && (
            <div className="mt-2.5 flex flex-wrap items-center justify-between gap-2 rounded-xl border border-amber-500/35 bg-amber-500/10 px-3 py-2 text-[11px] text-amber-800 dark:text-amber-200">
              <span className="flex items-center gap-1.5 font-medium">
                <ShieldAlert className="h-3.5 w-3.5 shrink-0 text-amber-500" />
                {t.issues.adminInlinePrompt}
              </span>
              {onElevate && (
                <button
                  onClick={onElevate}
                  className="rounded-lg bg-amber-500 px-2.5 py-1 text-[11px] font-bold text-slate-950 transition hover:bg-amber-400"
                >
                  {t.header.runAsAdmin}
                </button>
              )}
            </div>
          )}

          <div className="mt-3 flex flex-wrap items-center gap-2.5 text-xs">
            {issue.reclaimable_bytes > 0 && (
              <span className="rounded-lg bg-sky-500/10 px-2.5 py-1 font-bold text-sky-600 dark:text-sky-300">
                {formatBytes(issue.reclaimable_bytes, lang)}
              </span>
            )}

            <span className="text-slate-500 dark:text-slate-400">
              {issue.item_count} {t.issues.itemsCount}
            </span>

            {hasSelectableSubItems && checked && (
              <span className="font-semibold text-sky-500">
                ({selectedSubItems.size} / {issue.affected_items.length} {t.issues.selectedCount})
              </span>
            )}

            <div className="ms-auto flex items-center gap-1.5">
              {onIgnoreIssue && !isFixed && (
                <button
                  onClick={() => onIgnoreIssue(issue)}
                  title={t.issues.ignoreIssue}
                  className="inline-flex items-center gap-1 rounded-lg border border-slate-200/80 px-2.5 py-1 text-[11px] font-semibold text-slate-500 transition hover:border-slate-300 hover:bg-slate-100 hover:text-slate-700 dark:border-slate-800 dark:text-slate-400 dark:hover:bg-slate-800 dark:hover:text-slate-200"
                >
                  <EyeOff className="h-3.5 w-3.5" />
                  <span>{t.issues.ignoreIssue}</span>
                </button>
              )}

              <button
                onClick={() => setExpanded((e) => !e)}
                className="inline-flex items-center gap-1 rounded-lg px-2.5 py-1 font-semibold text-slate-600 transition hover:bg-slate-100 dark:text-slate-300 dark:hover:bg-slate-800"
              >
                <span>{expanded ? t.issues.hideDetails : t.issues.showDetails}</span>
                {expanded ? <ChevronUp className="h-3.5 w-3.5" /> : <ChevronDown className="h-3.5 w-3.5" />}
              </button>
            </div>
          </div>
        </div>
      </div>

      {/* Expandable explanation + items */}
      {expanded && (
        <div className="space-y-4 border-t border-slate-200/70 bg-slate-50/70 p-4 dark:border-slate-800/80 dark:bg-slate-950/50">
          <div className="grid gap-3 md:grid-cols-2">
            <div className="rounded-xl border border-slate-200/70 bg-white/80 p-3 dark:border-slate-800 dark:bg-slate-900/70">
              <p className="text-xs font-bold text-slate-700 dark:text-slate-200">
                {t.issues.whyHappens}
              </p>
              <p className="mt-1 text-xs leading-relaxed text-slate-600 dark:text-slate-400">
                {pick(issue.explanation_en, issue.explanation_fa)}
              </p>
            </div>
            <div className="rounded-xl border border-slate-200/70 bg-white/80 p-3 dark:border-slate-800 dark:bg-slate-900/70">
              <p className="flex items-center gap-1.5 text-xs font-bold text-sky-600 dark:text-sky-300">
                <Wrench className="h-3.5 w-3.5" />
                {t.issues.whatFixDoes}
              </p>
              <p className="mt-1 text-xs leading-relaxed text-slate-600 dark:text-slate-400">
                {pick(issue.fix_preview_en, issue.fix_preview_fa)}
              </p>
            </div>
          </div>

          {issue.command_preview && (
            <div className="rounded-xl border border-slate-200/70 bg-slate-900 p-3 text-slate-100 dark:border-slate-800">
              <div className="mb-1 flex items-center gap-1.5 text-[11px] font-semibold text-slate-400">
                <Terminal className="h-3.5 w-3.5" />
                <span>{t.issues.commandPreview}</span>
              </div>
              <pre className="ltr-block overflow-x-auto font-mono text-xs text-sky-300">
                {issue.command_preview}
              </pre>
            </div>
          )}

          {issue.affected_items.length > 0 && (
            <div>
              <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
                <span className="text-xs font-bold text-slate-700 dark:text-slate-200">
                  {t.issues.affectedItems} ({issue.affected_items.length})
                </span>
                {hasSelectableSubItems && !isFixed && (
                  <div className="flex items-center gap-2 text-xs">
                    <button
                      onClick={() => onSetAllSubItems(issue.id, true)}
                      className="font-semibold text-sky-500 hover:underline"
                    >
                      {t.issues.selectAllItems}
                    </button>
                    <span className="text-slate-400">•</span>
                    <button
                      onClick={() => onSetAllSubItems(issue.id, false)}
                      className="font-semibold text-slate-500 hover:underline dark:text-slate-400"
                    >
                      {t.issues.deselectAllItems}
                    </button>
                  </div>
                )}
              </div>

              <div className="max-h-72 space-y-1.5 overflow-y-auto rounded-xl border border-slate-200/70 bg-white/80 p-2 dark:border-slate-800 dark:bg-slate-900/70">
                {issue.affected_items.map((item) => {
                  const subChecked = selectedSubItems.has(item.id);
                  const conf = item.confidence ? confidenceBadge(item.confidence) : null;
                  const locks = item.locking_processes ?? [];

                  return (
                    <div
                      key={item.id}
                      className="flex items-start gap-2.5 rounded-lg border border-transparent px-2.5 py-2 text-xs transition hover:border-slate-200 hover:bg-slate-50 dark:hover:border-slate-800 dark:hover:bg-slate-800/60"
                    >
                      {item.selectable && !isFixed && (
                        <input
                          type="checkbox"
                          checked={subChecked}
                          onChange={() => onToggleSubItem(issue.id, item.id)}
                          className="mt-0.5 h-4 w-4 cursor-pointer accent-sky-500"
                        />
                      )}
                      <div className="min-w-0 flex-1">
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <div className="flex min-w-0 flex-wrap items-center gap-1.5">
                            <span className="ltr-block truncate font-semibold text-slate-800 dark:text-slate-100">
                              {item.label}
                            </span>
                            {conf && (
                              <span
                                className={`rounded-full border px-1.5 py-0.5 text-[10px] font-semibold ${conf.cls}`}
                              >
                                {conf.label}
                              </span>
                            )}
                            {item.scheduled_reboot && (
                              <span className="inline-flex items-center gap-1 rounded-full border border-sky-500/30 bg-sky-500/10 px-1.5 py-0.5 text-[10px] font-semibold text-sky-600 dark:text-sky-300">
                                <CalendarClock className="h-3 w-3" />
                                {t.issues.scheduledReboot}
                              </span>
                            )}
                          </div>

                          <div className="flex shrink-0 items-center gap-1.5">
                            {item.size_bytes != null && item.size_bytes > 0 && (
                              <span className="rounded bg-slate-100 px-1.5 py-0.5 font-mono text-[11px] text-slate-600 dark:bg-slate-800 dark:text-slate-300">
                                {formatBytes(item.size_bytes, lang)}
                              </span>
                            )}
                            {item.can_open_explorer && onOpenInExplorer && (
                              <button
                                onClick={() => onOpenInExplorer(item.path_or_key)}
                                title={t.issues.openInExplorer}
                                className="inline-flex items-center gap-1 rounded border border-slate-200 bg-white px-1.5 py-0.5 text-[10px] font-semibold text-slate-600 transition hover:border-sky-500/40 hover:text-sky-600 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-300 dark:hover:text-sky-400"
                              >
                                <FolderOpen className="h-3 w-3" />
                                <span className="hidden sm:inline">{t.issues.openInExplorer}</span>
                              </button>
                            )}
                            {onIgnoreItem && !isFixed && (
                              <button
                                onClick={() => onIgnoreItem(issue, item)}
                                title={t.issues.ignoreItem}
                                className="inline-flex items-center rounded border border-slate-200 bg-white p-1 text-slate-400 transition hover:border-slate-300 hover:text-slate-700 dark:border-slate-700 dark:bg-slate-900 dark:hover:text-slate-200"
                              >
                                <EyeOff className="h-3 w-3" />
                              </button>
                            )}
                          </div>
                        </div>

                        <p className="ltr-block mt-0.5 truncate font-mono text-[11px] text-sky-600 dark:text-sky-400">
                          {item.path_or_key}
                        </p>

                        <div className="mt-1 flex flex-wrap items-center gap-2 text-[11px] text-slate-500 dark:text-slate-400">
                          {item.last_modified && (
                            <span className="inline-flex items-center gap-1">
                              <Clock className="h-3 w-3" />
                              {t.issues.lastModified}: {formatDateTime(item.last_modified, lang)}
                            </span>
                          )}
                          {locks.length > 0 && (
                            <span className="inline-flex items-center gap-1 rounded bg-rose-500/10 px-1.5 py-0.5 font-medium text-rose-600 dark:text-rose-300">
                              <Lock className="h-3 w-3" />
                              {t.issues.lockedBy}:{" "}
                              <span className="ltr-block font-mono">{locks.join(", ")}</span>
                            </span>
                          )}
                        </div>

                        {item.detail && (
                          <p className="ltr-block mt-0.5 break-all text-[11px] text-slate-500 dark:text-slate-400">
                            {item.detail}
                          </p>
                        )}
                      </div>
                    </div>
                  );
                })}
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  );
};
