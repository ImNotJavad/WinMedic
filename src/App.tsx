import React, { useCallback, useEffect, useState } from "react";
import {
  addIgnoreRule,
  applySelectedFixes,
  clearDebugBuffers,
  createRestorePointNow,
  deleteBackup,
  exportReportFile,
  getDebugSnapshot,
  getSystemOverview,
  isTauriRuntime,
  listActionLogs,
  listBackups,
  listIgnoreRules,
  listSystemRestorePoints,
  listenDebugEvents,
  onProgressEvent,
  openBackupsFolder,
  openInExplorer,
  relaunchElevated,
  removeIgnoreRule,
  resetEventlogBaseline,
  restoreBackup,
  runDiagnosticScan,
  runSafeClean,
  runStandaloneTool,
  setEventlogBaseline,
  setVerboseDebug,
} from "./api/tauri";
import { FixConfirmModal } from "./components/FixConfirmModal";
import { HeaderBar } from "./components/HeaderBar";
import { IgnoreListModal } from "./components/IgnoreListModal";
import { LiveExecutionPanel } from "./components/LiveExecutionPanel";
import { Sidebar } from "./components/Sidebar";
import { ToastContainer, type ToastMessage } from "./components/ToastContainer";
import { I18nProvider, useI18n } from "./i18n";
import { ActionLogPage } from "./pages/ActionLogPage";
import { BackupsRestorePage } from "./pages/BackupsRestorePage";
import { CategoryIssuesPage } from "./pages/CategoryIssuesPage";
import { DashboardPage } from "./pages/DashboardPage";
import { DebugConsolePage } from "./pages/DebugConsolePage";
import { DevCachePage } from "./pages/DevCachePage";
import { HardwareHealthPage } from "./pages/HardwareHealthPage";
import { NetworkDoctorPage } from "./pages/NetworkDoctorPage";
import { SpaceLensPage } from "./pages/SpaceLensPage";
import { StartupManagerPage } from "./pages/StartupManagerPage";
import {
  ALL_ISSUE_CATEGORIES,
  type ActionLogEntry,
  type AffectedItem,
  type BackupEntry,
  type DebugSnapshot,
  type DiagnosticIssue,
  type FixBatchResult,
  type FixModalContext,
  type IgnoreRule,
  type IgnoreTargetKind,
  type IssueCategory,
  type NavTab,
  type ProgressEvent,
  type RestorePointInfo,
  type ScanReport,
  type SystemOverview,
} from "./types/diagnostics";

function normalizeWinPath(p: string): string {
  return p.trim().replace(/^\\\\\?\\/, "").replace(/\//g, "\\").replace(/\\+$/, "").toLowerCase();
}

function pathMatchesRule(candidate: string, rulePattern: string): boolean {
  const c = normalizeWinPath(candidate);
  const r = normalizeWinPath(rulePattern);
  if (!c || !r) return false;
  return c === r || c.startsWith(`${r}\\`);
}

function matchesEventSignature(candidateText: string, rulePattern: string): boolean {
  const sig = rulePattern.trim().toLowerCase();
  if (!sig) return false;
  const text = candidateText.toLowerCase();
  if (text === sig || text.includes(sig)) return true;
  const colonIdx = sig.indexOf(":");
  if (colonIdx > 0) {
    const provider = sig.slice(0, colonIdx).trim();
    const eventId = sig.slice(colonIdx + 1).trim();
    if (provider && eventId && text.includes(provider)) {
      return (
        text.includes(`(id ${eventId})`) ||
        text.includes(`event ${eventId}`) ||
        text.includes(`id ${eventId}`) ||
        text.includes(`:${eventId}`)
      );
    }
  }
  return false;
}

function calculateHealthScore(issues: DiagnosticIssue[]): number {
  let score = 100;
  for (const issue of issues) {
    if (issue.status === "fixed") continue;
    let penalty = 3;
    if (issue.category === "core_health") {
      penalty =
        issue.severity === "critical" ? 22 : issue.severity === "warning" ? 10 : 3;
    } else if (issue.category === "registry") {
      penalty =
        issue.severity === "critical" ? 12 : issue.severity === "warning" ? 6 : 2;
    } else if (issue.category === "temp_files") {
      penalty =
        issue.severity === "warning" ? 6 : issue.severity === "info" ? 2 : 3;
    } else if (issue.category === "deleted_leftovers") {
      penalty =
        issue.severity === "warning" ? 5 : issue.severity === "info" ? 2 : 3;
    } else if (issue.category === "dev_caches") {
      penalty = 3;
    }
    score -= penalty;
  }
  return Math.max(15, Math.min(100, score));
}

function pruneReportByRule(
  report: ScanReport,
  kind: IgnoreTargetKind,
  pattern: string
): ScanReport {
  const trimmed = pattern.trim();
  if (!trimmed) return report;
  const lowPattern = trimmed.replace(/\//g, "\\").toLowerCase();

  let removedCount = 0;
  const keptIssues: DiagnosticIssue[] = [];

  for (const issue of report.issues) {
    if (kind === "issue_id" && issue.id.toLowerCase() === trimmed.toLowerCase()) {
      removedCount += 1;
      continue;
    }

    if (
      kind === "event_signature" &&
      issue.ignore_signature &&
      matchesEventSignature(issue.ignore_signature, trimmed)
    ) {
      removedCount += 1;
      continue;
    }

    if (issue.affected_items.length > 0 && kind !== "issue_id") {
      const origLen = issue.affected_items.length;
      let removedBytes = 0;
      const keptItems = issue.affected_items.filter((item) => {
        let hit = false;
        if (kind === "path") {
          hit = pathMatchesRule(item.path_or_key, trimmed);
        } else if (kind === "registry_key") {
          const itemKey = item.registry_target
            ? `${item.registry_target.hive}\\${item.registry_target.subkey}${
                item.registry_target.value_name ? `\\${item.registry_target.value_name}` : ""
              }`.toLowerCase()
            : item.path_or_key.replace(/\//g, "\\").toLowerCase();
          hit =
            itemKey === lowPattern ||
            itemKey.startsWith(`${lowPattern}\\`) ||
            item.path_or_key.replace(/\//g, "\\").toLowerCase().startsWith(`${lowPattern}  [`);
        } else if (kind === "event_signature") {
          hit =
            matchesEventSignature(item.label, trimmed) ||
            matchesEventSignature(item.path_or_key, trimmed) ||
            matchesEventSignature(item.detail, trimmed);
        }
        if (hit) {
          removedBytes += item.size_bytes ?? 0;
        }
        return !hit;
      });

      if (keptItems.length === 0) {
        removedCount += origLen;
        continue;
      }

      if (keptItems.length < origLen) {
        removedCount += origLen - keptItems.length;
        const allHaveSizes = keptItems.every((i) => i.size_bytes != null);
        const nextBytes = allHaveSizes
          ? keptItems.reduce((s, i) => s + (i.size_bytes ?? 0), 0)
          : Math.max(0, issue.reclaimable_bytes - removedBytes);
        const nextCount =
          issue.item_count === origLen
            ? keptItems.length
            : Math.max(keptItems.length, issue.item_count - (origLen - keptItems.length));
        keptIssues.push({
          ...issue,
          affected_items: keptItems,
          item_count: nextCount,
          reclaimable_bytes: nextBytes,
        });
        continue;
      }
    }

    keptIssues.push(issue);
  }

  return {
    ...report,
    issues: keptIssues,
    health_score: calculateHealthScore(keptIssues),
    ignored_count: (report.ignored_count ?? 0) + removedCount,
    total_reclaimable_bytes: keptIssues.reduce(
      (s, i) => s + (i.status === "fixed" ? 0 : i.reclaimable_bytes),
      0
    ),
  };
}

const MainApp: React.FC = () => {
  const { t, pick } = useI18n();
  const [activeTab, setActiveTab] = useState<NavTab>("dashboard");
  const [darkMode, setDarkMode] = useState<boolean>(() => {
    const param = new URLSearchParams(window.location.search).get("theme");
    if (param === "light") return false;
    if (param === "dark") return true;
    const saved = localStorage.getItem("winmedic_theme");
    return saved !== "light";
  });

  const [systemOverview, setSystemOverview] = useState<SystemOverview | null>(null);
  const [report, setReport] = useState<ScanReport | null>(null);
  const [scannedCategories, setScannedCategories] = useState<Set<IssueCategory>>(new Set());
  const [deepDism, setDeepDism] = useState(false);

  const [selectedIssues, setSelectedIssues] = useState<Set<string>>(new Set());
  const [selectedSubItemsMap, setSelectedSubItemsMap] = useState<Record<string, Set<string>>>({});

  const [isBusy, setIsBusy] = useState(false);
  const [activeProgress, setActiveProgress] = useState<ProgressEvent | null>(null);
  const [liveLogs, setLiveLogs] = useState<string[]>([]);
  const [lastBatchResult, setLastBatchResult] = useState<FixBatchResult | null>(null);

  const [modalContext, setModalContext] = useState<FixModalContext | null>(null);
  const [ignoreModalOpen, setIgnoreModalOpen] = useState(false);
  const [ignoreRules, setIgnoreRules] = useState<IgnoreRule[]>([]);
  const [debugSnapshot, setDebugSnapshot] = useState<DebugSnapshot | null>(null);

  const [backups, setBackups] = useState<BackupEntry[]>([]);
  const [restorePoints, setRestorePoints] = useState<RestorePointInfo[]>([]);
  const [actionLogs, setActionLogs] = useState<ActionLogEntry[]>([]);
  const [toasts, setToasts] = useState<ToastMessage[]>([]);

  const pushToast = useCallback((kind: ToastMessage["kind"], text: string) => {
    const id = `${Date.now()}_${Math.random()}`;
    setToasts((prev) => [...prev, { id, kind, text }]);
    setTimeout(() => {
      setToasts((prev) => prev.filter((x) => x.id !== id));
    }, 4500);
  }, []);

  useEffect(() => {
    document.documentElement.classList.toggle("dark", darkMode);
    localStorage.setItem("winmedic_theme", darkMode ? "dark" : "light");
  }, [darkMode]);

  const refreshMeta = useCallback(async () => {
    if (!isTauriRuntime()) return;
    try {
      const [sys, bks, logs, rules] = await Promise.all([
        getSystemOverview(),
        listBackups(),
        listActionLogs(),
        listIgnoreRules().catch(() => [] as IgnoreRule[]),
      ]);
      setSystemOverview(sys);
      setBackups(bks);
      setActionLogs(logs);
      setIgnoreRules(rules);
      if (sys.is_admin) {
        listSystemRestorePoints()
          .then(setRestorePoints)
          .catch(() => {});
      }
    } catch (e) {
      console.error(e);
    }
  }, []);

  const refreshDebugSnapshot = useCallback(async () => {
    if (!isTauriRuntime()) return;
    try {
      const snap = await getDebugSnapshot();
      setDebugSnapshot(snap);
    } catch (e) {
      console.error(e);
    }
  }, []);

  useEffect(() => {
    refreshMeta();
    refreshDebugSnapshot();
  }, [refreshMeta, refreshDebugSnapshot]);

  useEffect(() => {
    if (activeTab === "debug") {
      refreshDebugSnapshot();
    }
  }, [activeTab, refreshDebugSnapshot]);

  useEffect(() => {
    let disposed = false;
    let unlisten: (() => void) | undefined;
    onProgressEvent((ev) => {
      setActiveProgress(ev);
      if (ev.log_line) {
        setLiveLogs((prev) => [...prev.slice(-120), ev.log_line!]);
      }
    }).then((fn) => {
      if (disposed) {
        fn();
      } else {
        unlisten = fn;
      }
    });
    return () => {
      disposed = true;
      if (unlisten) unlisten();
    };
  }, []);

  useEffect(() => {
    let disposed = false;
    let unlisten: (() => void) | undefined;
    listenDebugEvents((ev) => {
      setDebugSnapshot((prev) => {
        if (!prev) return prev;
        if (ev.kind === "ipc") {
          const { kind: _k, ...rec } = ev;
          return {
            ...prev,
            ipc_calls: [...prev.ipc_calls.slice(-499), rec],
          };
        }
        if (ev.kind === "profile") {
          const { kind: _k, ...rec } = ev;
          return {
            ...prev,
            profiler_entries: [...prev.profiler_entries.slice(-499), rec],
          };
        }
        if (ev.kind === "skipped") {
          const { kind: _k, ...rec } = ev;
          return {
            ...prev,
            skipped_items: [...prev.skipped_items.slice(-499), rec],
          };
        }
        const { kind: _k, ...rec } = ev;
        return {
          ...prev,
          command_executions: [...prev.command_executions.slice(-199), rec],
        };
      });
    }).then((fn) => {
      if (disposed) {
        fn();
      } else {
        unlisten = fn;
      }
    });
    return () => {
      disposed = true;
      if (unlisten) unlisten();
    };
  }, []);

  // Pre-select safe/high/medium sub-items when new issues arrive (keep Low confidence unchecked by default)
  const initializeSelectionsFromIssues = (issues: DiagnosticIssue[]) => {
    setSelectedSubItemsMap((prev) => {
      const next = { ...prev };
      for (const issue of issues) {
        const defaultSelectedIds = issue.affected_items
          .filter((a) => a.selectable && a.confidence !== "low")
          .map((a) => a.id);
        const existing = next[issue.id];
        if (!existing) {
          if (issue.affected_items.some((a) => a.selectable)) {
            next[issue.id] = new Set(defaultSelectedIds);
          }
        } else {
          // Prune deleted sub-items after re-scan
          const validIds = new Set(issue.affected_items.map((a) => a.id));
          const pruned = new Set(Array.from(existing).filter((id) => validIds.has(id)));
          next[issue.id] = pruned;
        }
      }
      return next;
    });
  };

  const handleRunScan = async (
    categories: IssueCategory[],
    options?: { preserveBatchResult?: boolean }
  ): Promise<ScanReport | null> => {
    if (!isTauriRuntime()) {
      pushToast(
        "info",
        pick(
          "Please run inside the WinMedic desktop window (Tauri) to scan your Windows PC.",
          "برای اسکن واقعی ویندوز، برنامه را در محیط دسکتاپ WinMedic اجرا کنید."
        )
      );
      return null;
    }

    setIsBusy(true);
    setLiveLogs([]);
    if (!options?.preserveBatchResult) {
      setLastBatchResult(null);
    }
    setActiveProgress({
      operation: "scan",
      stage: "init",
      percent: 5,
      message_en: "Starting Windows diagnostic scan...",
      message_fa: "در حال آغاز اسکن عیب‌یابی ویندوز...",
      log_line: null,
    });

    try {
      const res = await runDiagnosticScan(categories, deepDism);

      setReport(res);

      setScannedCategories((prev) => {
        const next = new Set(prev);
        res.categories_scanned.forEach((c) => next.add(c));
        categories.forEach((c) => next.add(c));
        return next;
      });
      setSystemOverview(res.system_overview);
      initializeSelectionsFromIssues(res.issues);
      await refreshMeta();

      if (!options?.preserveBatchResult) {
        pushToast(
          "success",
          pick(
            `Scan completed: ${res.issues.length} item(s) found.`,
            `اسکن با موفقیت پایان یافت: ${res.issues.length} مورد شناسایی شد.`
          )
        );
      }

      return res;
    } catch (err) {
      pushToast("error", String(err));
      return null;
    } finally {
      setIsBusy(false);
      setActiveProgress(null);
    }
  };

  const handleToggleIssue = (issueId: string) => {
    setSelectedIssues((prev) => {
      const next = new Set(prev);
      if (next.has(issueId)) {
        next.delete(issueId);
      } else {
        next.add(issueId);
      }
      return next;
    });
  };

  const handleToggleSubItem = (issueId: string, itemId: string) => {
    const cur = new Set(selectedSubItemsMap[issueId] ?? []);
    if (cur.has(itemId)) cur.delete(itemId);
    else cur.add(itemId);

    setSelectedSubItemsMap((prev) => ({ ...prev, [issueId]: cur }));
    setSelectedIssues((selPrev) => {
      const nextSel = new Set(selPrev);
      if (cur.size > 0) nextSel.add(issueId);
      else nextSel.delete(issueId);
      return nextSel;
    });
  };

  const handleSetAllSubItems = (issueId: string, all: boolean) => {
    const issue = report?.issues.find((i) => i.id === issueId);
    if (!issue) return;
    setSelectedSubItemsMap((prev) => ({
      ...prev,
      [issueId]: all
        ? new Set(issue.affected_items.filter((a) => a.selectable).map((a) => a.id))
        : new Set(),
    }));
    setSelectedIssues((selPrev) => {
      const nextSel = new Set(selPrev);
      if (all) nextSel.add(issueId);
      else nextSel.delete(issueId);
      return nextSel;
    });
  };

  const handleSelectMode = (category: IssueCategory, mode: "safe" | "all" | "none") => {
    if (!report) return;
    const catIssues = report.issues.filter(
      (i) => i.category === category && i.auto_fixable && i.status !== "fixed"
    );
    setSelectedIssues((prev) => {
      const next = new Set(prev);
      for (const iss of catIssues) {
        if (mode === "none") next.delete(iss.id);
        else if (mode === "all") next.add(iss.id);
        else if (mode === "safe") {
          if (iss.risk_level === "safe") next.add(iss.id);
          else next.delete(iss.id);
        }
      }
      return next;
    });
  };

  const modalSelectedIssues: DiagnosticIssue[] = (() => {
    if (!modalContext || !report) return [];
    if (modalContext.mode === "safe_clean") {
      return report.issues.filter(
        (i) => i.auto_fixable && i.risk_level === "safe" && i.status !== "fixed"
      );
    }
    return report.issues.filter(
      (i) =>
        i.category === modalContext.category &&
        selectedIssues.has(i.id) &&
        i.auto_fixable &&
        i.status !== "fixed"
    );
  })();

  const handleSafeCleanClick = async () => {
    if (!isTauriRuntime()) {
      pushToast(
        "info",
        pick(
          "Please run inside the WinMedic desktop window (Tauri) to clean your Windows PC.",
          "برای پاکسازی واقعی ویندوز، برنامه را در محیط دسکتاپ WinMedic اجرا کنید."
        )
      );
      return;
    }

    let currentReport = report;
    if (!currentReport) {
      currentReport = await handleRunScan(ALL_ISSUE_CATEGORIES);
      if (!currentReport) return;
    }

    const safeCount = currentReport.issues.filter(
      (i) => i.auto_fixable && i.risk_level === "safe" && i.status !== "fixed"
    ).length;

    if (safeCount === 0) {
      pushToast("info", t.modal.safeCleanEmpty);
      return;
    }

    setModalContext({ mode: "safe_clean" });
  };

  const handleConfirmFixes = async (opts: {
    createRestorePoint: boolean;
    backupRegistry: boolean;
  }) => {
    if (!modalContext || modalSelectedIssues.length === 0) return;
    const currentContext = modalContext;
    const targetIssues = [...modalSelectedIssues];
    const affectedCats = Array.from(new Set(targetIssues.map((i) => i.category)));

    setModalContext(null);
    setIsBusy(true);
    setLiveLogs([]);

    try {
      let batchRes: FixBatchResult;
      if (currentContext.mode === "safe_clean") {
        batchRes = await runSafeClean(opts.createRestorePoint, opts.backupRegistry);
      } else {
        const selections = targetIssues.map((iss) => {
          const hasSelectable = iss.affected_items.some((a) => a.selectable);
          const chosen = selectedSubItemsMap[iss.id];
          return {
            issue_id: iss.id,
            selected_item_ids: hasSelectable && chosen ? Array.from(chosen) : null,
          };
        });

        batchRes = await applySelectedFixes({
          selections,
          create_restore_point: opts.createRestorePoint,
          backup_registry: opts.backupRegistry,
        });
      }

      setLastBatchResult(batchRes);

      // Update issue statuses locally first for immediate responsiveness
      setReport((prev) => {
        if (!prev) return prev;
        const map = new Map(batchRes.results.map((r) => [r.issue_id, r]));
        const nextIssues = prev.issues.map((iss) => {
          const r = map.get(iss.id);
          if (!r) return iss;
          const nextStatus: DiagnosticIssue["status"] =
            r.success && !r.partial ? "fixed" : r.partial ? "partial" : "failed";
          return { ...iss, status: nextStatus };
        });
        return {
          ...prev,
          issues: nextIssues,
        };
      });

      // Clear fixed selections
      setSelectedIssues((prev) => {
        const next = new Set(prev);
        for (const r of batchRes.results) {
          if (r.success && !r.partial) next.delete(r.issue_id);
        }
        return next;
      });

      const hasFailures = batchRes.results.some((r) => !r.success);
      if (batchRes.total_items_fixed === 0 && hasFailures) {
        const firstFail = batchRes.results.find((r) => !r.success);
        pushToast(
          "error",
          firstFail
            ? pick(firstFail.message_en, firstFail.message_fa)
            : pick(
                "No items were fixed; one or more operations failed.",
                "هیچ موردی برطرف نشد؛ یک یا چند عملیات با خطا مواجه شد."
              )
        );
      } else {
        pushToast(
          "success",
          pick(
            `Applied fixes: ${batchRes.total_items_fixed} item(s) fixed.`,
            `عملیات انجام شد: ${batchRes.total_items_fixed} مورد برطرف شد.`
          )
        );
      }

      // Automatically trigger immediate re-scan of affected categories while preserving batch summary
      if (affectedCats.length > 0) {
        await handleRunScan(affectedCats, { preserveBatchResult: true });
      } else {
        await refreshMeta();
      }
    } catch (err) {
      pushToast("error", String(err));
    } finally {
      setIsBusy(false);
      setActiveProgress(null);
    }
  };

  const handleRunStandaloneTool = async (toolName: string) => {
    if (!isTauriRuntime()) return;
    setIsBusy(true);
    setLiveLogs([]);
    try {
      const res = await runStandaloneTool(toolName, false);
      setLastBatchResult({
        run_id: `tool_${Date.now()}`,
        started_at: new Date().toISOString(),
        finished_at: new Date().toISOString(),
        restore_point_created: false,
        restore_point_message_en: "Standalone Windows repair utility finished.",
        restore_point_message_fa: "اجرای ابزار رسمی ویندوز به پایان رسید.",
        total_freed_bytes: res.freed_bytes,
        total_items_fixed: res.items_fixed,
        results: [res],
      });

      pushToast(
        res.success ? "success" : "error",
        pick(res.message_en, res.message_fa)
      );

      if (
        toolName === "sfc_scannow" ||
        toolName === "dism_restore" ||
        toolName === "reset_wu" ||
        toolName === "archive_clear_eventlogs"
      ) {
        await handleRunScan(["core_health"], { preserveBatchResult: true });
      } else {
        await refreshMeta();
      }
    } catch (err) {
      pushToast("error", String(err));
    } finally {
      setIsBusy(false);
      setActiveProgress(null);
    }
  };

  const handleElevate = async () => {
    try {
      await relaunchElevated();
    } catch (err) {
      pushToast("error", String(err));
    }
  };

  const handleOpenInExplorer = async (path: string) => {
    if (!isTauriRuntime()) return;
    try {
      await openInExplorer(path);
    } catch (err) {
      pushToast("error", String(err));
    }
  };

  const handleAddIgnoreRule = async (
    kind: IgnoreTargetKind,
    pattern: string,
    label: string
  ) => {
    if (!isTauriRuntime()) return;
    try {
      await addIgnoreRule(kind, pattern, label);
      const updated = await listIgnoreRules();
      setIgnoreRules(updated);
      setReport((prev) => (prev ? pruneReportByRule(prev, kind, pattern) : prev));
      pushToast(
        "success",
        pick(
          `Added ignore rule: ${label || pattern}`,
          `قانون نادیده‌گیری اضافه شد: ${label || pattern}`
        )
      );
    } catch (err) {
      pushToast("error", String(err));
    }
  };

  const handleRemoveIgnoreRule = async (id: string) => {
    if (!isTauriRuntime()) return;
    try {
      await removeIgnoreRule(id);
      const updated = await listIgnoreRules();
      setIgnoreRules(updated);
      pushToast("info", pick("Ignore rule removed.", "قانون نادیده‌گیری حذف شد."));
      if (scannedCategories.size > 0) {
        await handleRunScan(Array.from(scannedCategories), { preserveBatchResult: true });
      }
    } catch (err) {
      pushToast("error", String(err));
    }
  };

  const handleIgnoreIssue = (issue: DiagnosticIssue) => {
    void handleAddIgnoreRule("issue_id", issue.id, pick(issue.title_en, issue.title_fa));
  };

  const handleIgnoreItem = (issue: DiagnosticIssue, item: AffectedItem) => {
    const trimmedKey = item.path_or_key.trim();
    const isRegistryKey =
      Boolean(item.registry_target) ||
      issue.category === "registry" ||
      /^(HKLM|HKCU|HKCR|HKU|HKCC)\\/i.test(trimmedKey);

    if (isRegistryKey) {
      const pattern = item.registry_target
        ? `${item.registry_target.hive}\\${item.registry_target.subkey}${
            item.registry_target.value_name ? `\\${item.registry_target.value_name}` : ""
          }`
        : trimmedKey;
      void handleAddIgnoreRule("registry_key", pattern, item.label);
      return;
    }

    const isEventLogContext =
      issue.id.startsWith("core_ev_") ||
      issue.id.includes("eventlog") ||
      /^EventLog\\/i.test(trimmedKey);

    if (isEventLogContext) {
      const match = item.label.match(
        /^(?:\[(?:CRITICAL|ERROR|WARNING|INFO)\]\s+)?(.+?)\s*\(ID\s+(\d+)\)/i
      );
      if (match) {
        const sig = `${match[1].trim()}:${match[2]}`;
        void handleAddIgnoreRule("event_signature", sig, item.label);
        return;
      }
      if (issue.ignore_signature && issue.ignore_signature.includes(":")) {
        void handleAddIgnoreRule("event_signature", issue.ignore_signature, item.label);
        return;
      }
      void handleAddIgnoreRule(
        "issue_id",
        issue.id,
        pick(issue.title_en, issue.title_fa)
      );
      return;
    }

    void handleAddIgnoreRule("path", item.path_or_key, item.label);
  };

  const handleCreateRestorePoint = async (desc: string) => {
    setIsBusy(true);
    try {
      const [ok, msgEn, msgFa] = await createRestorePointNow(desc);
      pushToast(ok ? "success" : "info", pick(msgEn, msgFa));
      await refreshMeta();
    } catch (err) {
      pushToast("error", String(err));
    } finally {
      setIsBusy(false);
    }
  };

  const handleRestoreBackup = async (id: string) => {
    setIsBusy(true);
    try {
      const updated = await restoreBackup(id);
      pushToast(
        "success",
        pick(
          `Restored registry key ${updated.hive}\\${updated.subkey}`,
          `کلید رجیستری ${updated.hive}\\${updated.subkey} با موفقیت بازیابی شد.`
        )
      );
      await refreshMeta();
    } catch (err) {
      pushToast("error", String(err));
    } finally {
      setIsBusy(false);
    }
  };

  const handleDeleteBackup = async (id: string) => {
    try {
      await deleteBackup(id);
      await refreshMeta();
      pushToast("info", pick("Backup deleted.", "بکاپ حذف شد."));
    } catch (err) {
      pushToast("error", String(err));
    }
  };

  const handleSetEventlogBaseline = async () => {
    if (!isTauriRuntime()) return;
    try {
      await setEventlogBaseline();
      await refreshMeta();
      await handleRunScan(["core_health"]);
    } catch (err) {
      pushToast("error", String(err));
    }
  };

  const handleResetEventlogBaseline = async () => {
    if (!isTauriRuntime()) return;
    try {
      await resetEventlogBaseline();
      await refreshMeta();
      await handleRunScan(["core_health"]);
    } catch (err) {
      pushToast("error", String(err));
    }
  };

  const handleExportReport = async () => {
    if (!report) return;
    try {
      const path = await exportReportFile(JSON.stringify(report, null, 2));
      pushToast(
        "success",
        pick(`Report exported to ${path}`, `گزارش در مسیر ${path} ذخیره شد.`)
      );
    } catch (err) {
      pushToast("error", String(err));
    }
  };

  const handleClearDebugBuffers = async () => {
    if (!isTauriRuntime()) return;
    try {
      await clearDebugBuffers();
      setDebugSnapshot((prev) =>
        prev
          ? {
              ...prev,
              ipc_calls: [],
              profiler_entries: [],
              skipped_items: [],
              command_executions: [],
            }
          : prev
      );
      pushToast("info", pick("Debug buffers cleared.", "بافرهای دیباگ پاک شدند."));
    } catch (err) {
      pushToast("error", String(err));
    }
  };

  const handleToggleVerboseDebug = async (enabled: boolean) => {
    if (!isTauriRuntime()) return;
    try {
      const next = await setVerboseDebug(enabled);
      setDebugSnapshot((prev) => (prev ? { ...prev, verbose_debug: next } : prev));
    } catch (err) {
      pushToast("error", String(err));
    }
  };

  const isAdmin = systemOverview?.is_admin ?? false;
  const issues = report?.issues ?? [];

  return (
    <div className="flex h-screen w-screen overflow-hidden bg-slate-100 text-slate-900 dark:bg-slate-950 dark:text-slate-100">
      <Sidebar
        activeTab={activeTab}
        onSelectTab={setActiveTab}
        issues={issues}
        isAdmin={isAdmin}
        backupsCount={backups.length}
        ignoreRulesCount={ignoreRules.length}
        onOpenIgnoreModal={() => setIgnoreModalOpen(true)}
      />

      <div className="flex min-w-0 flex-1 flex-col overflow-hidden">
        <HeaderBar
          activeTab={activeTab}
          isAdmin={isAdmin}
          hasReport={Boolean(report)}
          darkMode={darkMode}
          ignoreRulesCount={ignoreRules.length}
          onToggleTheme={() => setDarkMode((d) => !d)}
          onElevate={handleElevate}
          onExportReport={handleExportReport}
          onRefreshSystem={refreshMeta}
          onOpenIgnoreModal={() => setIgnoreModalOpen(true)}
        />

        <main className="flex-1 space-y-5 overflow-y-auto p-6">
          <LiveExecutionPanel
            activeProgress={activeProgress}
            liveLogs={liveLogs}
            lastBatchResult={lastBatchResult}
            onDismissResult={() => setLastBatchResult(null)}
          />

          {activeTab === "dashboard" && (
            <DashboardPage
              systemOverview={systemOverview}
              report={report}
              isBusy={isBusy}
              deepDism={deepDism}
              ignoreRulesCount={ignoreRules.length}
              onToggleDeepDism={setDeepDism}
              onRunScan={(cats) => {
                void handleRunScan(cats);
              }}
              onSafeClean={() => {
                void handleSafeCleanClick();
              }}
              onOpenIgnoreModal={() => setIgnoreModalOpen(true)}
              onNavigate={setActiveTab}
              onElevate={handleElevate}
            />
          )}

          {(activeTab === "core_health" ||
            activeTab === "registry" ||
            activeTab === "temp_files" ||
            activeTab === "deleted_leftovers") && (
            <CategoryIssuesPage
              category={activeTab}
              issues={issues}
              hasScannedCategory={scannedCategories.has(activeTab)}
              isBusy={isBusy}
              isAdmin={isAdmin}
              eventlogBaselineAt={systemOverview?.eventlog_baseline_at ?? null}
              selectedIssues={selectedIssues}
              selectedSubItemsMap={selectedSubItemsMap}
              onToggleIssue={handleToggleIssue}
              onToggleSubItem={handleToggleSubItem}
              onSetAllSubItems={handleSetAllSubItems}
              onSelectMode={handleSelectMode}
              onScanCategory={(c) => {
                void handleRunScan([c]);
              }}
              onOpenFixModal={(c) => setModalContext({ mode: "category", category: c })}
              onRunStandaloneTool={handleRunStandaloneTool}
              onSetEventlogBaseline={handleSetEventlogBaseline}
              onResetEventlogBaseline={handleResetEventlogBaseline}
              onElevate={handleElevate}
              onOpenInExplorer={handleOpenInExplorer}
              onIgnoreIssue={handleIgnoreIssue}
              onIgnoreItem={handleIgnoreItem}
            />
          )}

          {activeTab === "dev_caches" && (
            <DevCachePage
              issues={issues}
              hasScannedCategory={scannedCategories.has("dev_caches")}
              isBusy={isBusy}
              isAdmin={isAdmin}
              selectedIssues={selectedIssues}
              selectedSubItemsMap={selectedSubItemsMap}
              onToggleIssue={handleToggleIssue}
              onToggleSubItem={handleToggleSubItem}
              onSetAllSubItems={handleSetAllSubItems}
              onSelectMode={handleSelectMode}
              onScanCategory={() => {
                void handleRunScan(["dev_caches"]);
              }}
              onOpenFixModal={() =>
                setModalContext({ mode: "category", category: "dev_caches" })
              }
              onElevate={handleElevate}
              onOpenInExplorer={handleOpenInExplorer}
              onIgnoreIssue={handleIgnoreIssue}
              onIgnoreItem={handleIgnoreItem}
            />
          )}

          {activeTab === "space_lens" && (
            <SpaceLensPage
              isBusy={isBusy}
              onOpenInExplorer={handleOpenInExplorer}
              onIgnorePath={async (path: string, label?: string) => {
                await handleAddIgnoreRule("path", path, label ?? path);
              }}
              onRefreshAfterAction={refreshMeta}
              onNotify={pushToast}
            />
          )}

          {activeTab === "network_doctor" && (
            <NetworkDoctorPage
              isAdmin={isAdmin}
              isBusy={isBusy}
              onElevate={handleElevate}
              onRefreshAfterAction={refreshMeta}
              onNotify={pushToast}
            />
          )}

          {activeTab === "hardware_health" && (
            <HardwareHealthPage
              isAdmin={isAdmin}
              onElevate={handleElevate}
              onNotify={pushToast}
            />
          )}

          {activeTab === "startup_manager" && (
            <StartupManagerPage
              isAdmin={isAdmin}
              onElevate={handleElevate}
              onRefreshAfterAction={refreshMeta}
              onNotify={pushToast}
            />
          )}

          {activeTab === "backups" && (
            <BackupsRestorePage
              backups={backups}
              restorePoints={restorePoints}
              isAdmin={isAdmin}
              isBusy={isBusy}
              onRefresh={refreshMeta}
              onCreateRestorePoint={handleCreateRestorePoint}
              onRestoreBackup={handleRestoreBackup}
              onDeleteBackup={handleDeleteBackup}
              onOpenBackupsFolder={() => openBackupsFolder().catch(() => {})}
            />
          )}

          {activeTab === "logs" && <ActionLogPage logs={actionLogs} />}

          {activeTab === "debug" && (
            <DebugConsolePage
              snapshot={debugSnapshot}
              onRefreshSnapshot={refreshDebugSnapshot}
              onClearBuffers={handleClearDebugBuffers}
              onToggleVerbose={handleToggleVerboseDebug}
              onOpenLogsFolder={(path: string) => {
                if (path) void handleOpenInExplorer(path);
              }}
              onNotify={pushToast}
            />
          )}
        </main>
      </div>

      <FixConfirmModal
        open={modalContext !== null}
        modalContext={modalContext}
        selectedIssues={modalSelectedIssues}
        isAdmin={isAdmin}
        onClose={() => setModalContext(null)}
        onElevate={handleElevate}
        onConfirm={handleConfirmFixes}
      />

      <IgnoreListModal
        open={ignoreModalOpen}
        rules={ignoreRules}
        isBusy={isBusy}
        onClose={() => setIgnoreModalOpen(false)}
        onAddRule={handleAddIgnoreRule}
        onRemoveRule={handleRemoveIgnoreRule}
      />

      <ToastContainer
        toasts={toasts}
        onRemove={(id) => setToasts((prev) => prev.filter((x) => x.id !== id))}
      />
    </div>
  );
};

export function App() {
  return (
    <I18nProvider>
      <MainApp />
    </I18nProvider>
  );
}

export default App;
