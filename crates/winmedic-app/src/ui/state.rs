use crate::automation::leftover_watcher::DetectedUninstallEvent;
use crate::automation::settings::{load_settings, save_settings, WinMedicSettings};
use crate::index::growth::GrowthReport;
use crate::index::DiskOverviewBreakdown;
use crate::models::{FixBatchResult, ProgressEvent, RiskLevel, ScanReport, SystemOverview};
use crate::safety::verdict::{BatchExecuteResult, CleanupQueueItem};
use crate::scanners::app_caches::AppCachesScanReport;
use crate::scanners::app_uninstaller::InstalledAppRecord;
use crate::scanners::cli_tools::CliToolPackage;
use crate::scanners::context_menu::ContextMenuScanReport;
use crate::scanners::debloat_privacy::DebloatScanReport;
use crate::scanners::duplicates::DuplicatesScanReport;
use crate::scanners::large_files::LargeFilesReport;
use crate::scanners::ram_optimizer::{RamOptimizerSession, RamScanReport};
use crate::scanners::steam_games::SteamGamesReport;
use crate::utils::update_check::UpdateCheckResult;
use crate::v2_commands::DevAiScanReport;
use dioxus::prelude::*;
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lang {
    En,
    Fa,
}

impl Lang {
    pub fn is_fa(self) -> bool {
        self == Lang::Fa
    }
    pub fn dir(self) -> &'static str {
        if self == Lang::Fa { "rtl" } else { "ltr" }
    }
    pub fn code(self) -> &'static str {
        if self == Lang::Fa { "fa" } else { "en" }
    }
    pub fn t<'a>(self, en: &'a str, fa: &'a str) -> &'a str {
        if self == Lang::Fa { fa } else { en }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NavTab {
    Overview,
    AppCaches,
    DevAi,
    LargeFiles,
    AppsCli,
    DiskExplorer,
    RamOptimizer,
    SystemTools,
    WindowsHealth,
    Settings,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HealthSubTab {
    Hub,
    Registry,
    Leftovers,
    Network,
    Hardware,
    Startup,
    Security,
    Monitor,
    Backups,
    Debug,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ToastItem {
    pub id: String,
    pub kind: &'static str, // "success" | "error" | "info"
    pub text: String,
}

#[derive(Debug, Clone, PartialEq)]
pub struct CelebrationState {
    pub freed_bytes: u64,
    pub cleaned_count: usize,
    pub skipped_count: usize,
    pub batch_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FixConfirmKind {
    SafeClean,
    SelectedIssues {
        /// `(issue_id, optional_selected_sub_item_ids)`
        selections: Vec<(String, Option<Vec<String>>)>,
    },
    StandaloneTool {
        tool_name: String,
    },
    NetworkReset {
        component: String,
    },
    AutoCleanNow,
    DismCleanup,
    SystemSlimming {
        action_kind: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FixConfirmItemSummary {
    pub id: String,
    pub title_en: String,
    pub title_fa: String,
    pub category_label_en: String,
    pub category_label_fa: String,
    pub risk_level: RiskLevel,
    pub reclaimable_bytes: u64,
    pub requires_admin: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FixConfirmRequest {
    pub request_id: String,
    pub kind: FixConfirmKind,
    pub title_en: String,
    pub title_fa: String,
    pub subtitle_en: String,
    pub subtitle_fa: String,
    pub items: Vec<FixConfirmItemSummary>,
    pub total_reclaimable_bytes: u64,
    pub show_restore_point_toggle: bool,
    pub default_restore_point: bool,
    pub show_registry_backup_toggle: bool,
    pub default_registry_backup: bool,
    pub requires_admin: bool,
}

#[derive(Clone, Copy)]
pub struct AppCtx {
    pub lang: Signal<Lang>,
    pub dark_mode: Signal<bool>,
    pub high_contrast: Signal<bool>,
    pub is_elevated: Signal<bool>,
    pub settings: Signal<WinMedicSettings>,
    pub active_tab: Signal<NavTab>,
    pub health_subtab: Signal<HealthSubTab>,
    pub system_overview: Signal<Option<SystemOverview>>,
    pub disk_breakdown: Signal<Option<DiskOverviewBreakdown>>,
    pub growth_report: Signal<Option<GrowthReport>>,
    pub scan_report: Signal<Option<ScanReport>>,
    pub is_scanning: Signal<bool>,
    pub is_indexing: Signal<bool>,
    pub is_executing: Signal<bool>,
    pub active_progress: Signal<Option<ProgressEvent>>,
    pub live_logs: Signal<Vec<String>>,
    pub last_fix_result: Signal<Option<FixBatchResult>>,
    pub last_cleanup_result: Signal<Option<BatchExecuteResult>>,
    pub queue: Signal<Vec<CleanupQueueItem>>,
    pub inspector_open: Signal<bool>,
    pub removal_sheet_open: Signal<bool>,
    pub fix_confirm: Signal<Option<FixConfirmRequest>>,
    pub ignore_modal_open: Signal<bool>,
    pub year_recap_open: Signal<bool>,
    pub show_onboarding: Signal<bool>,
    pub celebration: Signal<Option<CelebrationState>>,
    pub toasts: Signal<Vec<ToastItem>>,
    pub active_drive: Signal<String>,
    pub cleanup_revision: Signal<u64>,
    pub ledger_revision: Signal<u64>,
    pub deep_dism: Signal<bool>,
    // Cached page scan reports so switching tabs never discards data or forces a re-scan
    pub cached_app_caches: Signal<Option<(u64, AppCachesScanReport)>>,
    pub cached_dev_ai: Signal<Option<(u64, DevAiScanReport)>>,
    pub cached_large_files: Signal<Option<(u64, u64, LargeFilesReport)>>,
    pub cached_duplicates: Signal<Option<(u64, DuplicatesScanReport)>>,
    pub cached_apps: Signal<Option<Vec<InstalledAppRecord>>>,
    pub cached_cli_tools: Signal<Option<Vec<CliToolPackage>>>,
    pub cached_ram_report: Signal<Option<RamScanReport>>,
    pub cached_ram_session: Signal<Option<RamOptimizerSession>>,
    pub cached_debloat: Signal<Option<DebloatScanReport>>,
    pub cached_context_menu: Signal<Option<ContextMenuScanReport>>,
    pub detected_uninstall_alerts: Signal<Vec<DetectedUninstallEvent>>,
    pub demo_mode: Signal<bool>,
    pub lifetime_freed_bytes: Signal<u64>,
    pub cached_steam_games: Signal<Option<SteamGamesReport>>,
    pub update_status: Signal<Option<UpdateCheckResult>>,
    pub update_alert_dismissed: Signal<bool>,
    pub is_checking_updates: Signal<bool>,
}

impl AppCtx {
    pub fn init_with_override(override_state: Option<(Lang, bool, NavTab)>) -> Self {
        let initial = load_settings();
        let elevated = override_state.is_none() && crate::utils::elevation::is_elevated();
        let (lang, dark_mode, active_tab, show_onboarding) = match override_state {
            Some((l, d, tab)) => (l, d, tab, false),
            None => {
                let l = if initial.language.eq_ignore_ascii_case("fa") {
                    Lang::Fa
                } else {
                    Lang::En
                };
                let d = !initial.theme.eq_ignore_ascii_case("light");
                (l, d, NavTab::Overview, !initial.onboarding_completed)
            }
        };
        let high_contrast = initial.high_contrast;

        Self {
            lang: Signal::new(lang),
            dark_mode: Signal::new(dark_mode),
            high_contrast: Signal::new(high_contrast),
            is_elevated: Signal::new(elevated),
            settings: Signal::new(initial),
            active_tab: Signal::new(active_tab),
            health_subtab: Signal::new(HealthSubTab::Hub),
            system_overview: Signal::new(None),
            disk_breakdown: Signal::new(None),
            growth_report: Signal::new(None),
            scan_report: Signal::new(None),
            is_scanning: Signal::new(false),
            is_indexing: Signal::new(false),
            is_executing: Signal::new(false),
            active_progress: Signal::new(None),
            live_logs: Signal::new(Vec::new()),
            last_fix_result: Signal::new(None),
            last_cleanup_result: Signal::new(None),
            queue: Signal::new(Vec::new()),
            inspector_open: Signal::new(false),
            removal_sheet_open: Signal::new(false),
            fix_confirm: Signal::new(None),
            ignore_modal_open: Signal::new(false),
            year_recap_open: Signal::new(false),
            show_onboarding: Signal::new(show_onboarding),
            celebration: Signal::new(None),
            toasts: Signal::new(Vec::new()),
            active_drive: Signal::new(r"C:\".to_string()),
            cleanup_revision: Signal::new(0),
            ledger_revision: Signal::new(0),
            deep_dism: Signal::new(false),
            cached_app_caches: Signal::new(None),
            cached_dev_ai: Signal::new(None),
            cached_large_files: Signal::new(None),
            cached_duplicates: Signal::new(None),
            cached_apps: Signal::new(None),
            cached_cli_tools: Signal::new(None),
            cached_ram_report: Signal::new(None),
            cached_ram_session: Signal::new(None),
            cached_debloat: Signal::new(None),
            cached_context_menu: Signal::new(None),
            detected_uninstall_alerts: Signal::new(Vec::new()),
            demo_mode: Signal::new(false),
            lifetime_freed_bytes: Signal::new(0),
            cached_steam_games: Signal::new(None),
            update_status: Signal::new(None),
            update_alert_dismissed: Signal::new(false),
            is_checking_updates: Signal::new(false),
        }
    }

    pub fn push_toast(&mut self, kind: &'static str, text: impl Into<String>) {
        let id = Uuid::new_v4().to_string();
        let text = text.into();
        self.toasts.write().push(ToastItem {
            id: id.clone(),
            kind,
            text,
        });
        let mut toasts_sig = self.toasts;
        spawn(async move {
            tokio::time::sleep(std::time::Duration::from_secs(4)).await;
            toasts_sig.write().retain(|t| t.id != id);
        });
    }

    pub fn persist_ui_prefs(&mut self) {
        let mut s = self.settings.peek().clone();
        s.theme = if *self.dark_mode.peek() {
            "dark".to_string()
        } else {
            "light".to_string()
        };
        s.language = self.lang.peek().code().to_string();
        s.high_contrast = *self.high_contrast.peek();
        self.settings.set(s.clone());
        spawn(async move {
            let _ = tokio::task::spawn_blocking(move || save_settings(&s)).await;
        });
    }

    pub fn is_queued(&self, path: &str) -> bool {
        let key = path.to_lowercase();
        self.queue
            .read()
            .iter()
            .any(|i| i.path.to_lowercase() == key)
    }

    pub fn toggle_queue_item(&mut self, item: CleanupQueueItem) {
        let key = item.path.to_lowercase();
        let mut q = self.queue.write();
        if let Some(pos) = q.iter().position(|i| i.path.to_lowercase() == key) {
            q.remove(pos);
        } else {
            q.push(item);
        }
    }

    pub fn add_queue_items(&mut self, items: Vec<CleanupQueueItem>) {
        let mut q = self.queue.write();
        for item in items {
            let key = item.path.to_lowercase();
            if !q.iter().any(|existing| existing.path.to_lowercase() == key) {
                q.push(item);
            }
        }
    }

    pub fn remove_queue_path(&mut self, path: &str) {
        let key = path.to_lowercase();
        self.queue.write().retain(|i| i.path.to_lowercase() != key);
    }

    pub fn queue_total_bytes(&self) -> u64 {
        self.queue.read().iter().map(|i| i.size_bytes).sum()
    }
}

pub fn use_app_ctx() -> AppCtx {
    use_context::<AppCtx>()
}
