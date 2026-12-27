use crate::models::{
    DiagnosticIssue, FixActionKind, IgnoreRule, IgnoreTargetKind, IssueCategory, RegistryTarget,
    ScanReport, Severity, SpaceLensReport,
};
use crate::utils::fs_utils::app_data_dir;
use chrono::Utc;
use std::fs;
use std::path::{Path, PathBuf};
use uuid::Uuid;

pub fn default_ignore_list_path() -> PathBuf {
    app_data_dir().join("ignore_list.json")
}

pub fn load_ignore_rules() -> Vec<IgnoreRule> {
    load_ignore_rules_from(&default_ignore_list_path())
}

pub fn load_ignore_rules_from(path: &Path) -> Vec<IgnoreRule> {
    let Ok(data) = fs::read_to_string(path) else {
        return Vec::new();
    };
    serde_json::from_str(&data).unwrap_or_default()
}

pub fn save_ignore_rules_to(path: &Path, rules: &[IgnoreRule]) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("Failed to create ignore list dir: {e}"))?;
    }
    let json = serde_json::to_string_pretty(rules)
        .map_err(|e| format!("Failed to serialize ignore rules: {e}"))?;

    let tmp_name = format!(
        "{}.tmp.{}",
        path.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("ignore_list.json"),
        Uuid::new_v4()
    );
    let tmp_path = path.with_file_name(tmp_name);
    fs::write(&tmp_path, json).map_err(|e| format!("Failed to write temp ignore list: {e}"))?;
    if let Err(e) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("Failed to commit ignore list atomically: {e}"));
    }
    Ok(())
}

pub fn add_ignore_rule(
    kind: IgnoreTargetKind,
    pattern: String,
    label: String,
) -> Result<IgnoreRule, String> {
    add_ignore_rule_to(&default_ignore_list_path(), kind, pattern, label)
}

pub fn add_ignore_rule_to(
    path: &Path,
    kind: IgnoreTargetKind,
    pattern: String,
    label: String,
) -> Result<IgnoreRule, String> {
    let trimmed = pattern.trim().to_string();
    if trimmed.is_empty() {
        return Err("Ignore pattern cannot be empty.".to_string());
    }
    let norm = normalize_pattern(&kind, &trimmed);
    let mut rules = load_ignore_rules_from(path);

    if let Some(existing) = rules
        .iter()
        .find(|r| r.kind == kind && normalize_pattern(&r.kind, &r.pattern) == norm)
    {
        return Ok(existing.clone());
    }

    let rule = IgnoreRule {
        id: Uuid::new_v4().to_string(),
        kind,
        pattern: trimmed,
        label: if label.trim().is_empty() {
            norm
        } else {
            label.trim().to_string()
        },
        created_at: Utc::now().to_rfc3339(),
    };
    rules.insert(0, rule.clone());
    save_ignore_rules_to(path, &rules)?;
    Ok(rule)
}

pub fn remove_ignore_rule(id: &str) -> Result<(), String> {
    remove_ignore_rule_from(&default_ignore_list_path(), id)
}

pub fn remove_ignore_rule_from(path: &Path, id: &str) -> Result<(), String> {
    let mut rules = load_ignore_rules_from(path);
    let before = rules.len();
    rules.retain(|r| r.id != id);
    if rules.len() == before {
        return Err(format!("Ignore rule '{id}' not found."));
    }
    save_ignore_rules_to(path, &rules)
}

pub fn normalize_path_str(p: &str) -> String {
    p.trim()
        .strip_prefix(r"\\?\")
        .unwrap_or(p.trim())
        .replace('/', "\\")
        .trim_end_matches('\\')
        .to_lowercase()
}

fn normalize_registry_key_str(pattern: &str) -> String {
    pattern
        .trim()
        .replace('/', "\\")
        .trim_end_matches('\\')
        .to_lowercase()
}

fn normalize_pattern(kind: &IgnoreTargetKind, pattern: &str) -> String {
    match kind {
        IgnoreTargetKind::Path => normalize_path_str(pattern),
        IgnoreTargetKind::RegistryKey => normalize_registry_key_str(pattern),
        IgnoreTargetKind::IssueId | IgnoreTargetKind::EventSignature => pattern.trim().to_lowercase(),
    }
}

pub fn path_matches_rule(candidate: &str, rule_pattern: &str) -> bool {
    let c = normalize_path_str(candidate);
    let r = normalize_path_str(rule_pattern);
    if c.is_empty() || r.is_empty() {
        return false;
    }
    c == r || c.starts_with(&format!("{r}\\"))
}

fn registry_target_matches(target: &RegistryTarget, rule_pattern: &str) -> bool {
    let r = normalize_registry_key_str(rule_pattern);
    if r.is_empty() {
        return false;
    }
    let key_only = normalize_registry_key_str(&format!("{}\\{}", target.hive, target.subkey));
    if key_only == r || key_only.starts_with(&format!("{r}\\")) {
        return true;
    }
    if let Some(ref vn) = target.value_name {
        let with_slash = format!("{key_only}\\{}", vn.trim().to_lowercase());
        let with_bracket = format!("{key_only}  [{}]", vn.trim().to_lowercase());
        if with_slash == r || with_bracket == r {
            return true;
        }
    }
    false
}

fn item_matches_registry_rule(path_or_key: &str, target: Option<&RegistryTarget>, rule_pattern: &str) -> bool {
    if let Some(t) = target {
        if registry_target_matches(t, rule_pattern) {
            return true;
        }
    }
    let r = normalize_registry_key_str(rule_pattern);
    let k = normalize_registry_key_str(path_or_key);
    if r.is_empty() || k.is_empty() {
        return false;
    }
    k == r || k.starts_with(&format!("{r}\\")) || k.starts_with(&format!("{r}  ["))
}

fn matches_event_signature(candidate_text: &str, rule_pattern: &str) -> bool {
    let sig = rule_pattern.trim().to_lowercase();
    if sig.is_empty() {
        return false;
    }
    let text = candidate_text.to_lowercase();
    if text == sig || text.contains(&sig) {
        return true;
    }
    if let Some((provider, event_id)) = sig.split_once(':') {
        let p = provider.trim();
        let id = event_id.trim();
        if !p.is_empty() && !id.is_empty() && text.contains(p) {
            return text.contains(&format!("(id {id})"))
                || text.contains(&format!("event {id}"))
                || text.contains(&format!("id {id}"))
                || text.contains(&format!(":{id}"));
        }
    }
    false
}

pub fn calculate_health_score_for_issues(issues: &[DiagnosticIssue]) -> u8 {
    let mut score: i32 = 100;
    for issue in issues {
        if issue.status == "fixed" {
            continue;
        }
        let penalty = match (&issue.category, &issue.severity) {
            (IssueCategory::CoreHealth, Severity::Critical) => 22,
            (IssueCategory::CoreHealth, Severity::Warning) => 10,
            (IssueCategory::CoreHealth, Severity::Info) => 3,
            (IssueCategory::Registry, Severity::Critical) => 12,
            (IssueCategory::Registry, Severity::Warning) => 6,
            (IssueCategory::Registry, Severity::Info) => 2,
            (IssueCategory::TempFiles, Severity::Warning) => 6,
            (IssueCategory::TempFiles, Severity::Info) => 2,
            (IssueCategory::DeletedLeftovers, Severity::Warning) => 5,
            (IssueCategory::DeletedLeftovers, Severity::Info) => 2,
            _ => 3,
        };
        score -= penalty;
    }
    score.clamp(15, 100) as u8
}

/// Applies all ignore rules to a `ScanReport` in-place, pruning matching issues/items/paths/registry entries
/// and recomputing `item_count`, `reclaimable_bytes`, `total_reclaimable_bytes`, `health_score`, and `ignored_count`.
pub fn apply_ignore_rules_to_report(report: &mut ScanReport, rules: &[IgnoreRule]) -> usize {
    if rules.is_empty() {
        report.total_reclaimable_bytes = report.issues.iter().map(|i| i.reclaimable_bytes).sum();
        report.health_score = calculate_health_score_for_issues(&report.issues);
        return 0;
    }

    let issue_rules: Vec<&IgnoreRule> = rules
        .iter()
        .filter(|r| r.kind == IgnoreTargetKind::IssueId)
        .collect();
    let path_rules: Vec<&IgnoreRule> = rules
        .iter()
        .filter(|r| r.kind == IgnoreTargetKind::Path)
        .collect();
    let reg_rules: Vec<&IgnoreRule> = rules
        .iter()
        .filter(|r| r.kind == IgnoreTargetKind::RegistryKey)
        .collect();
    let event_rules: Vec<&IgnoreRule> = rules
        .iter()
        .filter(|r| r.kind == IgnoreTargetKind::EventSignature)
        .collect();

    let mut newly_ignored = 0usize;
    let mut kept_issues: Vec<DiagnosticIssue> = Vec::with_capacity(report.issues.len());

    for mut issue in std::mem::take(&mut report.issues) {
        // 1. IssueId exact match
        if issue_rules
            .iter()
            .any(|r| issue.id.eq_ignore_ascii_case(r.pattern.trim()))
        {
            newly_ignored += 1;
            continue;
        }

        // 2. Issue-level EventSignature match
        if let Some(ref sig) = issue.ignore_signature {
            if event_rules
                .iter()
                .any(|r| matches_event_signature(sig, &r.pattern))
            {
                newly_ignored += 1;
                continue;
            }
        }

        // 3. Filter AffectedItems
        let orig_affected_len = issue.affected_items.len();
        let orig_item_count = issue.item_count;
        let mut removed_items_bytes = 0u64;
        let mut kept_items = Vec::with_capacity(orig_affected_len);

        for item in std::mem::take(&mut issue.affected_items) {
            let path_hit = path_rules
                .iter()
                .any(|r| path_matches_rule(&item.path_or_key, &r.pattern));
            let reg_hit = reg_rules.iter().any(|r| {
                item_matches_registry_rule(&item.path_or_key, item.registry_target.as_ref(), &r.pattern)
            });
            let ev_hit = event_rules.iter().any(|r| {
                matches_event_signature(&item.label, &r.pattern)
                    || matches_event_signature(&item.path_or_key, &r.pattern)
                    || matches_event_signature(&item.detail, &r.pattern)
            });

            if path_hit || reg_hit || ev_hit {
                removed_items_bytes =
                    removed_items_bytes.saturating_add(item.size_bytes.unwrap_or(0));
            } else {
                kept_items.push(item);
            }
        }

        let removed_items_count = orig_affected_len.saturating_sub(kept_items.len());
        issue.affected_items = kept_items;

        // 4. Filter FixActionKind internal lists BEFORE deciding whether to drop the entire issue
        let mut drop_issue = false;
        let mut action_remaining_targets: Option<usize> = None;
        match &mut issue.fix_action {
            FixActionKind::CleanPaths { paths, .. }
            | FixActionKind::DeepCleanTemp { paths, .. } => {
                let before = paths.len();
                paths.retain(|p| !path_rules.iter().any(|r| path_matches_rule(p, &r.pattern)));
                if before > 0 && paths.is_empty() {
                    drop_issue = true;
                } else if !paths.is_empty() && orig_item_count > orig_affected_len {
                    // Broad directory issue where `affected_items` is only a sample of files:
                    // keep the issue alive as long as underlying directory paths and unsampled files remain.
                    action_remaining_targets = Some(
                        orig_item_count
                            .saturating_sub(removed_items_count)
                            .max(1),
                    );
                }
            }
            FixActionKind::MoveToRecycleBin { paths }
            | FixActionKind::RemoveBrokenShortcuts { paths }
            | FixActionKind::CleanOldLogs { paths } => {
                let before = paths.len();
                paths.retain(|p| !path_rules.iter().any(|r| path_matches_rule(p, &r.pattern)));
                if before > 0 && paths.is_empty() {
                    drop_issue = true;
                } else if !paths.is_empty() {
                    action_remaining_targets = Some(paths.len());
                }
            }
            FixActionKind::CleanRegistryEntries { entries } => {
                let before = entries.len();
                entries.retain(|e| !reg_rules.iter().any(|r| registry_target_matches(e, &r.pattern)));
                if before > 0 && entries.is_empty() {
                    drop_issue = true;
                } else {
                    issue.item_count = entries.len();
                    action_remaining_targets = Some(entries.len());
                }
            }
            _ => {}
        }

        if drop_issue {
            newly_ignored += removed_items_count.max(1);
            continue;
        }

        if orig_affected_len > 0
            && issue.affected_items.is_empty()
            && action_remaining_targets.unwrap_or(0) == 0
        {
            newly_ignored += orig_affected_len.max(1);
            continue;
        }

        // 5. Recompute counts & reclaimable bytes
        if removed_items_count > 0 {
            newly_ignored += removed_items_count;
            if !matches!(issue.fix_action, FixActionKind::CleanRegistryEntries { .. }) {
                if orig_item_count == orig_affected_len && action_remaining_targets.is_none() {
                    issue.item_count = issue.affected_items.len();
                    if issue
                        .affected_items
                        .iter()
                        .all(|a| a.size_bytes.is_some())
                    {
                        issue.reclaimable_bytes = issue
                            .affected_items
                            .iter()
                            .filter_map(|a| a.size_bytes)
                            .sum();
                    } else {
                        issue.reclaimable_bytes =
                            issue.reclaimable_bytes.saturating_sub(removed_items_bytes);
                    }
                } else if let Some(rem) = action_remaining_targets {
                    issue.item_count = rem.max(issue.affected_items.len());
                    if orig_item_count == orig_affected_len
                        && !issue.affected_items.is_empty()
                        && issue.affected_items.iter().all(|a| a.size_bytes.is_some())
                    {
                        issue.reclaimable_bytes = issue
                            .affected_items
                            .iter()
                            .filter_map(|a| a.size_bytes)
                            .sum();
                    } else {
                        issue.reclaimable_bytes =
                            issue.reclaimable_bytes.saturating_sub(removed_items_bytes);
                    }
                } else {
                    issue.item_count = orig_item_count
                        .saturating_sub(removed_items_count)
                        .max(issue.affected_items.len());
                    issue.reclaimable_bytes =
                        issue.reclaimable_bytes.saturating_sub(removed_items_bytes);
                }
            }
        }

        kept_issues.push(issue);
    }

    report.issues = kept_issues;
    report.ignored_count = report.ignored_count.saturating_add(newly_ignored);
    report.total_reclaimable_bytes = report.issues.iter().map(|i| i.reclaimable_bytes).sum();
    report.health_score = calculate_health_score_for_issues(&report.issues);
    newly_ignored
}

/// Filters `SpaceLensReport.top_folders` and `top_files` against `IgnoreTargetKind::Path` rules.
pub fn apply_ignore_rules_to_space_lens(report: &mut SpaceLensReport, rules: &[IgnoreRule]) {
    let path_rules: Vec<&IgnoreRule> = rules
        .iter()
        .filter(|r| r.kind == IgnoreTargetKind::Path)
        .collect();
    if path_rules.is_empty() {
        return;
    }
    report
        .top_folders
        .retain(|e| !path_rules.iter().any(|r| path_matches_rule(&e.path, &r.pattern)));
    report
        .top_files
        .retain(|e| !path_rules.iter().any(|r| path_matches_rule(&e.path, &r.pattern)));
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{AffectedItem, RiskLevel, SpaceLensEntry, SystemOverview};

    struct TestTempDir(PathBuf);
    impl TestTempDir {
        fn new(prefix: &str) -> Self {
            let dir = std::env::temp_dir().join(format!("{prefix}_{}", Uuid::new_v4()));
            fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }
    }
    impl Drop for TestTempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn dummy_overview() -> SystemOverview {
        SystemOverview {
            hostname: "TEST".to_string(),
            os_name: "Windows 11".to_string(),
            os_version: "24H2".to_string(),
            os_build: "26100.1".to_string(),
            os_arch: "x64".to_string(),
            is_win11: true,
            is_server: false,
            webview2_version: None,
            cpu_brand: "Test CPU".to_string(),
            cpu_cores: 8,
            total_ram_bytes: 16_000_000_000,
            used_ram_bytes: 8_000_000_000,
            uptime_seconds: 100,
            system_drive_total_bytes: 500_000_000_000,
            system_drive_free_bytes: 200_000_000_000,
            is_admin: false,
            pending_reboot: false,
            last_scan_at: None,
            eventlog_baseline_at: None,
        }
    }

    fn dummy_item(id: &str, path: &str, size: Option<u64>, reg: Option<RegistryTarget>) -> AffectedItem {
        AffectedItem {
            id: id.to_string(),
            label: id.to_string(),
            path_or_key: path.to_string(),
            detail: String::new(),
            size_bytes: size,
            selectable: true,
            registry_target: reg,
            confidence: None,
            last_modified: None,
            can_open_explorer: false,
            locking_processes: vec![],
            scheduled_reboot: false,
        }
    }

    fn dummy_issue(
        id: &str,
        cat: IssueCategory,
        sev: Severity,
        bytes: u64,
        items: Vec<AffectedItem>,
        action: FixActionKind,
    ) -> DiagnosticIssue {
        DiagnosticIssue {
            id: id.to_string(),
            category: cat,
            severity: sev,
            risk_level: RiskLevel::Safe,
            requires_admin: false,
            auto_fixable: true,
            title_en: id.to_string(),
            title_fa: id.to_string(),
            summary_en: String::new(),
            summary_fa: String::new(),
            explanation_en: String::new(),
            explanation_fa: String::new(),
            fix_preview_en: String::new(),
            fix_preview_fa: String::new(),
            command_preview: None,
            reclaimable_bytes: bytes,
            item_count: items.len().max(1),
            affected_items: items,
            fix_action: action,
            status: "detected".to_string(),
            ignore_signature: None,
        }
    }

    #[test]
    fn test_ignore_list_atomic_roundtrip_in_temp_dir() {
        let tmp = TestTempDir::new("winmedic_ign_io");
        let file = tmp.0.join("ignore_list.json");

        let r1 = add_ignore_rule_to(
            &file,
            IgnoreTargetKind::Path,
            r"C:\NVIDIA".to_string(),
            "NVIDIA Driver Folder".to_string(),
        )
        .unwrap();
        // Duplicate normalized path returns existing rule
        let r1_dup = add_ignore_rule_to(
            &file,
            IgnoreTargetKind::Path,
            r"c:\nvidia\".to_string(),
            "Duplicate".to_string(),
        )
        .unwrap();
        assert_eq!(r1.id, r1_dup.id);
        assert_eq!(load_ignore_rules_from(&file).len(), 1);

        remove_ignore_rule_from(&file, &r1.id).unwrap();
        assert!(load_ignore_rules_from(&file).is_empty());
    }

    #[test]
    fn test_apply_ignore_rules_partial_and_full_filtering() {
        let mut report = ScanReport {
            scan_id: "s1".to_string(),
            scanned_at: Utc::now().to_rfc3339(),
            duration_ms: 10,
            categories_scanned: vec![IssueCategory::DeletedLeftovers, IssueCategory::Registry],
            health_score: 80,
            total_reclaimable_bytes: 3000,
            issues: vec![
                dummy_issue(
                    "deleted_driver_extraction_leftovers",
                    IssueCategory::DeletedLeftovers,
                    Severity::Warning,
                    3000,
                    vec![
                        dummy_item("drv_0", r"C:\NVIDIA", Some(1000), None),
                        dummy_item("drv_1", r"C:\AMD", Some(2000), None),
                    ],
                    FixActionKind::MoveToRecycleBin {
                        paths: vec![r"C:\NVIDIA".to_string(), r"C:\AMD".to_string()],
                    },
                ),
                dummy_issue(
                    "reg_broken_startup",
                    IssueCategory::Registry,
                    Severity::Warning,
                    0,
                    vec![dummy_item(
                        "r1",
                        r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run  [MyTool]",
                        None,
                        Some(RegistryTarget {
                            id: "r1".to_string(),
                            hive: "HKCU".to_string(),
                            subkey: r"Software\Microsoft\Windows\CurrentVersion\Run".to_string(),
                            value_name: Some("MyTool".to_string()),
                            display_value: "MyTool".to_string(),
                            missing_target: r"C:\Missing\mytool.exe".to_string(),
                            reason_en: String::new(),
                            reason_fa: String::new(),
                        }),
                    )],
                    FixActionKind::CleanRegistryEntries {
                        entries: vec![RegistryTarget {
                            id: "r1".to_string(),
                            hive: "HKCU".to_string(),
                            subkey: r"Software\Microsoft\Windows\CurrentVersion\Run".to_string(),
                            value_name: Some("MyTool".to_string()),
                            display_value: "MyTool".to_string(),
                            missing_target: r"C:\Missing\mytool.exe".to_string(),
                            reason_en: String::new(),
                            reason_fa: String::new(),
                        }],
                    },
                ),
                dummy_issue(
                    "core_pending_reboot",
                    IssueCategory::CoreHealth,
                    Severity::Info,
                    0,
                    vec![],
                    FixActionKind::ManualGuidanceOnly,
                ),
            ],
            system_overview: dummy_overview(),
            scanner_timings: vec![],
            ignored_count: 0,
        };

        let rules = vec![
            IgnoreRule {
                id: "1".to_string(),
                kind: IgnoreTargetKind::Path,
                pattern: r"c:\nvidia\".to_string(),
                label: "NVIDIA".to_string(),
                created_at: String::new(),
            },
            IgnoreRule {
                id: "2".to_string(),
                kind: IgnoreTargetKind::RegistryKey,
                pattern: r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run\MyTool".to_string(),
                label: "MyTool".to_string(),
                created_at: String::new(),
            },
            IgnoreRule {
                id: "3".to_string(),
                kind: IgnoreTargetKind::IssueId,
                pattern: "core_pending_reboot".to_string(),
                label: "Pending Reboot".to_string(),
                created_at: String::new(),
            },
        ];

        apply_ignore_rules_to_report(&mut report, &rules);

        assert_eq!(report.issues.len(), 1);
        assert_eq!(report.issues[0].id, "deleted_driver_extraction_leftovers");
        assert_eq!(report.issues[0].item_count, 1);
        assert_eq!(report.issues[0].reclaimable_bytes, 2000);
        assert_eq!(report.total_reclaimable_bytes, 2000);
        assert_eq!(report.health_score, 95); // 100 - 5 (DeletedLeftovers Warning)
        assert!(report.ignored_count >= 3);
        if let FixActionKind::MoveToRecycleBin { paths } = &report.issues[0].fix_action {
            assert_eq!(paths, &vec![r"C:\AMD".to_string()]);
        } else {
            panic!("expected MoveToRecycleBin");
        }
    }

    #[test]
    fn test_apply_ignore_rules_to_space_lens() {
        let mut sl = SpaceLensReport {
            drive_root: "C:\\".to_string(),
            total_bytes: 1000,
            free_bytes: 500,
            scanned_files: 10,
            scanned_dirs: 2,
            skipped_entries: 0,
            duration_ms: 5,
            top_folders: vec![
                SpaceLensEntry {
                    path: r"C:\Games".to_string(),
                    name: "Games".to_string(),
                    size_bytes: 300,
                    is_dir: true,
                    item_count: Some(5),
                    last_modified: None,
                    percent_of_drive: 30.0,
                },
                SpaceLensEntry {
                    path: r"C:\Work".to_string(),
                    name: "Work".to_string(),
                    size_bytes: 100,
                    is_dir: true,
                    item_count: Some(2),
                    last_modified: None,
                    percent_of_drive: 10.0,
                },
            ],
            top_files: vec![SpaceLensEntry {
                path: r"C:\Games\big.pak".to_string(),
                name: "big.pak".to_string(),
                size_bytes: 250,
                is_dir: false,
                item_count: None,
                last_modified: None,
                percent_of_drive: 25.0,
            }],
        };

        let rules = vec![IgnoreRule {
            id: "1".to_string(),
            kind: IgnoreTargetKind::Path,
            pattern: r"C:\Games".to_string(),
            label: "Games".to_string(),
            created_at: String::new(),
        }];

        apply_ignore_rules_to_space_lens(&mut sl, &rules);
        assert_eq!(sl.top_folders.len(), 1);
        assert_eq!(sl.top_folders[0].path, r"C:\Work");
        assert!(sl.top_files.is_empty());
    }

    #[test]
    fn test_registry_key_rule_normalizes_trailing_backslash() {
        let tmp = TestTempDir::new("winmedic_reg_norm");
        let file = tmp.0.join("ignore_list.json");

        let r1 = add_ignore_rule_to(
            &file,
            IgnoreTargetKind::RegistryKey,
            r"HKLM\SOFTWARE\Vendor\App\".to_string(),
            "Vendor App".to_string(),
        )
        .unwrap();
        let r2 = add_ignore_rule_to(
            &file,
            IgnoreTargetKind::RegistryKey,
            r"hklm/software/vendor/app".to_string(),
            "Dup".to_string(),
        )
        .unwrap();
        assert_eq!(r1.id, r2.id);

        let target = RegistryTarget {
            id: "u1".to_string(),
            hive: "HKLM".to_string(),
            subkey: r"SOFTWARE\Vendor\App".to_string(),
            value_name: None,
            display_value: "App".to_string(),
            missing_target: r"C:\Missing\app.exe".to_string(),
            reason_en: String::new(),
            reason_fa: String::new(),
        };
        assert!(registry_target_matches(&target, r"HKLM\SOFTWARE\Vendor\App\\\"));
        assert!(item_matches_registry_rule(
            r"HKLM\SOFTWARE\Vendor\App",
            Some(&target),
            r"HKLM\SOFTWARE\Vendor\App\"
        ));
    }

    #[test]
    fn test_ignoring_sample_affected_items_does_not_drop_broad_temp_issue() {
        let mut issue = dummy_issue(
            "temp_user",
            IssueCategory::TempFiles,
            Severity::Warning,
            10_000_000,
            vec![
                dummy_item("s1", r"C:\Users\me\AppData\Local\Temp\BigApp\a.tmp", Some(2_000_000), None),
                dummy_item("s2", r"C:\Users\me\AppData\Local\Temp\BigApp\b.tmp", Some(1_000_000), None),
            ],
            FixActionKind::DeepCleanTemp {
                paths: vec![r"C:\Users\me\AppData\Local\Temp".to_string()],
                schedule_reboot_if_locked: false,
            },
        );
        issue.item_count = 500;

        let mut report = ScanReport {
            scan_id: "s_broad".to_string(),
            scanned_at: Utc::now().to_rfc3339(),
            duration_ms: 5,
            categories_scanned: vec![IssueCategory::TempFiles],
            health_score: 90,
            total_reclaimable_bytes: 10_000_000,
            issues: vec![issue],
            system_overview: dummy_overview(),
            scanner_timings: vec![],
            ignored_count: 0,
        };

        // Ignoring only the subfolder of the 2 sample items must NOT drop the entire 500-file temp_user issue!
        let sub_rule = vec![IgnoreRule {
            id: "r_sub".to_string(),
            kind: IgnoreTargetKind::Path,
            pattern: r"C:\Users\me\AppData\Local\Temp\BigApp".to_string(),
            label: "BigApp Temp".to_string(),
            created_at: String::new(),
        }];
        apply_ignore_rules_to_report(&mut report, &sub_rule);
        assert_eq!(report.issues.len(), 1);
        assert_eq!(report.issues[0].id, "temp_user");
        assert_eq!(report.issues[0].item_count, 498);
        assert_eq!(report.issues[0].reclaimable_bytes, 7_000_000);
        assert!(report.issues[0].affected_items.is_empty());

        // Ignoring the entire root Temp folder DOES drop the issue
        let root_rule = vec![IgnoreRule {
            id: "r_root".to_string(),
            kind: IgnoreTargetKind::Path,
            pattern: r"C:\Users\me\AppData\Local\Temp".to_string(),
            label: "All Temp".to_string(),
            created_at: String::new(),
        }];
        apply_ignore_rules_to_report(&mut report, &root_rule);
        assert!(report.issues.is_empty());
    }

    #[test]
    fn test_whitelisted_leftover_folder_excluded_from_scan_report() {
        let issue = dummy_issue(
            "deleted_leftover_folders",
            IssueCategory::DeletedLeftovers,
            Severity::Info,
            3_000_000,
            vec![
                dummy_item("lf1", r"C:\Users\me\AppData\Local\PortableTool", Some(1_000_000), None),
                dummy_item("lf2", r"C:\Users\me\AppData\Local\OldGoneApp", Some(2_000_000), None),
            ],
            FixActionKind::MoveToRecycleBin {
                paths: vec![
                    r"C:\Users\me\AppData\Local\PortableTool".to_string(),
                    r"C:\Users\me\AppData\Local\OldGoneApp".to_string(),
                ],
            },
        );
        let mut report = ScanReport {
            scan_id: "s_wl".to_string(),
            scanned_at: Utc::now().to_rfc3339(),
            duration_ms: 5,
            categories_scanned: vec![IssueCategory::DeletedLeftovers],
            health_score: 95,
            total_reclaimable_bytes: 3_000_000,
            issues: vec![issue],
            system_overview: dummy_overview(),
            scanner_timings: vec![],
            ignored_count: 0,
        };

        let wl_rule = vec![IgnoreRule {
            id: "wl_1".to_string(),
            kind: IgnoreTargetKind::Path,
            pattern: r"C:\Users\me\AppData\Local\PortableTool".to_string(),
            label: "PortableTool".to_string(),
            created_at: String::new(),
        }];
        apply_ignore_rules_to_report(&mut report, &wl_rule);
        assert_eq!(report.issues.len(), 1);
        assert_eq!(report.issues[0].affected_items.len(), 1);
        assert_eq!(
            report.issues[0].affected_items[0].path_or_key,
            r"C:\Users\me\AppData\Local\OldGoneApp"
        );
        assert_eq!(report.issues[0].reclaimable_bytes, 2_000_000);
    }
}
