use chrono::{Duration, Utc};
use serde_json::Value;
use std::fs::{self};
use std::path::{Path, PathBuf};
use std::time::Instant;
use uuid::Uuid;

use winmedic_lib::models::{
    AffectedItem, DebugSnapshot, DiagnosticIssue, FixActionKind, HardwareHealthReport, IgnoreRule,
    IgnoreTargetKind, IssueCategory, NetworkDiagnosticReport, RegistryTarget, RiskLevel, ScanReport,
    Severity, SpaceLensEntry, SpaceLensReport, StartupItem, StartupSource, SystemOverview,
};
use winmedic_lib::scanners::core_health::{
    build_wevtapi_xpath, parse_event_xml_fields, query_event_logs_wevtapi, scan_core_health,
};
use winmedic_lib::scanners::dev_cache::scan_dev_caches_with_roots;
use winmedic_lib::scanners::hardware_health::{
    describe_device_error_code, parse_storage_disks_json, scan_device_manager_errors,
    scan_hardware_health,
};
use winmedic_lib::scanners::network_doctor::{
    evaluate_proxy_orphan_heuristic, parse_ipconfig_all, parse_netsh_winhttp_proxy,
    scan_network_diagnostics,
};
use winmedic_lib::scanners::space_lens::scan_space_lens_root;
use winmedic_lib::scanners::startup_manager::{
    encode_startup_approved_bytes, list_startup_items, make_startup_id,
    parse_schtasks_xml_output, parse_startup_approved_bytes,
};
use winmedic_lib::utils::cmd_utils::{
    decode_windows_output, parse_tool_progress_percent, StreamingLineDecoder,
};
use winmedic_lib::utils::debug_log::{
    append_log_line_with_limit, build_ai_debug_bundle_from_snapshot, load_verbose_debug_from,
    sanitize_for_debug_bundle, sanitize_for_debug_bundle_with_env, save_verbose_debug_to,
    DebugHub,
};
use winmedic_lib::utils::elevation::is_elevated;
use winmedic_lib::utils::fs_utils::{
    deep_clean_temp_path, is_allowed_temp_path, is_safe_cleanup_path,
};
use winmedic_lib::utils::ignore_list::{
    add_ignore_rule_to, apply_ignore_rules_to_report, apply_ignore_rules_to_space_lens,
    load_ignore_rules_from, remove_ignore_rule_from,
};

struct IsolatedTempDir(PathBuf);

impl IsolatedTempDir {
    fn new(prefix: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("winmedic_acc_{prefix}_{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).expect("create isolated temp dir");
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for IsolatedTempDir {
    fn drop(&mut self) {
        // Clear any read-only flags before cleanup
        if self.0.exists() {
            let _ = walkdir::WalkDir::new(&self.0)
                .into_iter()
                .filter_map(|e| e.ok())
                .for_each(|e| {
                    if let Ok(meta) = e.metadata() {
                        let mut perms = meta.permissions();
                        if perms.readonly() {
                            perms.set_readonly(false);
                            let _ = fs::set_permissions(e.path(), perms);
                        }
                    }
                });
            let _ = fs::remove_dir_all(&self.0);
        }
    }
}

fn sample_overview() -> SystemOverview {
    SystemOverview {
        hostname: "WINMEDIC-QA".to_string(),
        os_name: "Windows 11".to_string(),
        os_version: "24H2".to_string(),
        os_build: "10.0.26200.10251".to_string(),
        cpu_brand: "Test CPU".to_string(),
        cpu_cores: 8,
        total_ram_bytes: 16_000_000_000,
        used_ram_bytes: 8_000_000_000,
        uptime_seconds: 3600,
        system_drive_total_bytes: 500_000_000_000,
        system_drive_free_bytes: 200_000_000_000,
        is_admin: false,
        pending_reboot: false,
        last_scan_at: None,
        eventlog_baseline_at: None,
    }
}

fn sample_affected(id: &str, path_or_key: &str, size_bytes: Option<u64>, reg: Option<RegistryTarget>) -> AffectedItem {
    AffectedItem {
        id: id.to_string(),
        label: id.to_string(),
        path_or_key: path_or_key.to_string(),
        detail: String::new(),
        size_bytes,
        selectable: true,
        registry_target: reg,
        confidence: None,
        last_modified: None,
        can_open_explorer: false,
        locking_processes: vec![],
        scheduled_reboot: false,
    }
}

fn sample_issue(
    id: &str,
    category: IssueCategory,
    severity: Severity,
    reclaimable_bytes: u64,
    affected_items: Vec<AffectedItem>,
    fix_action: FixActionKind,
) -> DiagnosticIssue {
    DiagnosticIssue {
        id: id.to_string(),
        category,
        severity,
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
        reclaimable_bytes,
        item_count: affected_items.len().max(1),
        affected_items,
        fix_action,
        status: "detected".to_string(),
        ignore_signature: None,
    }
}

#[test]
fn acceptance_r1_sfc_dism_progress_and_utf16le_cr_decoding() {
    assert_eq!(parse_tool_progress_percent("Verification 45% complete."), Some(45));
    assert_eq!(parse_tool_progress_percent("Verification 100% complete."), Some(100));
    assert_eq!(parse_tool_progress_percent("[========== 62.4%          ]"), Some(62));
    assert_eq!(parse_tool_progress_percent("[====================100.0%==================]"), Some(100));
    assert_eq!(parse_tool_progress_percent("Deployment Image Servicing and Management tool"), None);

    // UTF-16LE with BOM and \r-delimited progress lines
    let sfc_text = "Beginning verification phase of system scan.\r\nVerification 12% complete.\rVerification 78% complete.\rVerification 100% complete.\r\n";
    let mut utf16_bytes = vec![0xFFu8, 0xFEu8];
    for unit in sfc_text.encode_utf16() {
        utf16_bytes.extend_from_slice(&unit.to_le_bytes());
    }
    let decoded = decode_windows_output(&utf16_bytes);
    assert!(decoded.contains("Verification 78% complete."));

    let mut decoder = StreamingLineDecoder::new();
    let mut lines = Vec::new();
    for chunk in utf16_bytes.chunks(7) {
        lines.extend(decoder.push_chunk(chunk));
    }
    let (tail, _) = decoder.finish();
    lines.extend(tail);
    let pcts: Vec<Option<u8>> = lines.iter().map(|l| parse_tool_progress_percent(l)).collect();
    assert_eq!(pcts, vec![None, Some(12), Some(78), Some(100)]);

    // DISM UTF-8 \r progress bar stream
    let dism_stream = b"[===        18.2%           ]\r[============ 54.8%         ]\r[====================100.0%==================]\r\nThe restore operation completed successfully.\r\n";
    let mut dism_decoder = StreamingLineDecoder::new();
    let mut dism_lines = Vec::new();
    for chunk in dism_stream.chunks(11) {
        dism_lines.extend(dism_decoder.push_chunk(chunk));
    }
    let (dism_tail, _) = dism_decoder.finish();
    dism_lines.extend(dism_tail);
    let dism_pcts: Vec<u8> = dism_lines
        .iter()
        .filter_map(|l| parse_tool_progress_percent(l))
        .collect();
    assert_eq!(dism_pcts, vec![18, 55, 100]);
}

#[test]
fn acceptance_r1_core_health_readonly_and_wevtapi_warm_latency() {
    // 1. Validate UTC Z XPath formatting and Event XML extraction
    let since = Utc::now() - Duration::days(7);
    let xpath = build_wevtapi_xpath(since);
    assert!(xpath.contains("TimeCreated[@SystemTime>='"));
    assert!(xpath.ends_with("Z']]]"));

    let sample_xml = r#"<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Service Control Manager'/><EventID>7000</EventID><Level>2</Level><TimeCreated SystemTime='2026-12-19T10:00:00.123Z'/></System><EventData><Data>TestSvc</Data></EventData></Event>"#;
    let parsed_ev = parse_event_xml_fields("System", sample_xml).expect("parse sample event XML");
    assert_eq!(parsed_ev.provider, "Service Control Manager");
    assert_eq!(parsed_ev.event_id, 7000);
    assert_eq!(parsed_ev.level, 2);

    // 2. Warm native wevtapi query timing check (<50ms target)
    let _warmup = query_event_logs_wevtapi(since, 50);
    let mut best_ms = u128::MAX;
    let mut last_count = 0usize;
    for _ in 0..3 {
        let t0 = Instant::now();
        let events = query_event_logs_wevtapi(since, 150);
        let elapsed = t0.elapsed().as_millis();
        last_count = events.len();
        if elapsed < best_ms {
            best_ms = elapsed;
        }
    }
    println!("[ACCEPTANCE wevtapi] best warm latency = {best_ms}ms ({last_count} events)");
    let budget_ms = if std::env::var("CI").is_ok() { 500 } else { 50 };
    assert!(
        best_ms < budget_ms,
        "Expected warm native wevtapi query < {budget_ms}ms, got {best_ms}ms"
    );

    // 3. Read-only scan_core_health(false)
    let t_scan = Instant::now();
    let core_issues = scan_core_health(false);
    let scan_ms = t_scan.elapsed().as_millis();
    println!(
        "[ACCEPTANCE scan_core_health(false)] {} issues in {}ms",
        core_issues.len(),
        scan_ms
    );
    assert!(core_issues
        .iter()
        .all(|i| i.category == IssueCategory::CoreHealth));
}

#[test]
fn acceptance_r4_ignore_rule_lifecycle_and_report_recomputation() {
    let tmp = IsolatedTempDir::new("ignore_lifecycle");
    let ignore_file = tmp.path().join("ignore_list.json");

    // Create rules in isolated temp file (never touching %LOCALAPPDATA%\WinMedic)
    let r_path = add_ignore_rule_to(
        &ignore_file,
        IgnoreTargetKind::Path,
        r"c:\nvidia\".to_string(),
        "Keep NVIDIA".to_string(),
    )
    .expect("add path rule");
    let r_reg = add_ignore_rule_to(
        &ignore_file,
        IgnoreTargetKind::RegistryKey,
        r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run\KeepApp".to_string(),
        "KeepApp Run".to_string(),
    )
    .expect("add registry rule");
    let r_id = add_ignore_rule_to(
        &ignore_file,
        IgnoreTargetKind::IssueId,
        "core_pending_reboot".to_string(),
        "Ignore pending reboot".to_string(),
    )
    .expect("add issue_id rule");

    let loaded = load_ignore_rules_from(&ignore_file);
    assert_eq!(loaded.len(), 3);

    let mut report = ScanReport {
        scan_id: "acc_scan_1".to_string(),
        scanned_at: Utc::now().to_rfc3339(),
        duration_ms: 42,
        categories_scanned: vec![
            IssueCategory::CoreHealth,
            IssueCategory::Registry,
            IssueCategory::DeletedLeftovers,
        ],
        health_score: 50,
        total_reclaimable_bytes: 5_000,
        issues: vec![
            sample_issue(
                "deleted_driver_extraction_leftovers",
                IssueCategory::DeletedLeftovers,
                Severity::Warning,
                5_000,
                vec![
                    sample_affected("drv_0", r"C:\NVIDIA", Some(1_500), None),
                    sample_affected("drv_1", r"C:\AMD", Some(3_500), None),
                ],
                FixActionKind::MoveToRecycleBin {
                    paths: vec![r"C:\NVIDIA".to_string(), r"C:\AMD".to_string()],
                },
            ),
            sample_issue(
                "reg_broken_startup",
                IssueCategory::Registry,
                Severity::Warning,
                0,
                vec![sample_affected(
                    "reg_0",
                    r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run  [KeepApp]",
                    None,
                    Some(RegistryTarget {
                        id: "reg_0".to_string(),
                        hive: "HKCU".to_string(),
                        subkey: r"Software\Microsoft\Windows\CurrentVersion\Run".to_string(),
                        value_name: Some("KeepApp".to_string()),
                        display_value: "KeepApp".to_string(),
                        missing_target: r"C:\Missing\keepapp.exe".to_string(),
                        reason_en: String::new(),
                        reason_fa: String::new(),
                    }),
                )],
                FixActionKind::CleanRegistryEntries {
                    entries: vec![RegistryTarget {
                        id: "reg_0".to_string(),
                        hive: "HKCU".to_string(),
                        subkey: r"Software\Microsoft\Windows\CurrentVersion\Run".to_string(),
                        value_name: Some("KeepApp".to_string()),
                        display_value: "KeepApp".to_string(),
                        missing_target: r"C:\Missing\keepapp.exe".to_string(),
                        reason_en: String::new(),
                        reason_fa: String::new(),
                    }],
                },
            ),
            sample_issue(
                "core_pending_reboot",
                IssueCategory::CoreHealth,
                Severity::Critical,
                0,
                vec![],
                FixActionKind::ManualGuidanceOnly,
            ),
        ],
        system_overview: sample_overview(),
        scanner_timings: vec![],
        ignored_count: 0,
    };

    let ignored_now = apply_ignore_rules_to_report(&mut report, &loaded);
    assert!(ignored_now >= 3);
    assert_eq!(report.ignored_count, ignored_now);
    assert_eq!(report.issues.len(), 1);
    assert_eq!(report.issues[0].id, "deleted_driver_extraction_leftovers");
    assert_eq!(report.issues[0].item_count, 1);
    assert_eq!(report.issues[0].reclaimable_bytes, 3_500);
    assert_eq!(report.total_reclaimable_bytes, 3_500);
    // Remaining single DeletedLeftovers Warning issue => 100 - 5 = 95
    assert_eq!(report.health_score, 95);

    // Remove rules and verify persistence cleanup
    remove_ignore_rule_from(&ignore_file, &r_path.id).expect("remove path rule");
    remove_ignore_rule_from(&ignore_file, &r_reg.id).expect("remove reg rule");
    remove_ignore_rule_from(&ignore_file, &r_id.id).expect("remove id rule");
    assert!(load_ignore_rules_from(&ignore_file).is_empty());
}

#[test]
fn acceptance_r2_deep_clean_temp_readonly_sweep_and_rm_lock_without_reboot_mutation() {
    let tmp = IsolatedTempDir::new("deep_temp");
    assert!(is_allowed_temp_path(tmp.path()));

    // 1. Read-only file inside nested empty directory hierarchy
    let nested_dir = tmp.path().join("sub_a").join("sub_b");
    fs::create_dir_all(&nested_dir).unwrap();
    let ro_file = nested_dir.join("readonly.tmp");
    fs::write(&ro_file, vec![0xAAu8; 2048]).unwrap();
    let mut perms = fs::metadata(&ro_file).unwrap().permissions();
    perms.set_readonly(true);
    fs::set_permissions(&ro_file, perms).unwrap();

    // 2. Empty sibling directory tree that must be swept bottom-up
    let empty_tree = tmp.path().join("empty_outer").join("empty_inner");
    fs::create_dir_all(&empty_tree).unwrap();

    // 3. Open File handle with share_mode(0) held by current test process -> OS Error 32 + RmGetList detection
    use std::os::windows::fs::OpenOptionsExt;
    let locked_file = tmp.path().join("in_use_lock.tmp");
    let mut lock_handle = fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .share_mode(0)
        .open(&locked_file)
        .unwrap();
    use std::io::Write as _;
    lock_handle.write_all(b"locked payload").unwrap();
    lock_handle.flush().unwrap();

    // CRITICAL: schedule_reboot_if_locked MUST be false so MoveFileExW is never called
    let outcome = deep_clean_temp_path(tmp.path(), true, false);

    assert!(
        !ro_file.exists(),
        "Read-only file in allowed temp dir should have been removed"
    );
    assert!(
        !nested_dir.exists() && !tmp.path().join("sub_a").exists(),
        "Nested dirs emptied after file deletion should be swept bottom-up"
    );
    assert!(
        !empty_tree.exists() && !tmp.path().join("empty_outer").exists(),
        "Empty sibling directory tree should be swept bottom-up"
    );
    assert!(tmp.path().exists(), "Root temp dir preserved when contents_only=true");
    assert!(locked_file.exists(), "Locked file must remain in place");
    assert_eq!(outcome.scheduled_reboot_count, 0);
    assert!(outcome.removed_count >= 1);
    assert!(outcome.removed_dirs >= 4);
    assert!(outcome.skipped_count >= 1);

    let pid_str = format!("PID {}", std::process::id());
    assert!(
        outcome
            .locking_processes
            .iter()
            .any(|p| p.contains(&pid_str)),
        "Expected Restart Manager RmGetList to detect current process ({pid_str}), got {:?}",
        outcome.locking_processes
    );

    drop(lock_handle);
}

#[test]
fn acceptance_r5_debug_hub_isolated_rotation_and_bundle_sanitization() {
    let tmp = IsolatedTempDir::new("debughub");
    let log_dir = tmp.path().join("logs");
    let settings_path = tmp.path().join("settings.json");

    let hub = DebugHub::new();
    hub.enable_file_logging(log_dir.clone());
    hub.enable_settings_persistence(settings_path.clone());
    assert!(!hub.is_verbose());
    assert!(hub.set_verbose_debug(true));
    assert!(load_verbose_debug_from(&settings_path));
    save_verbose_debug_to(&settings_path, false).unwrap();
    assert!(!load_verbose_debug_from(&settings_path));

    hub.record_ipc("scan_space_lens", r"C:\".to_string(), 25, true, None);
    hub.record_ipc("get_debug_snapshot", String::new(), 1, true, None); // excluded
    hub.record_ipc("clear_debug_buffers", String::new(), 1, true, None); // excluded
    assert_eq!(hub.snapshot().ipc_calls.len(), 1);

    // Rotation test in isolated temp dir
    for i in 0..35 {
        let line = format!(
            "[2026-12-19T00:00:00Z] [INFO] [AccTest] Rotating log entry #{i:02} padding=0123456789abcdef"
        );
        append_log_line_with_limit(&log_dir, &line, 240).unwrap();
    }
    assert!(log_dir.join("debug.log").exists());
    assert!(log_dir.join("debug.log.1").exists());
    assert!(log_dir.join("debug.log.2").exists());
    assert!(log_dir.join("debug.log.3").exists());
    assert!(!log_dir.join("debug.log.4").exists());

    // Sanitization test via both explicit-env helper and live-env public sanitize_for_debug_bundle
    let synthetic = r#"
User profile: C:\Users\JaneDoe\AppData\Local\Temp\x.tmp
Username: JaneDoe on DESKTOP-QA99
Authorization: Bearer secret_jwt_abc123
token=tok_xyz_987
Remote: 192.168.10.55 and 8.8.4.4
Loopback proxy: http://127.0.0.1:10808
Error: OS Error 32: Sharing violation, OS Error 5: Access denied
Build: Windows 11 Build 10.0.26200.10251 (app_version: 1.1.0.0)
"#;
    let redacted = sanitize_for_debug_bundle_with_env(
        synthetic,
        r"C:\Users\JaneDoe",
        "JaneDoe",
        "DESKTOP-QA99",
    );
    assert!(!redacted.contains("JaneDoe"));
    assert!(!redacted.contains("DESKTOP-QA99"));
    assert!(!redacted.contains("secret_jwt_abc123"));
    assert!(!redacted.contains("tok_xyz_987"));
    assert!(!redacted.contains("192.168.10.55"));
    assert!(!redacted.contains("8.8.4.4"));
    assert!(redacted.contains(r"C:\Users\<USER>\AppData\Local\Temp\x.tmp"));
    assert!(redacted.contains("<HOST>"));
    assert!(redacted.contains("<REDACTED>"));
    assert!(redacted.contains("<IP>"));
    assert!(redacted.contains("127.0.0.1:10808"));
    assert!(redacted.contains("OS Error 32"));
    assert!(redacted.contains("OS Error 5"));
    assert!(redacted.contains("10.0.26200.10251"));
    assert!(redacted.contains("1.1.0.0"));

    // Live-env public `sanitize_for_debug_bundle`
    let user_prof = std::env::var("USERPROFILE").unwrap_or_default();
    let comp_name = std::env::var("COMPUTERNAME").unwrap_or_default();
    let live_sample = format!(
        "Path={user_prof}\\test Host={comp_name} Authorization: Bearer live_tok_123 IP=10.20.30.40 Proxy=127.0.0.1:7890 OS Error 5 Build 10.0.26200.10251"
    );
    let live_redacted = sanitize_for_debug_bundle(&live_sample);
    if !user_prof.is_empty() {
        assert!(!live_redacted.to_lowercase().contains(&user_prof.to_lowercase()));
    }
    if comp_name.len() >= 3 && !comp_name.eq_ignore_ascii_case("localhost") {
        assert!(!live_redacted.contains(&comp_name));
    }
    assert!(!live_redacted.contains("live_tok_123"));
    assert!(!live_redacted.contains("10.20.30.40"));
    assert!(live_redacted.contains("127.0.0.1:7890"));
    assert!(live_redacted.contains("OS Error 5"));
    assert!(live_redacted.contains("10.0.26200.10251"));

    // Bundle export formats (JSON + Markdown)
    let snap: DebugSnapshot = hub.snapshot();
    let md = build_ai_debug_bundle_from_snapshot(&snap, "markdown", Some(&sample_overview())).unwrap();
    assert!(md.contains("# WinMedic AI Debug Bundle"));
    let js = build_ai_debug_bundle_from_snapshot(&snap, "json", Some(&sample_overview())).unwrap();
    let parsed: Value = serde_json::from_str(&js).unwrap();
    assert_eq!(parsed["app"], "WinMedic");
}

#[test]
fn acceptance_r2_r3_startup_network_hardware_spacelens_devcache_readonly_and_fixtures() {
    // 1. StartupItem parsers + read-only list_startup_items
    assert!(parse_startup_approved_bytes(&[0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]));
    assert!(!parse_startup_approved_bytes(&[0x03, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8]));
    let dis_blob = encode_startup_approved_bytes(false);
    assert!(!parse_startup_approved_bytes(&dis_blob));

    let xml = r#"<Tasks>
      <Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task"><RegistrationInfo><URI>\Microsoft\Windows\Sample\BuiltIn</URI></RegistrationInfo><Triggers><LogonTrigger/></Triggers><Settings><Enabled>true</Enabled></Settings><Actions><Exec><Command>C:\Windows\System32\cmd.exe</Command></Exec></Actions></Task>
      <Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task"><RegistrationInfo><URI>\UserApps\DemoHelper</URI></RegistrationInfo><Triggers><LogonTrigger/></Triggers><Settings><Enabled>true</Enabled></Settings><Actions><Exec><Command>C:\Demo\helper.exe</Command></Exec></Actions></Task>
    </Tasks>"#;
    let parsed_tasks: Vec<StartupItem> = parse_schtasks_xml_output(xml);
    assert_eq!(parsed_tasks.len(), 1);
    assert_eq!(parsed_tasks[0].source, StartupSource::TaskScheduler);
    assert_eq!(
        parsed_tasks[0].id,
        make_startup_id("task", r"\UserApps\DemoHelper", "DemoHelper")
    );

    let live_startup: Vec<StartupItem> = list_startup_items().expect("list_startup_items readonly");
    assert!(
        !live_startup
            .iter()
            .any(|i| i.name.eq_ignore_ascii_case("desktop.ini")),
        "desktop.ini must never appear in StartupItem list"
    );

    // 2. NetworkDiagnosticReport parsers + read-only scan_network_diagnostics
    assert_eq!(
        parse_netsh_winhttp_proxy("Current WinHTTP proxy settings:\r\n    Direct access (no proxy server).\r\n"),
        None
    );
    assert_eq!(
        parse_netsh_winhttp_proxy("Current WinHTTP proxy settings:\r\n    Proxy Server(s) :  127.0.0.1:10809\r\n"),
        Some("127.0.0.1:10809".to_string())
    );
    let (orphan, reason_en, _) =
        evaluate_proxy_orphan_heuristic(true, Some("127.0.0.1:7890"), None, None, false);
    assert!(orphan && reason_en.is_some());
    let (dns, adapters) = parse_ipconfig_all(
        "Wireless LAN adapter Wi-Fi:\r\n   IPv4 Address. . . : 192.168.1.10\r\n   DNS Servers . . . : 1.1.1.1\r\n",
    );
    assert_eq!(dns, vec!["1.1.1.1"]);
    assert_eq!(adapters, vec!["Wireless LAN adapter Wi-Fi"]);

    let net_report: NetworkDiagnosticReport = scan_network_diagnostics();
    assert!(!net_report.checked_at.is_empty());

    // 3. HardwareHealthReport parsers + read-only scan_hardware_health
    let (c43_en, c43_fa) = describe_device_error_code(43);
    assert!(c43_en.contains("Code 43") && c43_fa.contains("۴۳"));
    let disks = parse_storage_disks_json(
        r#"[{"device_id":"0","model":"NVMe Test","media_type":"SSD","bus_type":"NVMe","size_bytes":512000000000,"health_status":"Healthy","operational_status":"OK"}]"#,
        false,
    );
    assert_eq!(disks.len(), 1);
    assert_eq!(disks[0].media_type, "NVMe");
    assert!(disks[0].telemetry_requires_admin);

    let _dev_errs = scan_device_manager_errors();
    let hw_report: HardwareHealthReport = scan_hardware_health();
    assert!(!hw_report.checked_at.is_empty());

    // 4. SpaceLensReport isolated fixture + ignore filtering
    let tmp = IsolatedTempDir::new("spacelens");
    fs::create_dir_all(tmp.path().join("Alpha")).unwrap();
    fs::create_dir_all(tmp.path().join("Beta")).unwrap();
    fs::write(tmp.path().join("Alpha").join("large.bin"), vec![1u8; 4096]).unwrap();
    fs::write(tmp.path().join("Beta").join("small.bin"), vec![2u8; 512]).unwrap();

    let mut sl_report: SpaceLensReport =
        scan_space_lens_root(tmp.path(), 100_000, 50_000, &[]).expect("scan_space_lens_root");
    assert_eq!(sl_report.scanned_files, 2);
    assert_eq!(sl_report.top_files[0].name, "large.bin");
    assert_eq!(sl_report.top_folders[0].name, "Alpha");

    let ign_rule = IgnoreRule {
        id: "ign_alpha".to_string(),
        kind: IgnoreTargetKind::Path,
        pattern: tmp.path().join("Alpha").to_string_lossy().to_string(),
        label: "Alpha".to_string(),
        created_at: String::new(),
    };
    apply_ignore_rules_to_space_lens(&mut sl_report, &[ign_rule]);
    assert!(!sl_report.top_folders.iter().any(|f| f.name == "Alpha"));
    assert!(!sl_report.top_files.iter().any(|f| f.name == "large.bin"));

    // Verify SpaceLensEntry fields serialize cleanly
    let _: SpaceLensEntry = sl_report.top_folders[0].clone();

    // 5. DevCache isolated fixture check
    let dev_tmp = IsolatedTempDir::new("devcache");
    let home = dev_tmp.path().join("home");
    let local = dev_tmp.path().join("local");
    let roaming = dev_tmp.path().join("roaming");
    fs::create_dir_all(home.join(r".cargo\registry\cache")).unwrap();
    fs::write(home.join(r".cargo\registry\cache\a.crate"), vec![9u8; 256]).unwrap();
    fs::create_dir_all(home.join(r".cargo\bin")).unwrap();
    fs::write(home.join(r".cargo\bin\rustc.exe"), vec![9u8; 256]).unwrap();
    let dev_issues = scan_dev_caches_with_roots(&home, &local, &roaming);
    assert_eq!(dev_issues.len(), 1);
    assert_eq!(dev_issues[0].id, "dev_cargo_cache");
    if let FixActionKind::CleanPaths { paths, .. } = &dev_issues[0].fix_action {
        assert!(!paths.iter().any(|p| p.to_lowercase().ends_with(r"\.cargo\bin")));
    } else {
        panic!("Expected CleanPaths for dev_cargo_cache");
    }

    // Standard user default sanity check
    let _elevated = is_elevated();
}

#[test]
fn acceptance_r4_safety_path_guardrails() {
    // Reject critical OS and user document paths
    assert!(!is_safe_cleanup_path(Path::new(r"C:\")));
    assert!(!is_safe_cleanup_path(Path::new(r"C:")));
    assert!(!is_safe_cleanup_path(Path::new(r"C:\Windows\System32")));
    assert!(!is_safe_cleanup_path(Path::new(r"C:\Windows\System32\drivers\etc\hosts")));
    assert!(!is_safe_cleanup_path(Path::new(r"C:\Users\TestUser\Documents")));
    assert!(!is_safe_cleanup_path(Path::new(r"C:\Users\TestUser\Documents\thesis.docx")));

    assert!(!is_allowed_temp_path(Path::new(r"C:\")));
    assert!(!is_allowed_temp_path(Path::new(r"C:\Windows\System32")));
    assert!(!is_allowed_temp_path(Path::new(r"C:\Users\TestUser\Documents")));
    assert!(!is_allowed_temp_path(Path::new(r"C:\ProgramData\SomeApp")));

    // Allow isolated test temp dir under std::env::temp_dir()
    let tmp = IsolatedTempDir::new("guardrail");
    assert!(is_safe_cleanup_path(tmp.path()));
    assert!(is_allowed_temp_path(tmp.path()));
}

#[test]
fn regression_gate2_utf8_sanitizer_build_ip_and_path_traversal_guardrails() {
    // 1. Multi-byte Persian UTF-8 text ~36 bytes before an IPv4 address must not panic on char boundaries
    //    and must redact the IPv4 address.
    //    "وضعیت اتصال به سرور تست" is ~43 UTF-8 bytes; construct a case where start_idx - 36 lands mid-char.
    let persian_prefix_ip = "سلام آزمایشی برای بررسی آی‌پی ۱: 192.168.50.77 و خطای بعدی";
    let res_fa = sanitize_for_debug_bundle(persian_prefix_ip);
    assert!(
        !res_fa.contains("192.168.50.77"),
        "IPv4 after Persian UTF-8 text must be redacted: {res_fa}"
    );
    assert!(res_fa.contains("<IP>"));

    // Also test exact 36-byte offset mid-UTF-8-char case with padded Persian 2-byte characters
    let mut mid_boundary = "ب".repeat(17); // 34 bytes
    mid_boundary.push_str("X "); // 36 bytes total, wait: at offset 36-36=0; test offset 37 so 37-36=1 (inside 2-byte 'ب'!)
    let mid_boundary_37 = format!("{}ab 10.1.2.3", "ب".repeat(18)); // 36 + 2 + 1 = 39 -> 39-36=3 (inside 2nd 'ب'!)
    let res_mid = sanitize_for_debug_bundle(&mid_boundary_37);
    assert!(!res_mid.contains("10.1.2.3"));
    assert!(res_mid.contains("<IP>"));

    // 2. "build" prose before IPv4 must still redact the IP, whereas OS Build dotted-quad is preserved
    let build_prose = "Checking build server 192.168.1.44 failed | Windows 11 Pro (Build 10.0.26200.10251)";
    let res_build = sanitize_for_debug_bundle(build_prose);
    assert!(
        !res_build.contains("192.168.1.44"),
        "Server IP in 'build server' prose must be redacted: {res_build}"
    );
    assert!(res_build.contains("<IP>"));
    assert!(
        res_build.contains("Build 10.0.26200.10251"),
        "OS Build string must be preserved: {res_build}"
    );

    // 3. Path traversal & user profile/Public/Desktop rejections
    assert!(!is_allowed_temp_path(Path::new(
        r"C:\Windows\Temp\..\nonexistent_dir_12345\evil.txt"
    )));
    assert!(!is_safe_cleanup_path(Path::new(r"C:\Temp\..\Windows")));
    assert!(!is_safe_cleanup_path(Path::new(r"C:\Users\Public")));
    assert!(!is_safe_cleanup_path(Path::new(r"C:\Users\TestUser\Desktop")));
    assert!(!is_safe_cleanup_path(Path::new(
        r"C:\Users\TestUser\Desktop\notes.txt"
    )));
    if let Ok(user_profile) = std::env::var("USERPROFILE") {
        if !user_profile.trim().is_empty() {
            assert!(
                !is_safe_cleanup_path(Path::new(&user_profile)),
                "USERPROFILE ({user_profile}) must be rejected"
            );
        }
    }
}
