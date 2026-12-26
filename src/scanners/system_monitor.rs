use crate::safety::process_control::friendly_app_name;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::Mutex;
use sysinfo::{Networks, ProcessRefreshKind, ProcessesToUpdate, System};
use windows::Win32::System::Power::{GetSystemPowerStatus, SYSTEM_POWER_STATUS};

fn monitor_process_refresh_kind() -> ProcessRefreshKind {
    ProcessRefreshKind::nothing()
        .with_cpu()
        .with_memory()
        .with_disk_usage()
}

fn query_battery_status() -> (Option<u8>, Option<bool>) {
    let mut sps = SYSTEM_POWER_STATUS::default();
    if unsafe { GetSystemPowerStatus(&mut sps).is_ok() } {
        // BatteryFlag bit 128 (0x80) = no system battery; 255 = unknown
        let has_battery = sps.BatteryFlag != 255 && (sps.BatteryFlag & 0x80) == 0;
        if has_battery {
            let pct = if sps.BatteryLifePercent <= 100 {
                Some(sps.BatteryLifePercent)
            } else {
                None
            };
            let charging = Some(sps.ACLineStatus == 1 || (sps.BatteryFlag & 0x08) != 0);
            return (pct, charging);
        }
    }
    (None, None)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessAppGroup {
    pub app_name: String,
    pub process_count: usize,
    pub pids: Vec<u32>,
    pub cpu_percent: f32,
    pub memory_bytes: u64,
    pub disk_read_bytes: u64,
    pub disk_write_bytes: u64,
    pub is_culprit: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SystemMonitorSnapshot {
    pub timestamp: String,
    pub cpu_percent: f32,
    pub ram_used_bytes: u64,
    pub ram_total_bytes: u64,
    pub disk_read_bps: u64,
    pub disk_write_bps: u64,
    pub net_rx_bps: u64,
    pub net_tx_bps: u64,
    pub battery_percent: Option<u8>,
    pub battery_charging: Option<bool>,
    pub app_groups: Vec<ProcessAppGroup>,
}

pub struct LiveMonitorState {
    sys: System,
    networks: Networks,
    last_sample: std::time::Instant,
}

impl Default for LiveMonitorState {
    fn default() -> Self {
        let mut sys = System::new();
        sys.refresh_cpu_all();
        sys.refresh_memory();
        sys.refresh_processes_specifics(
            ProcessesToUpdate::All,
            true,
            monitor_process_refresh_kind(),
        );
        let networks = Networks::new_with_refreshed_list();
        Self {
            sys,
            networks,
            last_sample: std::time::Instant::now(),
        }
    }
}

static MONITOR: std::sync::OnceLock<Mutex<LiveMonitorState>> = std::sync::OnceLock::new();

/// Samples live system telemetry & app-grouped processes (Ballast System Monitor:
/// combines e.g. 25 Chrome renderer processes into one readable row and flags high-resource Culprits).
pub fn sample_system_monitor() -> SystemMonitorSnapshot {
    let lock = MONITOR.get_or_init(|| Mutex::new(LiveMonitorState::default()));
    let mut state = lock.lock().unwrap_or_else(|e| e.into_inner());

    let elapsed_secs = state.last_sample.elapsed().as_secs_f64().max(0.25);
    state.last_sample = std::time::Instant::now();

    state.sys.refresh_cpu_all();
    state.sys.refresh_memory();
    state.sys.refresh_processes_specifics(
        ProcessesToUpdate::All,
        true,
        monitor_process_refresh_kind(),
    );
    state.networks.refresh(true);

    let cpu_percent = state.sys.global_cpu_usage();
    let ram_used_bytes = state.sys.used_memory();
    let ram_total_bytes = state.sys.total_memory();

    let mut net_rx_bytes = 0u64;
    let mut net_tx_bytes = 0u64;
    for data in state.networks.values() {
        net_rx_bytes = net_rx_bytes.saturating_add(data.received());
        net_tx_bytes = net_tx_bytes.saturating_add(data.transmitted());
    }

    let mut total_disk_read = 0u64;
    let mut total_disk_write = 0u64;

    let mut grouped: HashMap<String, ProcessAppGroup> = HashMap::new();
    let num_cpus = state.sys.cpus().len().max(1) as f32;

    for (pid, proc_info) in state.sys.processes() {
        let exe = proc_info.name().to_string_lossy().to_string();
        let app_name = friendly_app_name(&exe);
        let du = proc_info.disk_usage();
        total_disk_read = total_disk_read.saturating_add(du.read_bytes);
        total_disk_write = total_disk_write.saturating_add(du.written_bytes);

        let entry = grouped.entry(app_name.clone()).or_insert_with(|| ProcessAppGroup {
            app_name,
            process_count: 0,
            pids: Vec::new(),
            cpu_percent: 0.0,
            memory_bytes: 0,
            disk_read_bytes: 0,
            disk_write_bytes: 0,
            is_culprit: false,
        });
        entry.process_count += 1;
        entry.pids.push(pid.as_u32());
        entry.cpu_percent += proc_info.cpu_usage() / num_cpus;
        entry.memory_bytes = entry.memory_bytes.saturating_add(proc_info.memory());
        entry.disk_read_bytes = entry.disk_read_bytes.saturating_add(du.read_bytes);
        entry.disk_write_bytes = entry.disk_write_bytes.saturating_add(du.written_bytes);
    }

    let ram_culprit_threshold = (ram_total_bytes / 8).max(1024 * 1024 * 1024); // >= 12.5% RAM or 1GB
    let mut app_groups: Vec<ProcessAppGroup> = grouped
        .into_values()
        .map(|mut g| {
            g.is_culprit = g.cpu_percent >= 25.0 || g.memory_bytes >= ram_culprit_threshold;
            g
        })
        .collect();

    app_groups.sort_by(|a, b| {
        b.is_culprit
            .cmp(&a.is_culprit)
            .then_with(|| b.memory_bytes.cmp(&a.memory_bytes))
    });
    app_groups.truncate(25);

    let (battery_percent, battery_charging) = query_battery_status();

    SystemMonitorSnapshot {
        timestamp: Utc::now().to_rfc3339(),
        cpu_percent,
        ram_used_bytes,
        ram_total_bytes,
        disk_read_bps: (total_disk_read as f64 / elapsed_secs) as u64,
        disk_write_bps: (total_disk_write as f64 / elapsed_secs) as u64,
        net_rx_bps: (net_rx_bytes as f64 / elapsed_secs) as u64,
        net_tx_bps: (net_tx_bytes as f64 / elapsed_secs) as u64,
        battery_percent,
        battery_charging,
        app_groups,
    }
}
