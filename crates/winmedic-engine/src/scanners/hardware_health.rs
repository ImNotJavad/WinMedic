use crate::models::{
    BatteryHealthInfo, DeviceManagerError, DiskHealthInfo, HardwareHealthReport, ScanProfileEntry,
};
use crate::utils::debug_log::DebugHub;
use crate::utils::elevation::is_elevated;
use chrono::Utc;
use serde::Deserialize;
use std::collections::HashMap;
use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use std::time::Instant;
use wmi::{Variant, WMIConnection};
use windows::core::PCWSTR;
use windows::Win32::Devices::DeviceAndDriverInstallation::{
    CM_Get_DevNode_Registry_PropertyW, CM_Get_DevNode_Status, CM_Get_Device_ID_ListW,
    CM_Get_Device_ID_List_SizeW, CM_Locate_DevNodeW, CM_DRP_CLASS, CM_DRP_DEVICEDESC,
    CM_DRP_FRIENDLYNAME, CM_GETIDLIST_FILTER_PRESENT, CM_LOCATE_DEVNODE_NORMAL, CR_SUCCESS,
    DN_HAS_PROBLEM,
};

fn to_wide(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect()
}

pub fn describe_device_error_code(code: u32) -> (String, String) {
    match code {
        1 => (
            "Code 1: This device is not configured correctly. Try updating or reinstalling its driver.".to_string(),
            "کد ۱: این دستگاه به‌درستی پیکربندی نشده است. درایور آن را آپدیت یا مجدداً نصب کنید.".to_string(),
        ),
        10 => (
            "Code 10: This device cannot start. Driver failure, hardware conflict, or missing firmware.".to_string(),
            "کد ۱۰: دستگاه قادر به شروع به کار نیست (خطای درایور، تداخل سخت‌افزاری یا مشکل فریم‌ور).".to_string(),
        ),
        18 => (
            "Code 18: Reinstall the drivers for this device.".to_string(),
            "کد ۱۸: نیاز به نصب مجدد درایورهای این دستگاه وجود دارد.".to_string(),
        ),
        22 => (
            "Code 22: This device is currently disabled in Device Manager.".to_string(),
            "کد ۲۲: این دستگاه هم‌اکنون در Device Manager غیرفعال (Disabled) است.".to_string(),
        ),
        28 => (
            "Code 28: The drivers for this device are not installed.".to_string(),
            "کد ۲۸: درایورهای این دستگاه نصب نشده‌اند.".to_string(),
        ),
        31 => (
            "Code 31: This device is not working properly because Windows cannot load its required drivers.".to_string(),
            "کد ۳۱: ویندوز قادر به بارگذاری درایورهای مورد نیاز این دستگاه نیست.".to_string(),
        ),
        37 => (
            "Code 37: Windows cannot initialize the device driver for this hardware.".to_string(),
            "کد ۳۷: ویندوز نتوانست درایور این سخت‌افزار را مقداردهی اولیه کند.".to_string(),
        ),
        43 => (
            "Code 43: Windows has stopped this device because it has reported problems (hardware fault, GPU/USB power issue, or driver crash).".to_string(),
            "کد ۴۳: ویندوز این دستگاه را به دلیل گزارش خطای سخت‌افزاری یا کرش درایور (مانند GPU یا USB) متوقف کرده است.".to_string(),
        ),
        45 => (
            "Code 45: Currently, this hardware device is not connected to the computer.".to_string(),
            "کد ۴۵: این دستگاه در حال حاضر به رایانه متصل نیست.".to_string(),
        ),
        48 => (
            "Code 48: The software for this device has been blocked from starting because it has known compatibility problems with Windows.".to_string(),
            "کد ۴۸: اجرای درایور این دستگاه به دلیل ناسازگاری شناخته‌شده با ویندوز مسدود شده است.".to_string(),
        ),
        other => (
            format!("Code {other}: Device Manager reported problem code {other}."),
            format!("کد {other}: در Device Manager خطای شماره {other} برای این دستگاه ثبت شده است."),
        ),
    }
}

fn query_devnode_string_prop(devinst: u32, prop: u32) -> Option<String> {
    let mut buf = vec![0u16; 512];
    let mut byte_len = (buf.len() * 2) as u32;
    let mut reg_type: u32 = 0;
    let cr = unsafe {
        CM_Get_DevNode_Registry_PropertyW(
            devinst,
            prop,
            Some(&mut reg_type),
            Some(buf.as_mut_ptr() as *mut core::ffi::c_void),
            &mut byte_len,
            0,
        )
    };
    if cr != CR_SUCCESS || byte_len == 0 {
        return None;
    }
    let u16_count = (byte_len as usize / 2).min(buf.len());
    let nul = buf[..u16_count]
        .iter()
        .position(|&c| c == 0)
        .unwrap_or(u16_count);
    let s = String::from_utf16_lossy(&buf[..nul]).trim().to_string();
    if s.is_empty() {
        None
    } else {
        Some(s)
    }
}

/// Queries active Device Manager errors natively via Win32 `CfgMgr32` (< 20ms, Standard User safe).
pub fn scan_device_manager_errors() -> Vec<DeviceManagerError> {
    let t = Instant::now();
    let mut errors = Vec::new();

    unsafe {
        let mut list_len: u32 = 0;
        let cr_sz = CM_Get_Device_ID_List_SizeW(
            &mut list_len,
            PCWSTR::null(),
            CM_GETIDLIST_FILTER_PRESENT,
        );
        if cr_sz != CR_SUCCESS || list_len == 0 {
            return errors;
        }

        let mut buf = vec![0u16; list_len as usize + 2];
        let cr_list = CM_Get_Device_ID_ListW(
            PCWSTR::null(),
            &mut buf,
            CM_GETIDLIST_FILTER_PRESENT,
        );
        if cr_list != CR_SUCCESS {
            return errors;
        }

        let mut start = 0usize;
        while start < buf.len() {
            let Some(rel_end) = buf[start..].iter().position(|&c| c == 0) else {
                break;
            };
            if rel_end == 0 {
                break;
            }
            let slice = &buf[start..start + rel_end];
            start += rel_end + 1;

            let device_id = String::from_utf16_lossy(slice);
            let id_wide = to_wide(&device_id);
            let mut devinst: u32 = 0;
            if CM_Locate_DevNodeW(
                &mut devinst,
                PCWSTR(id_wide.as_ptr()),
                CM_LOCATE_DEVNODE_NORMAL,
            ) != CR_SUCCESS
            {
                continue;
            }

            let mut status = Default::default();
            let mut problem = Default::default();
            if CM_Get_DevNode_Status(&mut status, &mut problem, devinst, 0) != CR_SUCCESS {
                continue;
            }

            if (status.0 & DN_HAS_PROBLEM.0) != 0 && problem.0 != 0 {
                let name = query_devnode_string_prop(devinst, CM_DRP_FRIENDLYNAME)
                    .or_else(|| query_devnode_string_prop(devinst, CM_DRP_DEVICEDESC))
                    .unwrap_or_else(|| device_id.clone());
                let class_name = query_devnode_string_prop(devinst, CM_DRP_CLASS)
                    .unwrap_or_else(|| "Unknown".to_string());
                let (description_en, description_fa) = describe_device_error_code(problem.0);

                errors.push(DeviceManagerError {
                    device_id,
                    name,
                    class_name,
                    error_code: problem.0,
                    status_flags: status.0,
                    description_en,
                    description_fa,
                });
            }
        }
    }

    DebugHub::global().record_profile(ScanProfileEntry {
        scanner: "hardware_health".to_string(),
        step: "cfgmgr32_device_errors".to_string(),
        duration_ms: t.elapsed().as_millis() as u64,
        items_found: errors.len(),
        thread_name: std::thread::current()
            .name()
            .unwrap_or("cfgmgr32")
            .to_string(),
        timestamp: Utc::now().to_rfc3339(),
    });

    errors
}

#[derive(Debug, Deserialize)]
struct RawStorageDisk {
    device_id: Option<String>,
    model: Option<String>,
    media_type: Option<String>,
    bus_type: Option<String>,
    size_bytes: Option<u64>,
    health_status: Option<String>,
    operational_status: Option<String>,
    temperature_c: Option<i32>,
    wear_percent: Option<u32>,
    power_on_hours: Option<u64>,
    read_errors: Option<u64>,
    write_errors: Option<u64>,
}

fn normalize_media_type(raw_media: &str, bus: &str) -> String {
    let m = raw_media.trim();
    let b = bus.trim();
    if b.eq_ignore_ascii_case("NVMe") {
        return "NVMe".to_string();
    }
    match m.to_lowercase().as_str() {
        "ssd" | "solid state" | "4" => "SSD".to_string(),
        "hdd" | "fixed hard disk media" | "3" => "HDD".to_string(),
        "nvme" => "NVMe".to_string(),
        "" | "unspecified" | "0" => {
            if b.eq_ignore_ascii_case("NVMe") {
                "NVMe".to_string()
            } else {
                "Unknown".to_string()
            }
        }
        _ => m.to_string(),
    }
}

fn normalize_health_status(raw: &str) -> String {
    let s = raw.trim();
    match s.to_lowercase().as_str() {
        "healthy" | "ok" | "0" => "Healthy".to_string(),
        "warning" | "pred fail" | "1" => "Warning".to_string(),
        "unhealthy" | "error" | "degraded" | "2" => "Unhealthy".to_string(),
        "" => "Unknown".to_string(),
        _ => s.to_string(),
    }
}

pub fn parse_storage_disks_json(json_str: &str, elevated: bool) -> Vec<DiskHealthInfo> {
    let trimmed = json_str.trim();
    if trimmed.is_empty() || trimmed == "[]" {
        return Vec::new();
    }
    let raw_list: Vec<RawStorageDisk> = serde_json::from_str(trimmed).unwrap_or_default();
    raw_list
        .into_iter()
        .map(|d| {
            let bus_type = d
                .bus_type
                .unwrap_or_else(|| "Unknown".to_string())
                .trim()
                .to_string();
            let media_type = normalize_media_type(d.media_type.as_deref().unwrap_or(""), &bus_type);
            let health_status =
                normalize_health_status(d.health_status.as_deref().unwrap_or("Unknown"));
            let operational_status = d
                .operational_status
                .unwrap_or_else(|| "Unknown".to_string())
                .trim()
                .to_string();

            let telemetry_missing = d.temperature_c.is_none()
                && d.wear_percent.is_none()
                && d.power_on_hours.is_none();

            DiskHealthInfo {
                device_id: d.device_id.unwrap_or_default(),
                model: d
                    .model
                    .unwrap_or_else(|| "Unknown Disk".to_string())
                    .trim()
                    .to_string(),
                media_type,
                bus_type,
                size_bytes: d.size_bytes.unwrap_or(0),
                health_status,
                operational_status,
                temperature_c: d.temperature_c,
                wear_percent: d.wear_percent,
                power_on_hours: d.power_on_hours,
                read_errors: d.read_errors,
                write_errors: d.write_errors,
                telemetry_requires_admin: telemetry_missing && !elevated,
            }
        })
        .collect()
}

fn wmi_variant_to_string(v: Option<&Variant>) -> String {
    match v {
        Some(Variant::String(s)) => s.trim().to_string(),
        Some(Variant::UI1(n)) => n.to_string(),
        Some(Variant::UI2(n)) => n.to_string(),
        Some(Variant::UI4(n)) => n.to_string(),
        Some(Variant::UI8(n)) => n.to_string(),
        Some(Variant::I4(n)) => n.to_string(),
        Some(Variant::I8(n)) => n.to_string(),
        _ => String::new(),
    }
}

fn wmi_variant_to_u64(v: Option<&Variant>) -> Option<u64> {
    match v {
        Some(Variant::UI1(n)) => Some(*n as u64),
        Some(Variant::UI2(n)) => Some(*n as u64),
        Some(Variant::UI4(n)) => Some(*n as u64),
        Some(Variant::UI8(n)) => Some(*n),
        Some(Variant::I2(n)) if *n >= 0 => Some(*n as u64),
        Some(Variant::I4(n)) if *n >= 0 => Some(*n as u64),
        Some(Variant::I8(n)) if *n >= 0 => Some(*n as u64),
        Some(Variant::String(s)) => s.trim().parse::<u64>().ok(),
        _ => None,
    }
}

fn map_media_type(raw: &str) -> String {
    match raw.trim() {
        "3" => "HDD".to_string(),
        "4" => "SSD".to_string(),
        "5" => "SCM".to_string(),
        "0" | "" => "Unknown".to_string(),
        other => other.to_string(),
    }
}

fn map_bus_type(raw: &str) -> String {
    match raw.trim() {
        "1" => "SCSI".to_string(),
        "7" => "USB".to_string(),
        "8" => "RAID".to_string(),
        "10" => "SAS".to_string(),
        "11" => "SATA".to_string(),
        "12" => "SD".to_string(),
        "14" => "Virtual".to_string(),
        "17" => "NVMe".to_string(),
        "0" | "" => "Unknown".to_string(),
        other => other.to_string(),
    }
}

fn map_health_status(raw: &str) -> String {
    match raw.trim() {
        "0" | "OK" | "Healthy" => "Healthy".to_string(),
        "1" | "Warning" => "Warning".to_string(),
        "2" | "Unhealthy" => "Unhealthy".to_string(),
        "" => "Unknown".to_string(),
        other => other.to_string(),
    }
}

/// Queries physical disk & SMART reliability counters natively in pure Rust via Windows WMI COM
/// (`ROOT\Microsoft\Windows\Storage` -> `MSFT_PhysicalDisk` + `MSFT_StorageReliabilityCounter`,
/// falling back to `ROOT\CIMV2` -> `Win32_DiskDrive`) — zero PowerShell subprocess!
fn scan_disks_smart() -> Vec<DiskHealthInfo> {
    let t = Instant::now();
    let elevated = is_elevated();
    let mut disks: Vec<DiskHealthInfo> = Vec::new();

    if let Ok(wmi_store) = WMIConnection::with_namespace_path(r"ROOT\Microsoft\Windows\Storage") {
        // Optional SMART reliability counters (populated when elevated)
        let mut rel_by_id: HashMap<String, HashMap<String, Variant>> = HashMap::new();
        if let Ok(rel_rows) = wmi_store.raw_query::<HashMap<String, Variant>>(
            "SELECT DeviceId, Temperature, Wear, PowerOnHours, ReadErrorsUncorrected, WriteErrorsUncorrected FROM MSFT_StorageReliabilityCounter",
        ) {
            for r in rel_rows {
                let id = wmi_variant_to_string(r.get("DeviceId"));
                if !id.is_empty() {
                    rel_by_id.insert(id, r);
                }
            }
        }

        if let Ok(phys_rows) = wmi_store.raw_query::<HashMap<String, Variant>>(
            "SELECT DeviceId, FriendlyName, MediaType, BusType, Size, HealthStatus FROM MSFT_PhysicalDisk",
        ) {
            for row in phys_rows {
                let device_id = wmi_variant_to_string(row.get("DeviceId"));
                let model = {
                    let m = wmi_variant_to_string(row.get("FriendlyName"));
                    if m.is_empty() {
                        "Storage Disk".to_string()
                    } else {
                        m
                    }
                };
                let media_type = map_media_type(&wmi_variant_to_string(row.get("MediaType")));
                let bus_type = map_bus_type(&wmi_variant_to_string(row.get("BusType")));
                let size_bytes = wmi_variant_to_u64(row.get("Size")).unwrap_or(0);
                let health_status =
                    map_health_status(&wmi_variant_to_string(row.get("HealthStatus")));
                let operational_status = if health_status == "Healthy" {
                    "OK".to_string()
                } else {
                    health_status.clone()
                };

                let rel = rel_by_id.get(&device_id);
                let temperature_c = rel
                    .and_then(|r| wmi_variant_to_u64(r.get("Temperature")))
                    .filter(|&v| v > 0 && v < 150)
                    .map(|v| v as i32);
                let wear_percent = rel
                    .and_then(|r| wmi_variant_to_u64(r.get("Wear")))
                    .map(|v| v as u32);
                let power_on_hours = rel.and_then(|r| wmi_variant_to_u64(r.get("PowerOnHours")));
                let read_errors =
                    rel.and_then(|r| wmi_variant_to_u64(r.get("ReadErrorsUncorrected")));
                let write_errors =
                    rel.and_then(|r| wmi_variant_to_u64(r.get("WriteErrorsUncorrected")));

                let telemetry_missing =
                    temperature_c.is_none() && wear_percent.is_none() && power_on_hours.is_none();

                disks.push(DiskHealthInfo {
                    device_id,
                    model,
                    media_type,
                    bus_type,
                    size_bytes,
                    health_status,
                    operational_status,
                    temperature_c,
                    wear_percent,
                    power_on_hours,
                    read_errors,
                    write_errors,
                    telemetry_requires_admin: telemetry_missing && !elevated,
                });
            }
        }
    }

    // Fallback to standard CIMV2 Win32_DiskDrive if Storage namespace returned empty
    if disks.is_empty() {
        if let Ok(wmi_cim) = WMIConnection::new() {
            if let Ok(rows) = wmi_cim.raw_query::<HashMap<String, Variant>>(
                "SELECT DeviceID, Model, MediaType, InterfaceType, Size, Status FROM Win32_DiskDrive",
            ) {
                for row in rows {
                    let status = map_health_status(&wmi_variant_to_string(row.get("Status")));
                    disks.push(DiskHealthInfo {
                        device_id: wmi_variant_to_string(row.get("DeviceID")),
                        model: wmi_variant_to_string(row.get("Model")),
                        media_type: wmi_variant_to_string(row.get("MediaType")),
                        bus_type: wmi_variant_to_string(row.get("InterfaceType")),
                        size_bytes: wmi_variant_to_u64(row.get("Size")).unwrap_or(0),
                        health_status: status.clone(),
                        operational_status: status,
                        temperature_c: None,
                        wear_percent: None,
                        power_on_hours: None,
                        read_errors: None,
                        write_errors: None,
                        telemetry_requires_admin: !elevated,
                    });
                }
            }
        }
    }

    DebugHub::global().record_profile(ScanProfileEntry {
        scanner: "hardware_health".to_string(),
        step: "smart_disk_health".to_string(),
        duration_ms: t.elapsed().as_millis() as u64,
        items_found: disks.len(),
        thread_name: std::thread::current()
            .name()
            .unwrap_or("smart_disk")
            .to_string(),
        timestamp: Utc::now().to_rfc3339(),
    });

    disks
}

pub fn compute_battery_health_metrics(
    design_mwh: Option<u64>,
    full_mwh: Option<u64>,
) -> (Option<f32>, Option<f32>) {
    match (design_mwh, full_mwh) {
        (Some(d), Some(f)) if d > 0 => {
            let health = ((f as f64 / d as f64) * 100.0).clamp(0.0, 100.0) as f32;
            let wear = (100.0 - health).max(0.0);
            (Some((health * 10.0).round() / 10.0), Some((wear * 10.0).round() / 10.0))
        }
        _ => (None, None),
    }
}

/// Fast Win32 + WMI battery health probe (~1ms on desktops with no battery).
pub fn scan_battery_health() -> BatteryHealthInfo {
    use windows::Win32::System::Power::{GetSystemPowerStatus, SYSTEM_POWER_STATUS};

    let mut sps = SYSTEM_POWER_STATUS::default();
    let ok = unsafe { GetSystemPowerStatus(&mut sps).is_ok() };
    if !ok || (sps.BatteryFlag & 128) != 0 {
        return BatteryHealthInfo {
            present: false,
            name: String::new(),
            status_en: "No battery detected (Desktop / AC power)".to_string(),
            status_fa: "باتری شناسایی نشد (سیستم دسکتاپ / برق مستقیم)".to_string(),
            charge_percent: None,
            ac_online: true,
            design_capacity_mwh: None,
            full_charge_capacity_mwh: None,
            health_percent: None,
            wear_percent: None,
            cycle_count: None,
            estimated_runtime_mins: None,
        };
    }

    let ac_online = sps.ACLineStatus == 1;
    let charge_percent = if sps.BatteryLifePercent <= 100 {
        Some(sps.BatteryLifePercent)
    } else {
        None
    };
    let estimated_runtime_mins = if sps.BatteryLifeTime != u32::MAX && sps.BatteryLifeTime > 0 {
        Some(sps.BatteryLifeTime / 60)
    } else {
        None
    };

    let mut name = String::new();
    let mut design_mwh: Option<u64> = None;
    let mut full_mwh: Option<u64> = None;
    let mut cycle_count: Option<u32> = None;

    if let Ok(wmi_root) = WMIConnection::with_namespace_path(r"root\WMI") {
        if let Ok(rows) = wmi_root.raw_query::<HashMap<String, Variant>>(
            "SELECT DesignedCapacity FROM BatteryStaticData",
        ) {
            if let Some(row) = rows.first() {
                design_mwh = wmi_variant_to_u64(row.get("DesignedCapacity")).filter(|&v| v > 0);
            }
        }
        if let Ok(rows) = wmi_root.raw_query::<HashMap<String, Variant>>(
            "SELECT FullChargedCapacity FROM BatteryFullChargedCapacity",
        ) {
            if let Some(row) = rows.first() {
                full_mwh = wmi_variant_to_u64(row.get("FullChargedCapacity")).filter(|&v| v > 0);
            }
        }
        if let Ok(rows) = wmi_root.raw_query::<HashMap<String, Variant>>(
            "SELECT CycleCount FROM BatteryCycleCount",
        ) {
            if let Some(row) = rows.first() {
                cycle_count = wmi_variant_to_u64(row.get("CycleCount")).map(|v| v as u32);
            }
        }
    }

    if let Ok(cim) = WMIConnection::new() {
        if let Ok(rows) = cim.raw_query::<HashMap<String, Variant>>(
            "SELECT Name, DesignCapacity FROM Win32_Battery",
        ) {
            if let Some(row) = rows.first() {
                let n = wmi_variant_to_string(row.get("Name"));
                if !n.is_empty() {
                    name = n;
                }
                if design_mwh.is_none() {
                    design_mwh = wmi_variant_to_u64(row.get("DesignCapacity")).filter(|&v| v > 0);
                }
            }
        }
    }

    if name.is_empty() {
        name = "System Battery".to_string();
    }

    let (health_percent, wear_percent) = compute_battery_health_metrics(design_mwh, full_mwh);
    let (status_en, status_fa) = match health_percent {
        Some(h) if h >= 80.0 => (
            "Good battery health".to_string(),
            "سلامت باتری مطلوب است".to_string(),
        ),
        Some(h) if h >= 60.0 => (
            "Moderate wear — consider calibrating or planning replacement".to_string(),
            "فرسایش متوسط — باتری بخشی از ظرفیت اولیه را از دست داده است".to_string(),
        ),
        Some(_) => (
            "High battery wear — replacement recommended".to_string(),
            "فرسایش بالا — تعویض باتری توصیه می‌شود".to_string(),
        ),
        None if ac_online => (
            "Plugged in (charging/AC)".to_string(),
            "متصل به برق مستقیم".to_string(),
        ),
        None => (
            "Running on battery".to_string(),
            "در حال استفاده از باتری".to_string(),
        ),
    };

    BatteryHealthInfo {
        present: true,
        name,
        status_en,
        status_fa,
        charge_percent,
        ac_online,
        design_capacity_mwh: design_mwh,
        full_charge_capacity_mwh: full_mwh,
        health_percent,
        wear_percent,
        cycle_count,
        estimated_runtime_mins,
    }
}

pub fn scan_hardware_health() -> HardwareHealthReport {
    let (disks, device_errors, battery) = std::thread::scope(|s| {
        let h_disks = std::thread::Builder::new()
            .name("hw-smart".to_string())
            .spawn_scoped(s, scan_disks_smart)
            .ok();
        let h_devs = std::thread::Builder::new()
            .name("hw-cfgmgr".to_string())
            .spawn_scoped(s, scan_device_manager_errors)
            .ok();
        let h_batt = std::thread::Builder::new()
            .name("hw-battery".to_string())
            .spawn_scoped(s, scan_battery_health)
            .ok();
        (
            h_disks.and_then(|h| h.join().ok()).unwrap_or_default(),
            h_devs.and_then(|h| h.join().ok()).unwrap_or_default(),
            h_batt.and_then(|h| h.join().ok()),
        )
    });

    HardwareHealthReport {
        checked_at: Utc::now().to_rfc3339(),
        disks,
        device_errors,
        battery,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_storage_disks_json_single_and_standard_user_telemetry_flag() {
        let single_json = r#"[{"device_id":"0","model":"Samsung SSD 980 PRO 1TB","media_type":"SSD","bus_type":"NVMe","size_bytes":1000204886016,"health_status":"Healthy","operational_status":"OK","temperature_c":null,"wear_percent":null,"power_on_hours":null,"read_errors":null,"write_errors":null}]"#;
        let parsed = parse_storage_disks_json(single_json, false);
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].media_type, "NVMe");
        assert_eq!(parsed[0].health_status, "Healthy");
        assert!(parsed[0].telemetry_requires_admin);

        let elevated_json = r#"[{"device_id":"0","model":"WD Black","media_type":"HDD","bus_type":"SATA","size_bytes":2000000000000,"health_status":"Warning","operational_status":"Predictive Failure","temperature_c":42,"wear_percent":8,"power_on_hours":1200,"read_errors":0,"write_errors":0}]"#;
        let parsed2 = parse_storage_disks_json(elevated_json, true);
        assert_eq!(parsed2[0].media_type, "HDD");
        assert_eq!(parsed2[0].health_status, "Warning");
        assert_eq!(parsed2[0].temperature_c, Some(42));
        assert!(!parsed2[0].telemetry_requires_admin);
    }

    #[test]
    fn test_compute_battery_health_metrics() {
        let (h, w) = compute_battery_health_metrics(Some(50_000), Some(42_500));
        assert_eq!(h, Some(85.0));
        assert_eq!(w, Some(15.0));

        // Over-report > design clamps to 100% / 0% wear
        let (h2, w2) = compute_battery_health_metrics(Some(50_000), Some(52_000));
        assert_eq!(h2, Some(100.0));
        assert_eq!(w2, Some(0.0));

        assert_eq!(compute_battery_health_metrics(None, Some(40_000)), (None, None));
        assert_eq!(compute_battery_health_metrics(Some(0), Some(40_000)), (None, None));
    }

    #[test]
    fn test_cfgmgr32_device_errors_readonly_probe() {
        let start = Instant::now();
        let errs = scan_device_manager_errors();
        let ms = start.elapsed().as_millis();
        println!("[CfgMgr32] found {} device problem(s) in {}ms", errs.len(), ms);
        assert!(ms < 1000);
        let (en, fa) = describe_device_error_code(43);
        assert!(en.contains("Code 43"));
        assert!(fa.contains("۴۳"));
    }
}
