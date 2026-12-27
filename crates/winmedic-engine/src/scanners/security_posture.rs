use crate::scanners::cli_tools::scan_cli_tools_with_options;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::time::Duration;
use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_READ};
use winreg::RegKey;
use wmi::{Variant, WMIConnection};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityCheckItem {
    pub id: String,
    pub name_en: String,
    pub name_fa: String,
    pub status: String, // "good" | "attention" | "unknown"
    pub detail_en: String,
    pub detail_fa: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityPostureReport {
    pub checked_at: String,
    pub checks: Vec<SecurityCheckItem>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OsvVulnerabilityFinding {
    pub package_name: String,
    pub ecosystem: String,
    pub installed_version: String,
    pub vuln_id: String,
    pub summary: String,
    pub fixed_version: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OsvAuditReport {
    pub checked_at: String,
    pub scanned_packages: usize,
    pub findings: Vec<OsvVulnerabilityFinding>,
}

/// Checks Windows Security Posture offline (UAC, Firewall, Secure Boot, Windows Defender, BitLocker).
pub fn scan_security_posture() -> SecurityPostureReport {
    let mut checks = Vec::new();
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);

    // 1. UAC (EnableLUA)
    let uac_enabled = hklm
        .open_subkey_with_flags(
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System",
            KEY_READ,
        )
        .ok()
        .and_then(|k| k.get_value::<u32, _>("EnableLUA").ok())
        .map(|v| v == 1)
        .unwrap_or(true);
    checks.push(SecurityCheckItem {
        id: "sec_uac".to_string(),
        name_en: "User Account Control (UAC)".to_string(),
        name_fa: "کنترل حساب کاربری (UAC)".to_string(),
        status: if uac_enabled { "good" } else { "attention" }.to_string(),
        detail_en: if uac_enabled {
            "Enabled — prompts before elevated system changes.".to_string()
        } else {
            "Disabled — apps can elevate silently without consent.".to_string()
        },
        detail_fa: if uac_enabled {
            "فعال — پیش از اعمال تغییرات مدیریتی تایید شما را می‌خواهد.".to_string()
        } else {
            "غیرفعال — برنامه‌ها می‌توانند بدون اطلاع شما دسترسی مدیر بگیرند.".to_string()
        },
    });

    // 2. Secure Boot (registry UEFI state)
    let sb = hklm
        .open_subkey_with_flags(
            r"SYSTEM\CurrentControlSet\Control\SecureBoot\State",
            KEY_READ,
        )
        .ok()
        .and_then(|k| k.get_value::<u32, _>("UEFISecureBootEnabled").ok());
    checks.push(SecurityCheckItem {
        id: "sec_secure_boot".to_string(),
        name_en: "UEFI Secure Boot".to_string(),
        name_fa: "بوت ایمن (UEFI Secure Boot)".to_string(),
        status: match sb {
            Some(1) => "good",
            Some(0) => "attention",
            _ => "unknown",
        }
        .to_string(),
        detail_en: match sb {
            Some(1) => "Enabled — boot chain verified by UEFI firmware.".to_string(),
            Some(0) => "Disabled in UEFI/BIOS settings.".to_string(),
            _ => "Legacy BIOS or status unavailable.".to_string(),
        },
        detail_fa: match sb {
            Some(1) => "فعال — زنجیره بوت توسط فریم‌ور UEFI تایید می‌شود.".to_string(),
            Some(0) => "در تنظیمات بایوس/UEFI غیرفعال است.".to_string(),
            _ => "حالت Legacy BIOS یا وضعیت در دسترس نیست.".to_string(),
        },
    });

    // 3. Windows Firewall Profiles (registry check — zero elevation needed!)
    let mut fw_enabled_profiles = 0;
    for prof in ["DomainProfile", "StandardProfile", "PublicProfile"] {
        let path = format!(
            r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\{prof}"
        );
        if let Ok(k) = hklm.open_subkey_with_flags(&path, KEY_READ) {
            if k.get_value::<u32, _>("EnableFirewall").unwrap_or(1) == 1 {
                fw_enabled_profiles += 1;
            }
        }
    }
    checks.push(SecurityCheckItem {
        id: "sec_firewall".to_string(),
        name_en: "Windows Defender Firewall".to_string(),
        name_fa: "فایروال ویندوز (Windows Firewall)".to_string(),
        status: if fw_enabled_profiles == 3 {
            "good"
        } else {
            "attention"
        }
        .to_string(),
        detail_en: format!("{fw_enabled_profiles}/3 network profiles (Domain, Private, Public) protected."),
        detail_fa: format!("{fw_enabled_profiles} از ۳ پروفایل شبکه (Domain، Private، Public) محافظت‌شده است."),
    });

    // 4. Windows Defender Real-Time Protection & BitLocker (100% Native Rust WMI + Registry — zero PowerShell!)
    let mut def_rt: Option<bool> = None;
    let mut def_age: Option<i64> = None;
    let mut bl_prot: Option<u32> = None;

    if let Ok(wmi_def) = WMIConnection::with_namespace_path(r"ROOT\Microsoft\Windows\Defender") {
        if let Ok(rows) = wmi_def.raw_query::<HashMap<String, Variant>>(
            "SELECT RealTimeProtectionEnabled, AntivirusSignatureAge FROM MSFT_MpComputerStatus",
        ) {
            if let Some(row) = rows.first() {
                if let Some(Variant::Bool(b)) = row.get("RealTimeProtectionEnabled") {
                    def_rt = Some(*b);
                }
                match row.get("AntivirusSignatureAge") {
                    Some(Variant::UI4(n)) => def_age = Some(*n as i64),
                    Some(Variant::I4(n)) => def_age = Some(*n as i64),
                    Some(Variant::UI8(n)) => def_age = Some(*n as i64),
                    _ => {}
                }
            }
        }
    }
    if let Ok(wmi_bl) =
        WMIConnection::with_namespace_path(r"ROOT\CIMV2\Security\MicrosoftVolumeEncryption")
    {
        if let Ok(rows) = wmi_bl.raw_query::<HashMap<String, Variant>>(
            "SELECT ProtectionStatus FROM Win32_EncryptableVolume WHERE DriveLetter = 'C:'",
        ) {
            if let Some(row) = rows.first() {
                match row.get("ProtectionStatus") {
                    Some(Variant::UI4(v)) => bl_prot = Some(*v),
                    Some(Variant::I4(v)) => bl_prot = Some(*v as u32),
                    _ => {}
                }
            }
        }
    }

    // Registry fallback for Defender Real-Time Protection when WMI namespace is unavailable
    if def_rt.is_none() {
        if let Ok(k) = hklm.open_subkey_with_flags(
            r"SOFTWARE\Microsoft\Windows Defender\Real-Time Protection",
            KEY_READ,
        ) {
            let disabled = k.get_value::<u32, _>("DisableRealtimeMonitoring").unwrap_or(0);
            def_rt = Some(disabled == 0);
        }
    }

    checks.push(SecurityCheckItem {
        id: "sec_defender".to_string(),
        name_en: "Microsoft Defender Real-Time Protection".to_string(),
        name_fa: "محافظت لحظه‌ای Microsoft Defender".to_string(),
        status: match def_rt {
            Some(true) => "good",
            Some(false) => "attention",
            None => "unknown",
        }
        .to_string(),
        detail_en: match def_rt {
            Some(true) => format!(
                "Active (definitions updated {} day(s) ago).",
                def_age.unwrap_or(0)
            ),
            Some(false) => "Real-time protection is turned off (or managed by another antivirus).".to_string(),
            None => "Status managed externally or requires elevated inspection.".to_string(),
        },
        detail_fa: match def_rt {
            Some(true) => format!(
                "فعال (آپدیت امضاها مربوط به {} روز پیش).",
                def_age.unwrap_or(0)
            ),
            Some(false) => "محافظت لحظه‌ای خاموش است (یا آنتی‌ویروس دیگری فعال است).".to_string(),
            None => "وضعیت توسط سرویس دیگری مدیریت می‌شود یا در دسترس نیست.".to_string(),
        },
    });

    checks.push(SecurityCheckItem {
        id: "sec_bitlocker".to_string(),
        name_en: "Drive C: BitLocker Encryption".to_string(),
        name_fa: "رمزنگاری BitLocker درایو C:".to_string(),
        status: match bl_prot {
            Some(1) => "good",
            Some(0) => "attention",
            _ => "unknown",
        }
        .to_string(),
        detail_en: match bl_prot {
            Some(1) => "Drive C: is encrypted with BitLocker.".to_string(),
            Some(0) => "BitLocker is off on Drive C:.".to_string(),
            _ => "Run as Administrator to inspect BitLocker encryption status.".to_string(),
        },
        detail_fa: match bl_prot {
            Some(1) => "درایو C: با BitLocker رمزنگاری شده است.".to_string(),
            Some(0) => "رمزنگاری BitLocker روی درایو C: غیرفعال است.".to_string(),
            _ => "برای بررسی وضعیت BitLocker برنامه را با دسترسی مدیر اجرا کنید.".to_string(),
        },
    });

    SecurityPostureReport {
        checked_at: Utc::now().to_rfc3339(),
        checks,
    }
}

/// Opt-in OSV.dev vulnerability audit (Ballast privacy model: ONLY runs on explicit user click,
/// sending ONLY package names + versions for npm/cargo/PyPI packages — never personal paths or hostname).
pub fn run_osv_vulnerability_audit() -> Result<OsvAuditReport, String> {
    // Skip slow `winget upgrade` probe since OSV only audits npm/cargo/PyPI ecosystems.
    let tools = scan_cli_tools_with_options(false);
    let targets: Vec<(String, String, String)> = tools
        .into_iter()
        .filter_map(|p| {
            let eco = match p.manager.as_str() {
                "npm" => "npm",
                "cargo" => "crates.io",
                "uv" | "pipx" => "PyPI",
                _ => return None,
            };
            if p.version.is_empty() || p.version == "unknown" {
                return None;
            }
            Some((p.name, eco.to_string(), p.version))
        })
        .take(50)
        .collect();

    if targets.is_empty() {
        return Ok(OsvAuditReport {
            checked_at: Utc::now().to_rfc3339(),
            scanned_packages: 0,
            findings: vec![],
        });
    }

    let queries: Vec<Value> = targets
        .iter()
        .map(|(name, eco, ver)| {
            json!({
                "version": ver,
                "package": { "name": name, "ecosystem": eco }
            })
        })
        .collect();
    let payload = json!({ "queries": queries });
    let agent = crate::utils::update_check::build_https_agent(Duration::from_secs(12));
    let mut response = agent
        .post("https://api.osv.dev/v1/querybatch")
        .header(
            "User-Agent",
            concat!("WinMedic/", env!("CARGO_PKG_VERSION"), " (Pure-Rust)"),
        )
        .send_json(&payload)
        .map_err(|e| format!("OSV.dev request failed: {e}"))?;

    let parsed: Value = response
        .body_mut()
        .read_json()
        .map_err(|e| format!("Invalid OSV response: {e}"))?;
    let mut findings = Vec::new();
    if let Some(results) = parsed.get("results").and_then(|v| v.as_array()) {
        for (idx, item) in results.iter().enumerate() {
            let Some((pkg_name, eco, ver)) = targets.get(idx) else {
                continue;
            };
            if let Some(vulns) = item.get("vulns").and_then(|v| v.as_array()) {
                for v in vulns {
                    let id = v
                        .get("id")
                        .and_then(|x| x.as_str())
                        .unwrap_or("OSV")
                        .to_string();
                    let summary = v
                        .get("summary")
                        .and_then(|x| x.as_str())
                        .filter(|s| !s.trim().is_empty())
                        .or_else(|| {
                            v.get("details")
                                .and_then(|x| x.as_str())
                                .and_then(|d| d.lines().next())
                                .filter(|s| !s.trim().is_empty())
                        })
                        .unwrap_or("Known advisory found in OSV database.")
                        .to_string();
                    let fixed_version = v
                        .get("affected")
                        .and_then(|a| a.as_array())
                        .and_then(|arr| {
                            arr.iter().find_map(|aff| {
                                aff.get("ranges")
                                    .and_then(|r| r.as_array())
                                    .and_then(|ranges| {
                                        ranges.iter().find_map(|rng| {
                                            rng.get("events")
                                                .and_then(|ev| ev.as_array())
                                                .and_then(|evs| {
                                                    evs.iter().find_map(|e| {
                                                        e.get("fixed")
                                                            .and_then(|f| f.as_str())
                                                            .map(str::to_string)
                                                    })
                                                })
                                        })
                                    })
                            })
                        });
                    findings.push(OsvVulnerabilityFinding {
                        package_name: pkg_name.clone(),
                        ecosystem: eco.clone(),
                        installed_version: ver.clone(),
                        vuln_id: id,
                        summary,
                        fixed_version,
                    });
                }
            }
        }
    }

    Ok(OsvAuditReport {
        checked_at: Utc::now().to_rfc3339(),
        scanned_packages: targets.len(),
        findings,
    })
}
