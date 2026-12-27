use crate::models::{
    ActionLogEntry, FixItemResult, NetworkDiagnosticReport, ProxyStatus, ScanProfileEntry,
};
use crate::safety::process_control::snapshot_process_tree;
use crate::utils::backup::{append_action_log, backup_registry_key};
use crate::utils::cmd_utils::run_silent_with_timeout;
use crate::utils::debug_log::DebugHub;
use crate::utils::elevation::is_elevated;
use chrono::Utc;
use std::time::Instant;
use uuid::Uuid;
use windows::Win32::Networking::WinInet::{
    InternetSetOptionW, INTERNET_OPTION_REFRESH, INTERNET_OPTION_SETTINGS_CHANGED,
};
use winreg::enums::{HKEY_CURRENT_USER, KEY_READ, KEY_WRITE};
use winreg::RegKey;

const INTERNET_SETTINGS_SUBKEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings";

const KNOWN_VPN_PROCESSES: &[&str] = &[
    "openvpn",
    "wireguard",
    "v2ray",
    "xray",
    "sing-box",
    "clash",
    "nekoray",
    "nekobox",
    "hiddify",
    "nordvpn",
    "protonvpn",
    "tailscale",
    "warp-svc",
    "cisco",
    "anyconnect",
    "forticlient",
    "mullvad",
    "windscribe",
];

fn is_loopback_proxy_str(s: &str) -> bool {
    let low = s.to_lowercase();
    low.contains("127.0.0.1")
        || low.contains("localhost")
        || low.contains("::1")
        || low.contains(":7890")
        || low.contains(":1080")
        || low.contains(":10808")
        || low.contains(":10809")
        || low.contains(":2080")
}

/// Locale-independent parser for `netsh winhttp show proxy` output.
pub fn parse_netsh_winhttp_proxy(output: &str) -> Option<String> {
    let mut lines = output.lines().map(|l| l.trim()).filter(|l| !l.is_empty());
    // Skip first header line ("Current WinHTTP proxy settings:" in any locale)
    let _header = lines.next();
    for line in lines {
        if let Some((_, val_raw)) = line.split_once(':') {
            let val = val_raw.trim();
            if val.is_empty()
                || val.eq_ignore_ascii_case("(none)")
                || val.eq_ignore_ascii_case("none")
            {
                continue;
            }
            // A real proxy entry contains `host:port`, `=`, or a dot/IP/hostname token without spaces
            let looks_like_proxy = val.contains('=')
                || (val.contains(':') && val.chars().any(|c| c.is_ascii_digit()))
                || (val.contains('.') && !val.contains(' '));
            if looks_like_proxy {
                return Some(val.to_string());
            }
        }
    }
    None
}

/// Pure heuristic evaluating whether Windows proxy settings appear orphaned after a VPN exit.
pub fn evaluate_proxy_orphan_heuristic(
    wininet_enabled: bool,
    wininet_server: Option<&str>,
    auto_config_url: Option<&str>,
    winhttp_proxy: Option<&str>,
    vpn_process_active: bool,
) -> (bool, Option<String>, Option<String>) {
    let has_pac = auto_config_url.map(|s| !s.trim().is_empty()).unwrap_or(false);
    let has_winhttp = winhttp_proxy.map(|s| !s.trim().is_empty()).unwrap_or(false);
    let proxy_active = wininet_enabled || has_pac || has_winhttp;

    if !proxy_active {
        return (false, None, None);
    }

    let loopback_hit = wininet_server.map(is_loopback_proxy_str).unwrap_or(false)
        || auto_config_url.map(is_loopback_proxy_str).unwrap_or(false)
        || winhttp_proxy.map(is_loopback_proxy_str).unwrap_or(false);

    if loopback_hit && !vpn_process_active {
        return (
            true,
            Some("Local loopback proxy (e.g. 127.0.0.1) is still active, but no VPN/proxy client process is running.".to_string()),
            Some("پروکسی لوکال (مانند 127.0.0.1) هنوز فعال است در حالی که هیچ کلاینت VPN/پروکسی در حال اجرا نیست (پروکسی گیرکرده پس از بسته شدن VPN).".to_string()),
        );
    }

    if !vpn_process_active && (wininet_enabled || has_pac || has_winhttp) {
        return (
            true,
            Some("A Windows system proxy or PAC script is enabled while no VPN client is active.".to_string()),
            Some("تنظیمات پروکسی سیستم یا PAC فعال است در حالی که برنامه VPN در حال اجرا نیست.".to_string()),
        );
    }

    (false, None, None)
}

fn looks_like_ip_token(s: &str) -> bool {
    let t = s.trim();
    if t.is_empty() {
        return false;
    }
    // IPv4 or IPv6
    t.parse::<std::net::IpAddr>().is_ok()
}

/// Parses `ipconfig /all` output for active adapter names and DNS servers.
pub fn parse_ipconfig_all(output: &str) -> (Vec<String>, Vec<String>) {
    let mut dns_servers: Vec<String> = Vec::new();
    let mut adapters: Vec<String> = Vec::new();

    let mut current_adapter: Option<String> = None;
    let mut current_disconnected = false;
    let mut in_dns_block = false;

    for raw_line in output.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            in_dns_block = false;
            continue;
        }

        // Adapter header lines start at column 0 and end with `:`
        if !raw_line.starts_with(' ') && !raw_line.starts_with('\t') && trimmed.ends_with(':') {
            current_adapter = Some(trimmed.trim_end_matches(':').to_string());
            current_disconnected = false;
            in_dns_block = false;
            continue;
        }

        let low = trimmed.to_lowercase();
        if low.contains("media disconnected") {
            current_disconnected = true;
            in_dns_block = false;
            continue;
        }

        if low.starts_with("dns servers") {
            in_dns_block = !current_disconnected;
            if in_dns_block {
                if let Some((_, rhs)) = trimmed.split_once(':') {
                    let ip = rhs.trim();
                    if looks_like_ip_token(ip) && !dns_servers.contains(&ip.to_string()) {
                        dns_servers.push(ip.to_string());
                    }
                }
            }
            continue;
        }

        // Continuation lines under DNS Servers may be IPv4 OR IPv6 (IPv6 contains `:`, so check IP token directly!).
        if in_dns_block && !current_disconnected && looks_like_ip_token(trimmed) {
            if !dns_servers.contains(&trimmed.to_string()) {
                dns_servers.push(trimmed.to_string());
            }
            continue;
        }

        in_dns_block = false;

        if (low.starts_with("ipv4 address") || low.starts_with("default gateway"))
            && !current_disconnected
        {
            if let Some((_, rhs)) = trimmed.split_once(':') {
                if !rhs.trim().is_empty() {
                    if let Some(ref ad) = current_adapter {
                        if !adapters.contains(ad) {
                            adapters.push(ad.clone());
                        }
                    }
                }
            }
        }
    }

    (dns_servers, adapters)
}

fn detect_active_vpn_process() -> bool {
    let tree = snapshot_process_tree();
    for node in tree.values() {
        let name = node.exe_name.to_lowercase();
        if KNOWN_VPN_PROCESSES.iter().any(|k| name.contains(k)) {
            return true;
        }
    }
    false
}

fn read_wininet_settings() -> (bool, Option<String>, Option<String>, Option<String>) {
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let Ok(key) = hkcu.open_subkey_with_flags(INTERNET_SETTINGS_SUBKEY, KEY_READ) else {
        return (false, None, None, None);
    };

    let enable: u32 = key.get_value("ProxyEnable").unwrap_or(0);
    let server = key
        .get_value::<String, _>("ProxyServer")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let pac = key
        .get_value::<String, _>("AutoConfigURL")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let override_list = key
        .get_value::<String, _>("ProxyOverride")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    (enable == 1, server, pac, override_list)
}

pub fn scan_network_diagnostics() -> NetworkDiagnosticReport {
    let start = Instant::now();
    let (wininet_enabled, wininet_server, wininet_auto_config_url, wininet_override) =
        read_wininet_settings();

    let winhttp_proxy = run_silent_with_timeout("netsh.exe", &["winhttp", "show", "proxy"], 3000)
        .ok()
        .and_then(|r| parse_netsh_winhttp_proxy(&r.stdout));

    let vpn_process_active = detect_active_vpn_process();

    let (vpn_orphan_suspected, suspect_reason_en, suspect_reason_fa) =
        evaluate_proxy_orphan_heuristic(
            wininet_enabled,
            wininet_server.as_deref(),
            wininet_auto_config_url.as_deref(),
            winhttp_proxy.as_deref(),
            vpn_process_active,
        );

    let (dns_servers, active_adapters) =
        run_silent_with_timeout("ipconfig.exe", &["/all"], 3000)
            .ok()
            .map(|r| parse_ipconfig_all(&r.stdout))
            .unwrap_or_default();

    DebugHub::global().record_profile(ScanProfileEntry {
        scanner: "network_doctor".to_string(),
        step: "scan_network_diagnostics".to_string(),
        duration_ms: start.elapsed().as_millis() as u64,
        items_found: usize::from(vpn_orphan_suspected) + dns_servers.len(),
        thread_name: std::thread::current()
            .name()
            .unwrap_or("network_doctor")
            .to_string(),
        timestamp: Utc::now().to_rfc3339(),
    });

    NetworkDiagnosticReport {
        checked_at: Utc::now().to_rfc3339(),
        proxy: ProxyStatus {
            wininet_enabled,
            wininet_server,
            wininet_auto_config_url,
            wininet_override,
            winhttp_proxy,
            vpn_orphan_suspected,
            suspect_reason_en,
            suspect_reason_fa,
        },
        dns_servers,
        active_adapters,
        vpn_process_active,
    }
}

pub fn reset_network_component(component: &str) -> Result<FixItemResult, String> {
    let comp = component.trim().to_lowercase();
    let result = match comp.as_str() {
        "proxy" => {
            let mut backup_ids = Vec::new();
            let mut log = Vec::new();

            if let Ok(b) = backup_registry_key(
                "HKCU",
                INTERNET_SETTINGS_SUBKEY,
                1,
                "Backup Internet Settings before Proxy Reset",
                "بکاپ تنظیمات اینترنت قبل از ریست پروکسی",
            ) {
                log.push(format!("[BACKUP OK] {}", b.file_path));
                backup_ids.push(b.id);
            }

            let hkcu = RegKey::predef(HKEY_CURRENT_USER);
            let key = hkcu
                .open_subkey_with_flags(INTERNET_SETTINGS_SUBKEY, KEY_WRITE)
                .map_err(|e| format!("Failed to open Internet Settings for write: {e}"))?;

            key.set_value("ProxyEnable", &0u32)
                .map_err(|e| format!("Failed to disable ProxyEnable: {e}"))?;
            let _ = key.delete_value("ProxyServer");
            let _ = key.delete_value("AutoConfigURL");
            log.push("[OK] Set HKCU ProxyEnable=0 and cleared ProxyServer / AutoConfigURL.".to_string());

            unsafe {
                let _ = InternetSetOptionW(None, INTERNET_OPTION_SETTINGS_CHANGED, None, 0);
                let _ = InternetSetOptionW(None, INTERNET_OPTION_REFRESH, None, 0);
            }
            log.push("[OK] Notified WinINet of proxy settings change.".to_string());

            // Check WinHTTP proxy
            let winhttp_set =
                run_silent_with_timeout("netsh.exe", &["winhttp", "show", "proxy"], 3000)
                    .ok()
                    .and_then(|r| parse_netsh_winhttp_proxy(&r.stdout))
                    .is_some();

            let mut partial = false;
            if winhttp_set {
                if is_elevated() {
                    match run_silent_with_timeout("netsh.exe", &["winhttp", "reset", "proxy"], 5000) {
                        Ok(r) if r.success => {
                            log.push(format!("[OK] netsh winhttp reset proxy: {}", r.stdout.trim()));
                        }
                        Ok(r) => {
                            partial = true;
                            log.push(format!(
                                "[WARN] netsh winhttp reset proxy exited {}: {} {}",
                                r.exit_code,
                                r.stdout.trim(),
                                r.stderr.trim()
                            ));
                        }
                        Err(e) => {
                            partial = true;
                            log.push(format!("[WARN] netsh winhttp reset proxy error: {e}"));
                        }
                    }
                } else {
                    partial = true;
                    log.push("[WARN] WinHTTP proxy is set; Administrator elevation required for `netsh winhttp reset proxy`.".to_string());
                }
            }

            FixItemResult {
                issue_id: "net_reset_proxy".to_string(),
                title_en: "Reset Windows Proxy Settings".to_string(),
                title_fa: "ریست تنظیمات پروکسی ویندوز".to_string(),
                success: true,
                partial,
                message_en: if partial {
                    "User WinINET proxy cleared (with .reg backup). Administrator elevation is required to also clear system WinHTTP proxy.".to_string()
                } else {
                    "Windows proxy settings cleared and WinINET refreshed immediately (with .reg backup).".to_string()
                },
                message_fa: if partial {
                    "پروکسی کاربر (WinINET) همراه با بکاپ .reg پاک شد، اما برای ریست پروکسی سیستمی WinHTTP دسترسی مدیر (Admin) لازم است.".to_string()
                } else {
                    "تنظیمات پروکسی ویندوز پاک شد و مرورگرها/برنامه‌ها فوراً بروزرسانی شدند (همراه با بکاپ .reg).".to_string()
                },
                freed_bytes: 0,
                items_fixed: 1,
                items_skipped: usize::from(partial),
                backup_ids,
                raw_output: Some(log.join("\n")),
            }
        }
        "dns" => {
            let res = run_silent_with_timeout("ipconfig.exe", &["/flushdns"], 5000)?;
            FixItemResult {
                issue_id: "net_reset_dns".to_string(),
                title_en: "Flush DNS Resolver Cache".to_string(),
                title_fa: "پاکسازی کش DNS ویندوز".to_string(),
                success: res.success,
                partial: false,
                message_en: if res.success {
                    "Successfully flushed the DNS Resolver Cache.".to_string()
                } else {
                    format!("ipconfig /flushdns exited with code {}.", res.exit_code)
                },
                message_fa: if res.success {
                    "کش DNS ویندوز با موفقیت پاکسازی شد.".to_string()
                } else {
                    format!("اجرای ipconfig /flushdns با کد {} متوقف شد.", res.exit_code)
                },
                freed_bytes: 0,
                items_fixed: usize::from(res.success),
                items_skipped: usize::from(!res.success),
                backup_ids: vec![],
                raw_output: Some(format!("{}\n{}", res.stdout.trim(), res.stderr.trim())),
            }
        }
        "winsock" => {
            if !is_elevated() {
                return Ok(FixItemResult {
                    issue_id: "net_reset_winsock".to_string(),
                    title_en: "Reset Winsock Catalog".to_string(),
                    title_fa: "ریست Winsock شبکه".to_string(),
                    success: false,
                    partial: false,
                    message_en: "Administrator privileges are required to run `netsh winsock reset`.".to_string(),
                    message_fa: "برای اجرای دستور `netsh winsock reset` دسترسی مدیر (Administrator) لازم است.".to_string(),
                    freed_bytes: 0,
                    items_fixed: 0,
                    items_skipped: 1,
                    backup_ids: vec![],
                    raw_output: None,
                });
            }
            let res = run_silent_with_timeout("netsh.exe", &["winsock", "reset"], 10_000)?;
            FixItemResult {
                issue_id: "net_reset_winsock".to_string(),
                title_en: "Reset Winsock Catalog".to_string(),
                title_fa: "ریست Winsock شبکه".to_string(),
                success: res.success,
                partial: false,
                message_en: if res.success {
                    "Winsock Catalog reset successfully. Restart Windows if network issues persist.".to_string()
                } else {
                    format!("netsh winsock reset failed (code {}).", res.exit_code)
                },
                message_fa: if res.success {
                    "ساختار Winsock با موفقیت ریست شد. در صورت نیاز یک‌بار سیستم را ری‌استارت کنید.".to_string()
                } else {
                    format!("ریست Winsock با کد خطای {} ناموفق بود.", res.exit_code)
                },
                freed_bytes: 0,
                items_fixed: usize::from(res.success),
                items_skipped: usize::from(!res.success),
                backup_ids: vec![],
                raw_output: Some(format!("{}\n{}", res.stdout.trim(), res.stderr.trim())),
            }
        }
        "tcpip" => {
            if !is_elevated() {
                return Ok(FixItemResult {
                    issue_id: "net_reset_tcpip".to_string(),
                    title_en: "Reset TCP/IP Stack".to_string(),
                    title_fa: "ریست پشته TCP/IP ویندوز".to_string(),
                    success: false,
                    partial: false,
                    message_en: "Administrator privileges are required to run `netsh int ip reset`.".to_string(),
                    message_fa: "برای اجرای دستور `netsh int ip reset` دسترسی مدیر (Administrator) لازم است.".to_string(),
                    freed_bytes: 0,
                    items_fixed: 0,
                    items_skipped: 1,
                    backup_ids: vec![],
                    raw_output: None,
                });
            }
            let res = run_silent_with_timeout("netsh.exe", &["int", "ip", "reset"], 10_000)?;
            FixItemResult {
                issue_id: "net_reset_tcpip".to_string(),
                title_en: "Reset TCP/IP Stack".to_string(),
                title_fa: "ریست پشته TCP/IP ویندوز".to_string(),
                success: res.success,
                partial: false,
                message_en: if res.success {
                    "TCP/IP stack reset successfully. A reboot is recommended to complete changes.".to_string()
                } else {
                    format!("netsh int ip reset failed (code {}).", res.exit_code)
                },
                message_fa: if res.success {
                    "پشته TCP/IP با موفقیت ریست شد. برای اعمال کامل، ری‌استارت سیستم توصیه می‌شود.".to_string()
                } else {
                    format!("ریست TCP/IP با کد خطای {} ناموفق بود.", res.exit_code)
                },
                freed_bytes: 0,
                items_fixed: usize::from(res.success),
                items_skipped: usize::from(!res.success),
                backup_ids: vec![],
                raw_output: Some(format!("{}\n{}", res.stdout.trim(), res.stderr.trim())),
            }
        }
        other => return Err(format!("Unknown network component: {other}")),
    };

    append_action_log(ActionLogEntry {
        id: Uuid::new_v4().to_string(),
        timestamp: Utc::now().to_rfc3339(),
        action_type: "fix".to_string(),
        summary_en: format!("Network Doctor ({comp}): {}", result.message_en),
        summary_fa: format!("پزشک شبکه ({comp}): {}", result.message_fa),
        success: result.success,
        freed_bytes: 0,
        items_affected: result.items_fixed,
        details: result.raw_output.clone().unwrap_or_default(),
    });

    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_netsh_winhttp_proxy_locale_independent() {
        let direct_en = "Current WinHTTP proxy settings:\r\n\r\n    Direct access (no proxy server).\r\n";
        assert_eq!(parse_netsh_winhttp_proxy(direct_en), None);

        let direct_de = "Aktuelle WinHTTP-Proxyeinstellungen:\r\n\r\n    Direkter Zugriff (kein Proxyserver).\r\n";
        assert_eq!(parse_netsh_winhttp_proxy(direct_de), None);

        let with_proxy = "Current WinHTTP proxy settings:\r\n\r\n    Proxy Server(s) :  127.0.0.1:10809\r\n    Bypass List     :  (none)\r\n";
        assert_eq!(
            parse_netsh_winhttp_proxy(with_proxy),
            Some("127.0.0.1:10809".to_string())
        );

        let multi_proto = "Current WinHTTP proxy settings:\r\n    Proxy Server(s) :  http=127.0.0.1:7890;https=127.0.0.1:7890\r\n";
        assert_eq!(
            parse_netsh_winhttp_proxy(multi_proto),
            Some("http=127.0.0.1:7890;https=127.0.0.1:7890".to_string())
        );
    }

    #[test]
    fn test_evaluate_proxy_orphan_heuristic() {
        let (suspected, reason_en, _) = evaluate_proxy_orphan_heuristic(
            true,
            Some("127.0.0.1:7890"),
            None,
            None,
            false,
        );
        assert!(suspected);
        assert!(reason_en.unwrap().contains("127.0.0.1"));

        // If VPN process is actively running, do NOT flag as orphaned
        let (suspected_active, _, _) = evaluate_proxy_orphan_heuristic(
            true,
            Some("127.0.0.1:7890"),
            None,
            None,
            true,
        );
        assert!(!suspected_active);

        // No proxy active -> not suspected
        let (clean, _, _) = evaluate_proxy_orphan_heuristic(false, None, None, None, false);
        assert!(!clean);
    }

    #[test]
    fn test_parse_ipconfig_all_extracts_dns_and_adapters() {
        let sample = "\
Ethernet adapter Ethernet:\r\n\
   Media State . . . . . . . . . . . : Media disconnected\r\n\
   DNS Servers . . . . . . . . . . . : 10.0.0.1\r\n\
\r\n\
Wireless LAN adapter Wi-Fi:\r\n\
   IPv4 Address. . . . . . . . . . . : 192.168.1.55(Preferred)\r\n\
   Default Gateway . . . . . . . . . : 192.168.1.1\r\n\
   DNS Servers . . . . . . . . . . . : 1.1.1.1\r\n\
                                       8.8.8.8\r\n\
                                       2606:4700:4700::1111\r\n";
        let (dns, adapters) = parse_ipconfig_all(sample);
        // Disconnected Ethernet DNS (10.0.0.1) excluded; active Wi-Fi IPv4 + IPv6 continuation included
        assert_eq!(dns, vec!["1.1.1.1", "8.8.8.8", "2606:4700:4700::1111"]);
        assert_eq!(adapters, vec!["Wireless LAN adapter Wi-Fi"]);
    }
}
