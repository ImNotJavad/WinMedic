use crate::utils::cmd_utils::run_silent_with_timeout;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::fs;
use std::path::PathBuf;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CliToolPackage {
    pub id: String,
    pub manager: String, // "winget" | "scoop" | "choco" | "npm" | "pnpm" | "uv" | "pipx" | "cargo" | "go"
    pub name: String,
    pub version: String,
    pub available_version: Option<String>,
    pub uninstall_preview: String,
    pub update_preview: Option<String>,
}

/// Scans installed CLI tools & package manager packages across Winget, Scoop, npm -g, uv, pipx, Cargo, and Go.
pub fn scan_cli_tools() -> Vec<CliToolPackage> {
    scan_cli_tools_with_options(true)
}

/// Scans installed CLI tools in parallel across package managers.
/// Pass `include_winget = false` (e.g. from OSV audit) to avoid the slow `winget upgrade` network/COM probe.
pub fn scan_cli_tools_with_options(include_winget: bool) -> Vec<CliToolPackage> {
    let (npm_pkgs, cargo_pkgs, scoop_go_pkgs, uv_pkgs, winget_pkgs) = std::thread::scope(|s| {
        let h_npm = s.spawn(|| {
            let mut out = Vec::new();
            if let Ok(appdata) = std::env::var("APPDATA") {
                let npm_global = PathBuf::from(appdata).join(r"npm\node_modules");
                if let Ok(rd) = fs::read_dir(&npm_global) {
                    for ent in rd.flatten() {
                        let p = ent.path();
                        if !p.is_dir() {
                            continue;
                        }
                        let fname = ent.file_name().to_string_lossy().to_string();
                        let pkg_dirs: Vec<(String, PathBuf)> = if fname.starts_with('@') {
                            fs::read_dir(&p)
                                .ok()
                                .into_iter()
                                .flatten()
                                .flatten()
                                .filter(|sub| sub.path().is_dir())
                                .map(|sub| {
                                    (
                                        format!("{}/{}", fname, sub.file_name().to_string_lossy()),
                                        sub.path(),
                                    )
                                })
                                .collect()
                        } else if !fname.starts_with('.') {
                            vec![(fname, p)]
                        } else {
                            vec![]
                        };
                        for (name, pkg_dir) in pkg_dirs {
                            let ver = fs::read_to_string(pkg_dir.join("package.json"))
                                .ok()
                                .and_then(|s| serde_json::from_str::<Value>(&s).ok())
                                .and_then(|v| {
                                    v.get("version")
                                        .and_then(|x| x.as_str())
                                        .map(str::to_string)
                                })
                                .unwrap_or_else(|| "unknown".to_string());
                            out.push(CliToolPackage {
                                id: format!("npm_{name}"),
                                manager: "npm".to_string(),
                                name: name.clone(),
                                version: ver,
                                available_version: None,
                                uninstall_preview: format!("npm uninstall -g {name}"),
                                update_preview: Some(format!("npm update -g {name}")),
                            });
                        }
                    }
                }
            }
            out
        });

        let h_cargo = s.spawn(|| {
            let mut out = Vec::new();
            if let Ok(res) = run_silent_with_timeout("cargo", &["install", "--list"], 5000) {
                if res.success {
                    for line in res.stdout.lines() {
                        if !line.starts_with(' ') && line.contains(" v") && line.ends_with(':') {
                            let parts: Vec<&str> =
                                line.trim_end_matches(':').split_whitespace().collect();
                            if parts.len() >= 2 {
                                let name = parts[0].to_string();
                                let ver = parts[1].trim_start_matches('v').to_string();
                                out.push(CliToolPackage {
                                    id: format!("cargo_{name}"),
                                    manager: "cargo".to_string(),
                                    name: name.clone(),
                                    version: ver,
                                    available_version: None,
                                    uninstall_preview: format!("cargo uninstall {name}"),
                                    update_preview: Some(format!("cargo install {name}")),
                                });
                            }
                        }
                    }
                }
            }
            out
        });

        let h_scoop_go = s.spawn(|| {
            let mut out = Vec::new();
            if let Ok(home) = std::env::var("USERPROFILE") {
                let scoop_apps = PathBuf::from(&home).join(r"scoop\apps");
                if let Ok(rd) = fs::read_dir(&scoop_apps) {
                    for ent in rd.flatten() {
                        if !ent.path().is_dir() {
                            continue;
                        }
                        let name = ent.file_name().to_string_lossy().to_string();
                        if name == "scoop" {
                            continue;
                        }
                        let manifest = ent.path().join(r"current\manifest.json");
                        let ver = fs::read_to_string(&manifest)
                            .ok()
                            .and_then(|s| serde_json::from_str::<Value>(&s).ok())
                            .and_then(|v| {
                                v.get("version")
                                    .and_then(|x| x.as_str())
                                    .map(str::to_string)
                            })
                            .unwrap_or_else(|| "current".to_string());
                        out.push(CliToolPackage {
                            id: format!("scoop_{name}"),
                            manager: "scoop".to_string(),
                            name: name.clone(),
                            version: ver,
                            available_version: None,
                            uninstall_preview: format!("scoop uninstall {name}"),
                            update_preview: Some(format!("scoop update {name}")),
                        });
                    }
                }

                let go_bin = PathBuf::from(&home).join(r"go\bin");
                if let Ok(rd) = fs::read_dir(&go_bin) {
                    for ent in rd.flatten() {
                        let p = ent.path();
                        if p.extension()
                            .map(|e| e.eq_ignore_ascii_case("exe"))
                            .unwrap_or(false)
                        {
                            let name = p
                                .file_stem()
                                .map(|s| s.to_string_lossy().to_string())
                                .unwrap_or_default();
                            out.push(CliToolPackage {
                                id: format!("go_{name}"),
                                manager: "go".to_string(),
                                name,
                                version: "go/bin".to_string(),
                                available_version: None,
                                uninstall_preview: format!("Move {} to Recycle Bin", p.display()),
                                update_preview: None,
                            });
                        }
                    }
                }
            }
            out
        });

        let h_uv = s.spawn(|| {
            let mut out = Vec::new();
            if let Ok(res) = run_silent_with_timeout("uv", &["tool", "list"], 3000) {
                if res.success {
                    for line in res.stdout.lines() {
                        if !line.starts_with('-') && !line.starts_with(' ') && line.contains(" v") {
                            let parts: Vec<&str> = line.split_whitespace().collect();
                            if parts.len() >= 2 {
                                let name = parts[0].to_string();
                                let ver = parts[1].trim_start_matches('v').to_string();
                                out.push(CliToolPackage {
                                    id: format!("uv_{name}"),
                                    manager: "uv".to_string(),
                                    name: name.clone(),
                                    version: ver,
                                    available_version: None,
                                    uninstall_preview: format!("uv tool uninstall {name}"),
                                    update_preview: Some(format!("uv tool upgrade {name}")),
                                });
                            }
                        }
                    }
                }
            }
            out
        });

        let h_winget = s.spawn(move || {
            let mut out = Vec::new();
            if !include_winget {
                return out;
            }
            if let Ok(res) = run_silent_with_timeout(
                "winget",
                &["upgrade", "--accept-source-agreements", "--disable-interactivity"],
                8000,
            ) {
                if res.success {
                    let mut in_table = false;
                    for line in res.stdout.lines() {
                        if line.starts_with("---") {
                            in_table = true;
                            continue;
                        }
                        if !in_table {
                            continue;
                        }
                        let cols: Vec<&str> = line.split_whitespace().collect();
                        if cols.len() >= 4 && !line.contains("upgrades available") {
                            let avail = cols[cols.len() - 2];
                            let cur = cols[cols.len() - 3];
                            let id_col = cols[cols.len() - 4];
                            if id_col.contains('.') {
                                out.push(CliToolPackage {
                                    id: format!("winget_{id_col}"),
                                    manager: "winget".to_string(),
                                    name: id_col.to_string(),
                                    version: cur.to_string(),
                                    available_version: Some(avail.to_string()),
                                    uninstall_preview: format!("winget uninstall --id {id_col}"),
                                    update_preview: Some(format!("winget upgrade --id {id_col}")),
                                });
                            }
                        }
                    }
                }
            }
            out
        });

        (
            h_npm.join().unwrap_or_default(),
            h_cargo.join().unwrap_or_default(),
            h_scoop_go.join().unwrap_or_default(),
            h_uv.join().unwrap_or_default(),
            h_winget.join().unwrap_or_default(),
        )
    });

    let mut pkgs = Vec::with_capacity(
        npm_pkgs.len()
            + cargo_pkgs.len()
            + scoop_go_pkgs.len()
            + uv_pkgs.len()
            + winget_pkgs.len(),
    );
    pkgs.extend(npm_pkgs);
    pkgs.extend(cargo_pkgs);
    pkgs.extend(scoop_go_pkgs);
    pkgs.extend(uv_pkgs);
    pkgs.extend(winget_pkgs);

    pkgs.sort_by(|a, b| a.manager.cmp(&b.manager).then_with(|| a.name.cmp(&b.name)));
    pkgs
}

/// Safely executes an update or uninstall via the package manager's native command (whitelisted managers only).
pub fn run_cli_package_action(
    manager: &str,
    name: &str,
    action: &str, // "uninstall" | "update"
) -> Result<(String, String), String> {
    let trimmed = name.trim();
    let valid_pkg = !trimmed.is_empty()
        && !trimmed.starts_with('-')
        && trimmed.len() <= 160
        && !trimmed.contains("..")
        && trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '@' | '/' | '-' | '_' | '.'));
    if !valid_pkg {
        return Err("Invalid package identifier.".to_string());
    }

    // Special safe Recycle Bin uninstall for Go binaries in ~/go/bin
    if manager == "go" && action == "uninstall" {
        if trimmed.contains('/') || trimmed.contains('\\') {
            return Err("Invalid Go binary name.".to_string());
        }
        let home = std::env::var("USERPROFILE").map_err(|_| "USERPROFILE unavailable".to_string())?;
        let exe_path = PathBuf::from(home)
            .join(r"go\bin")
            .join(format!("{trimmed}.exe"));
        if !exe_path.exists() {
            return Err(format!("Go binary not found: {}", exe_path.display()));
        }
        crate::utils::fs_utils::move_user_selected_to_recycle_bin(&exe_path)
            .map_err(|(_, e)| format!("Failed to move Go binary to Recycle Bin: {e}"))?;
        return Ok((
            format!("Moved Go binary '{trimmed}.exe' to Recycle Bin."),
            format!("باینری Go «{trimmed}.exe» به سطل بازیافت منتقل شد."),
        ));
    }

    let res = match (manager, action) {
        ("npm", "uninstall") => run_silent_with_timeout("cmd.exe", &["/C", "npm", "uninstall", "-g", trimmed], 60_000)?,
        ("npm", "update") => run_silent_with_timeout("cmd.exe", &["/C", "npm", "update", "-g", trimmed], 60_000)?,
        ("cargo", "uninstall") => run_silent_with_timeout("cargo", &["uninstall", trimmed], 60_000)?,
        ("cargo", "update") => run_silent_with_timeout("cargo", &["install", trimmed], 180_000)?,
        ("scoop", "uninstall") => run_silent_with_timeout("cmd.exe", &["/C", "scoop", "uninstall", trimmed], 60_000)?,
        ("scoop", "update") => run_silent_with_timeout("cmd.exe", &["/C", "scoop", "update", trimmed], 90_000)?,
        ("uv", "uninstall") => run_silent_with_timeout("uv", &["tool", "uninstall", trimmed], 60_000)?,
        ("uv", "update") => run_silent_with_timeout("uv", &["tool", "upgrade", trimmed], 60_000)?,
        ("winget", "uninstall") => run_silent_with_timeout("winget", &["uninstall", "--id", trimmed, "--accept-source-agreements"], 120_000)?,
        ("winget", "update") => run_silent_with_timeout("winget", &["upgrade", "--id", trimmed, "--accept-package-agreements", "--accept-source-agreements"], 180_000)?,
        _ => return Err(format!("Unsupported manager/action: {manager}/{action}")),
    };

    if res.success {
        Ok((
            format!("Completed {action} for {trimmed} via {manager}."),
            format!("عملیات {action} برای {trimmed} از طریق {manager} با موفقیت انجام شد."),
        ))
    } else {
        Err(format!("{} {}", res.stdout.trim(), res.stderr.trim()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_cli_package_action_rejects_injection_chars() {
        for bad in [
            "pkg & calc.exe",
            "pkg|whoami",
            "pkg%PATH%",
            "pkg^evil",
            "\"quoted\"",
            "../escape",
            "--force",
            "-g",
            "",
        ] {
            let res = run_cli_package_action("npm", bad, "uninstall");
            assert!(res.is_err(), "expected rejection for `{bad}`");
        }
    }
}
