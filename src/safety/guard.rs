use crate::safety::process_control::{resolve_owner_app_name, snapshot_process_tree};
use crate::safety::verdict::SafetyVerdict;
use crate::utils::cmd_utils::run_silent_with_timeout;
use crate::utils::fs_utils::{
    is_reparse_point, is_safe_cleanup_path, query_locking_processes_rm, strip_extended_path_prefix,
};
use crate::utils::ignore_list::{load_ignore_rules, path_matches_rule};
use crate::models::IgnoreTargetKind;
use std::path::Path;

/// Walks EVERY ancestor component of `path` up to the drive root to verify that NO
/// symlink or NTFS directory junction exists anywhere in the path chain (TOCTOU symlink defense).
pub fn has_reparse_point_in_ancestry(path: &Path) -> bool {
    let clean = strip_extended_path_prefix(path);
    let mut cur = Some(clean.as_path());
    while let Some(p) = cur {
        // Stop at drive root (e.g., `C:\`)
        if p.parent().is_none() {
            break;
        }
        // Use symlink_metadata (NOT exists!) so dangling/broken symlinks & junctions are NEVER bypassed!
        if std::fs::symlink_metadata(p).is_ok() && is_reparse_point(p) {
            return true;
        }
        cur = p.parent();
    }
    false
}

/// Checks if a path is a protected Windows OS root or critical system folder that
/// must NEVER be deleted regardless of context (even in Explorer or Large Files).
pub fn is_system_protected_path(path: &Path) -> bool {
    let clean = strip_extended_path_prefix(path);
    if clean
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return true;
    }
    let norm = clean
        .to_string_lossy()
        .replace('/', "\\")
        .trim_end_matches('\\')
        .to_lowercase();
    if norm.is_empty() || (norm.len() == 2 && norm.as_bytes()[1] == b':') {
        return true;
    }

    let sys_drive = std::env::var("SystemDrive")
        .unwrap_or_else(|_| "C:".to_string())
        .trim()
        .trim_end_matches('\\')
        .to_lowercase();
    let sys_root = std::env::var("SystemRoot")
        .unwrap_or_else(|_| format!("{sys_drive}\\Windows"))
        .trim()
        .replace('/', "\\")
        .trim_end_matches('\\')
        .to_lowercase();
    let prog_data = std::env::var("ProgramData")
        .unwrap_or_else(|_| format!("{sys_drive}\\ProgramData"))
        .trim()
        .replace('/', "\\")
        .trim_end_matches('\\')
        .to_lowercase();

    let after_drive = if norm.len() >= 3 && norm.as_bytes()[1] == b':' && norm.as_bytes()[2] == b'\\'
    {
        &norm[2..]
    } else {
        ""
    };

    let any_drive_exact = [
        "\\$recycle.bin",
        "\\system volume information",
        "\\hiberfil.sys",
        "\\pagefile.sys",
        "\\swapfile.sys",
        "\\boot",
        "\\recovery",
    ];
    if any_drive_exact.contains(&after_drive)
        || after_drive.starts_with("\\system volume information\\")
        || after_drive.starts_with("\\$recycle.bin\\")
    {
        return true;
    }

    // Dynamic %SystemRoot% + fallback C:\Windows critical OS roots & subtrees
    for win_root in [sys_root.as_str(), "c:\\windows"] {
        if win_root.is_empty() {
            continue;
        }
        if norm == win_root {
            return true;
        }
        for exact_file in ["explorer.exe", "regedit.exe", "notepad.exe"] {
            if norm == format!("{win_root}\\{exact_file}") {
                return true;
            }
        }
        for protected_sub in [
            "system32",
            "syswow64",
            "winsxs",
            "installer",
            "boot",
            "servicing",
            "fonts",
            "systemapps",
            "globalization",
        ] {
            let sub = format!("{win_root}\\{protected_sub}");
            if norm == sub || norm.starts_with(&format!("{sub}\\")) {
                return true;
            }
        }
    }

    // Dynamic %ProgramData% + fallback C:\ProgramData critical OS roots
    for pd_root in [prog_data.as_str(), "c:\\programdata"] {
        if pd_root.is_empty() {
            continue;
        }
        if norm == pd_root || norm == format!("{pd_root}\\microsoft") {
            return true;
        }
        for uso in ["usoshared", "usoprivate"] {
            let sub = format!("{pd_root}\\{uso}");
            if norm == sub || norm.starts_with(&format!("{sub}\\")) {
                return true;
            }
        }
    }

    let sys_rel_exact = [
        "\\program files",
        "\\program files (x86)",
        "\\users",
        "\\users\\public",
        "\\users\\default",
        "\\users\\all users",
    ];
    if (norm.starts_with(&sys_drive) || norm.starts_with("c:"))
        && sys_rel_exact.contains(&after_drive)
    {
        return true;
    }

    if let Ok(up) = std::env::var("USERPROFILE") {
        let up_norm = up
            .trim()
            .replace('/', "\\")
            .trim_end_matches('\\')
            .to_lowercase();
        if !up_norm.is_empty() {
            if norm == up_norm {
                return true;
            }
            for protected_sub in [
                "desktop",
                "documents",
                "downloads",
                "pictures",
                "videos",
                "music",
                "appdata",
                "appdata\\local",
                "appdata\\roaming",
                "appdata\\locallow",
                "appdata\\local\\microsoft",
                "appdata\\roaming\\microsoft",
                "appdata\\local\\packages",
            ] {
                if norm == format!("{up_norm}\\{protected_sub}") {
                    return true;
                }
            }
            for secret_dir in [".ssh", ".gnupg"] {
                let sub = format!("{up_norm}\\{secret_dir}");
                if norm == sub || norm.starts_with(&format!("{sub}\\")) {
                    return true;
                }
            }
        }
    }

    // Protect OneDrive-redirected personal root directories
    for od_env in ["OneDrive", "OneDriveConsumer", "OneDriveCommercial"] {
        if let Ok(od) = std::env::var(od_env) {
            let od_norm = od
                .trim()
                .replace('/', "\\")
                .trim_end_matches('\\')
                .to_lowercase();
            if !od_norm.is_empty() {
                if norm == od_norm {
                    return true;
                }
                for sub in ["desktop", "documents", "pictures", "videos", "music"] {
                    if norm == format!("{od_norm}\\{sub}") {
                        return true;
                    }
                }
            }
        }
    }

    false
}

#[derive(Debug, Default, Clone)]
pub struct GitSafetyCheck {
    pub is_git_repo: bool,
    pub has_index_lock: bool,
    pub has_active_rebase_or_merge: bool,
    pub is_dirty: bool,
    pub has_stash: bool,
}

/// Inspects a directory or Git worktree for active operations, uncommitted changes, or stashes.
pub fn inspect_git_safety(dir: &Path) -> GitSafetyCheck {
    let mut info = GitSafetyCheck::default();
    let dot_git = dir.join(".git");
    if !dot_git.exists() {
        return info;
    }
    info.is_git_repo = true;

    let git_meta_dir = if dot_git.is_dir() {
        dot_git.clone()
    } else if let Ok(content) = std::fs::read_to_string(&dot_git) {
        content
            .lines()
            .find_map(|l| l.trim().strip_prefix("gitdir:"))
            .map(|p| {
                let pb = std::path::PathBuf::from(p.trim());
                if pb.is_absolute() {
                    pb
                } else {
                    dir.join(pb)
                }
            })
            .unwrap_or(dot_git)
    } else {
        dot_git
    };

    info.has_index_lock = git_meta_dir.join("index.lock").exists();
    info.has_active_rebase_or_merge = git_meta_dir.join("rebase-merge").exists()
        || git_meta_dir.join("rebase-apply").exists()
        || git_meta_dir.join("MERGE_HEAD").exists();

    if let Some(dir_str) = dir.to_str() {
        if let Ok(res) =
            run_silent_with_timeout("git", &["-C", dir_str, "status", "--porcelain"], 3000)
        {
            if res.success && !res.stdout.trim().is_empty() {
                info.is_dirty = true;
            }
        }
        if let Ok(res) =
            run_silent_with_timeout("git", &["-C", dir_str, "stash", "list"], 2500)
        {
            if res.success && !res.stdout.trim().is_empty() {
                info.has_stash = true;
            }
        }
    }

    info
}

#[derive(Debug, Clone)]
pub enum DeleteGateDecision {
    Allow,
    Block {
        reason_en: String,
        reason_fa: String,
        verdict: SafetyVerdict,
    },
}

/// Delete-Time Re-Verification Gate (TOCTOU Defense):
/// Re-checks EVERY safety invariant immediately before deleting or trashing a path.
/// - `allow_user_selected_file`: true for Large Files / Duplicates / Explorer user picks
///   (still blocks system roots, user top-level folders, symlinks/junctions, ignore list, open locks).
pub fn verify_before_delete(
    path: &Path,
    allow_user_selected_file: bool,
    respect_ignore_list: bool,
) -> DeleteGateDecision {
    let clean = strip_extended_path_prefix(path);

    if !clean.exists() {
        return DeleteGateDecision::Block {
            reason_en: "Item no longer exists on disk.".to_string(),
            reason_fa: "این مورد دیگر روی دیسک وجود ندارد.".to_string(),
            verdict: SafetyVerdict::CheckFirst {
                reason_en: "Missing path".to_string(),
                reason_fa: "مسیر یافت نشد".to_string(),
            },
        };
    }

    if is_system_protected_path(&clean) {
        return DeleteGateDecision::Block {
            reason_en: "Blocked: protected Windows system or user profile root directory."
                .to_string(),
            reason_fa: "مسدود شد: مسیر سیستمی یا پوشه اصلی پروفایل کاربر محافظت‌شده است.".to_string(),
            verdict: SafetyVerdict::Protected {
                reason_en: "Protected system path".to_string(),
                reason_fa: "مسیر سیستمی محافظت‌شده".to_string(),
            },
        };
    }

    if !allow_user_selected_file && !is_safe_cleanup_path(&clean) {
        return DeleteGateDecision::Block {
            reason_en: "Blocked by automatic cleanup path guardrail.".to_string(),
            reason_fa: "توسط لایه محافظتی پاکسازی خودکار مسدود شد.".to_string(),
            verdict: SafetyVerdict::Protected {
                reason_en: "Outside allowed automated cleanup scope".to_string(),
                reason_fa: "خارج از محدوده مجاز پاکسازی خودکار".to_string(),
            },
        };
    }

    if has_reparse_point_in_ancestry(&clean) {
        return DeleteGateDecision::Block {
            reason_en: "Blocked: path or an ancestor folder is a symlink / NTFS junction."
                .to_string(),
            reason_fa: "مسدود شد: این مسیر یا یکی از پوشه‌های والد آن Symlink یا Junction است."
                .to_string(),
            verdict: SafetyVerdict::Protected {
                reason_en: "Symlink/junction in ancestry".to_string(),
                reason_fa: "وجود Symlink/Junction در مسیر".to_string(),
            },
        };
    }

    if respect_ignore_list {
        let p_str = clean.to_string_lossy().to_string();
        let rules = load_ignore_rules();
        if rules
            .iter()
            .any(|r| r.kind == IgnoreTargetKind::Path && path_matches_rule(&p_str, &r.pattern))
        {
            return DeleteGateDecision::Block {
                reason_en: "Skipped: path is protected by your Ignore List.".to_string(),
                reason_fa: "رد شد: این مسیر در فهرست نادیده‌گیری (Ignore List) شما قرار دارد."
                    .to_string(),
                verdict: SafetyVerdict::Protected {
                    reason_en: "In Ignore List".to_string(),
                    reason_fa: "در فهرست نادیده‌گیری".to_string(),
                },
            };
        }
    }

    // Check open file locks via Restart Manager + Process Tree owner attribution
    if clean.is_file() {
        let locks = query_locking_processes_rm(&clean);
        if !locks.is_empty() {
            let tree = snapshot_process_tree();
            let first_pid = locks[0].1;
            let owner = resolve_owner_app_name(first_pid, &tree)
                .unwrap_or_else(|| locks[0].0.clone());
            let pids: Vec<u32> = locks.iter().map(|(_, p)| *p).collect();
            let proc_names: Vec<String> = locks
                .iter()
                .filter_map(|(_, pid)| tree.get(pid).map(|n| n.exe_name.clone()))
                .collect();
            return DeleteGateDecision::Block {
                reason_en: format!("In use by {owner}. Quit the app first."),
                reason_fa: format!("در حال استفاده توسط {owner}. ابتدا برنامه را ببندید."),
                verdict: SafetyVerdict::QuitFirst {
                    app_name: owner,
                    process_names: proc_names,
                    pids,
                },
            };
        }
    }

    DeleteGateDecision::Allow
}

/// Evaluates an arbitrary path (e.g., dragged and dropped from Explorer) and assigns an honest
/// Shape-First `SafetyVerdict` without mutating anything.
pub fn evaluate_path_verdict(path: &Path) -> SafetyVerdict {
    if is_system_protected_path(path) {
        return SafetyVerdict::Protected {
            reason_en: "Protected Windows or user profile root directory.".to_string(),
            reason_fa: "پوشه حیاتی ویندوز یا ریشه پروفایل کاربر محافظت‌شده است.".to_string(),
        };
    }
    if has_reparse_point_in_ancestry(path) {
        return SafetyVerdict::Protected {
            reason_en: "Symlink or NTFS junction — skipped for safety.".to_string(),
            reason_fa: "پیوند نمادین (Symlink/Junction) برای ایمنی قابل پاکسازی نیست.".to_string(),
        };
    }
    if path.is_file() {
        let locks = query_locking_processes_rm(path);
        if !locks.is_empty() {
            let tree = snapshot_process_tree();
            let owner = resolve_owner_app_name(locks[0].1, &tree)
                .unwrap_or_else(|| locks[0].0.clone());
            return SafetyVerdict::QuitFirst {
                app_name: owner,
                process_names: locks
                    .iter()
                    .filter_map(|(_, pid)| tree.get(pid).map(|n| n.exe_name.clone()))
                    .collect(),
                pids: locks.iter().map(|(_, pid)| *pid).collect(),
            };
        }
    }
    let low = path.to_string_lossy().to_lowercase();
    if low.contains("\\temp\\")
        || low.contains("\\cache")
        || low.contains("\\gpucache")
        || low.ends_with("\\node_modules")
        || low.ends_with("\\target")
        || low.ends_with("\\.next")
    {
        return SafetyVerdict::Safe;
    }
    SafetyVerdict::CheckFirst {
        reason_en: "User-selected item — will move to Windows Recycle Bin so you can put it back."
            .to_string(),
        reason_fa: "مورد انتخابی کاربر — به سطل بازیافت منتقل می‌شود تا قابل بازگردانی باشد."
            .to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::{self, OpenOptions};
    use std::io::Write;
    use std::os::windows::fs::OpenOptionsExt;
    use std::path::PathBuf;
    use uuid::Uuid;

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

    #[test]
    fn test_system_protected_paths_always_blocked() {
        assert!(is_system_protected_path(Path::new(r"C:\")));
        assert!(is_system_protected_path(Path::new(r"C:\Windows")));
        assert!(is_system_protected_path(Path::new(r"C:\Windows\System32")));
        assert!(is_system_protected_path(Path::new(r"C:\Windows\WinSxS")));
        assert!(is_system_protected_path(Path::new(r"C:\Windows\Installer")));
        assert!(is_system_protected_path(Path::new(r"C:\Windows\explorer.exe")));
        assert!(is_system_protected_path(Path::new(r"C:\Windows\Boot\BCD")));
        assert!(is_system_protected_path(Path::new(r"C:\Windows\servicing\Packages")));
        assert!(is_system_protected_path(Path::new(r"C:\Windows\Fonts\arial.ttf")));
        assert!(is_system_protected_path(Path::new(r"C:\Windows\SystemApps\Shell")));
        assert!(is_system_protected_path(Path::new(r"C:\ProgramData\USOShared")));
        assert!(is_system_protected_path(Path::new(r"C:\ProgramData\USOPrivate\UpdateStore")));
        assert!(is_system_protected_path(Path::new(r"C:\ProgramData\Microsoft")));
        // Subfolders like WER remain cleanable when not protected
        assert!(!is_system_protected_path(Path::new(r"C:\ProgramData\Microsoft\Windows\WER")));
        assert!(is_system_protected_path(Path::new(r"C:\hiberfil.sys")));
        assert!(is_system_protected_path(Path::new(r"C:\Temp\..\Windows")));
        if let Ok(up) = std::env::var("USERPROFILE") {
            assert!(is_system_protected_path(Path::new(&up)));
            assert!(is_system_protected_path(&PathBuf::from(&up).join("Documents")));
            assert!(is_system_protected_path(&PathBuf::from(&up).join(r"AppData\Local\Microsoft")));
            assert!(is_system_protected_path(&PathBuf::from(&up).join(r"AppData\Roaming\Microsoft")));
            assert!(is_system_protected_path(&PathBuf::from(&up).join(r".ssh\id_ed25519")));
            // An individual file inside Documents is allowed ONLY when allow_user_selected_file=true
            assert!(!is_system_protected_path(
                &PathBuf::from(&up).join("Documents\\old_movie.mp4")
            ));
            // Browser cache inside AppData\Local\Microsoft\Edge remains cleanable
            assert!(!is_system_protected_path(
                &PathBuf::from(&up).join(r"AppData\Local\Microsoft\Edge\User Data\Default\Cache")
            ));
        }
    }

    #[test]
    fn test_delete_gate_blocks_locked_file_with_quit_first() {
        let tmp = TestTempDir::new("winmedic_gate_lock");
        let fpath = tmp.0.join("busy.dat");
        let mut f = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .share_mode(0)
            .open(&fpath)
            .unwrap();
        f.write_all(b"busy").unwrap();

        match verify_before_delete(&fpath, true, false) {
            DeleteGateDecision::Block { verdict, .. } => {
                assert!(matches!(verdict, SafetyVerdict::QuitFirst { .. }));
            }
            DeleteGateDecision::Allow => panic!("Locked file must be blocked by TOCTOU gate"),
        }
        drop(f);

        assert!(matches!(
            verify_before_delete(&fpath, true, false),
            DeleteGateDecision::Allow
        ));
    }

    #[test]
    fn test_git_safety_detects_lock_and_rebase() {
        let tmp = TestTempDir::new("winmedic_git_gate");
        let git_dir = tmp.0.join(".git");
        fs::create_dir_all(git_dir.join("rebase-merge")).unwrap();
        fs::write(git_dir.join("index.lock"), b"").unwrap();

        let info = inspect_git_safety(&tmp.0);
        assert!(info.is_git_repo);
        assert!(info.has_index_lock);
        assert!(info.has_active_rebase_or_merge);
    }
}
