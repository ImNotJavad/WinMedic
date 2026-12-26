use crate::index::store::{default_index_db_path, normalize_drive_root, open_index_db};
use crate::utils::fs_utils::scan_directory_safe;
use rusqlite::params;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EverythingElseItem {
    pub name: String,
    pub path: String,
    pub size_bytes: u64,
    pub hint_en: String,
    pub hint_fa: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EverythingElseBucket {
    pub key: String, // "managed_in_apps" | "your_files" | "left_alone" | "managed_by_os"
    pub title_en: String,
    pub title_fa: String,
    pub description_en: String,
    pub description_fa: String,
    pub total_bytes: u64,
    pub items: Vec<EverythingElseItem>,
}

fn quick_dir_size(path: &Path) -> u64 {
    if !path.exists() {
        return 0;
    }
    scan_directory_safe(path, Some(3), 1).total_bytes
}

/// Builds Purge's 4-bucket read-only "Everything Else" space map:
/// 1. Managed in Apps (Steam, Epic, OneDrive, Docker, Adobe, VMware)
/// 2. Your Files (Documents, Pictures, Videos, Music, Downloads, Desktop)
/// 3. Best Left Alone (AppData configs, databases, installed binaries)
/// 4. Managed by Windows (Windows, WinSxS, Installer, pagefile/hiberfil)
pub fn build_everything_else_buckets(drive_root: &str) -> Vec<EverythingElseBucket> {
    let norm = normalize_drive_root(drive_root);
    let user = std::env::var("USERPROFILE").unwrap_or_default();
    let local = std::env::var("LOCALAPPDATA").unwrap_or_default();

    let mut managed_in_apps: Vec<EverythingElseItem> = Vec::new();
    let mut your_files: Vec<EverythingElseItem> = Vec::new();
    let mut left_alone: Vec<EverythingElseItem> = Vec::new();
    let mut managed_by_os: Vec<EverythingElseItem> = Vec::new();

    let sys_drive = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".to_string());
    let sys_root_norm = normalize_drive_root(&sys_drive);
    let win_dir = std::env::var("SystemRoot").unwrap_or_else(|_| format!("{sys_drive}\\Windows"));
    let prog_data =
        std::env::var("ProgramData").unwrap_or_else(|_| format!("{sys_drive}\\ProgramData"));

    // Open SQLite index ONCE and reuse the connection across all lookups (avoiding 20-30 opens).
    let index_conn = open_index_db(&default_index_db_path()).ok();
    let lookup_size = |p: &Path| -> u64 {
        let p_str = p.to_string_lossy().to_string();
        if let Some(ref conn) = index_conn {
            if let Ok(sz) = conn.query_row(
                "SELECT size_bytes FROM entries WHERE path = ?1 COLLATE NOCASE LIMIT 1",
                params![p_str],
                |r| r.get::<_, i64>(0),
            ) {
                if sz > 0 {
                    return sz as u64;
                }
            }
        }
        quick_dir_size(p)
    };

    if norm.eq_ignore_ascii_case(&sys_root_norm) {
        // Bucket 1: Managed in Apps
        let app_managed_candidates = [
            (
                PathBuf::from(format!("{sys_drive}\\Program Files (x86)\\Steam\\steamapps")),
                "Steam Game Library",
                "Manage installed games inside Steam → Storage.",
                "بازی‌های نصب‌شده را از بخش Storage درون Steam مدیریت کنید.",
            ),
            (
                PathBuf::from(format!("{sys_drive}\\Program Files\\Epic Games")),
                "Epic Games Library",
                "Manage installed games inside Epic Games Launcher.",
                "بازی‌ها را از Epic Games Launcher مدیریت کنید.",
            ),
            (
                PathBuf::from(&user).join("OneDrive"),
                "Microsoft OneDrive",
                "Use 'Free up space' (Files On-Demand) to keep files cloud-only.",
                "از قابلیت Free up space برای نگه‌داری ابری بدون مصرف فضای محلی استفاده کنید.",
            ),
            (
                PathBuf::from(&local).join(r"Docker\wsl"),
                "Docker Desktop Virtual Disk",
                "Compact or prune Docker images inside Dev & AI Tools.",
                "ایمیج‌ها و کش بیلد Docker را از تب Dev & AI پاکسازی کنید.",
            ),
            (
                PathBuf::from(&user).join("VirtualBox VMs"),
                "VirtualBox Virtual Machines",
                "Manage or archive VM disks inside Large Files.",
                "دیسک ماشین‌های مجازی را از تب Large Files بررسی کنید.",
            ),
        ];

        for (p, name, hint_en, hint_fa) in app_managed_candidates {
            if p.exists() {
                let sz = lookup_size(&p);
                if sz > 0 {
                    managed_in_apps.push(EverythingElseItem {
                        name: name.to_string(),
                        path: p.to_string_lossy().to_string(),
                        size_bytes: sz,
                        hint_en: hint_en.to_string(),
                        hint_fa: hint_fa.to_string(),
                    });
                }
            }
        }

        // Bucket 2: Your Files
        if !user.is_empty() {
            let up = PathBuf::from(&user);
            for (folder, en_h, fa_h) in [
                ("Videos", "Personal videos — inspect largest items in Large Files.", "ویدیوهای شخصی — بزرگ‌ترین موارد را در Large Files ببینید."),
                ("Downloads", "Downloaded files & installers.", "فایل‌های دانلودشده و نصاب‌ها."),
                ("Documents", "Personal documents and projects.", "اسناد و پوشه‌های شخصی."),
                ("Pictures", "Photos and screenshots.", "عکس‌ها و اسکرین‌شات‌ها."),
                ("Desktop", "Files saved on your Desktop.", "فایل‌های روی دسکتاپ."),
                ("Music", "Local music library.", "آرشیو موسیقی محلی."),
            ] {
                let p = up.join(folder);
                if p.exists() {
                    let sz = lookup_size(&p);
                    if sz > 0 {
                        your_files.push(EverythingElseItem {
                            name: folder.to_string(),
                            path: p.to_string_lossy().to_string(),
                            size_bytes: sz,
                            hint_en: en_h.to_string(),
                            hint_fa: fa_h.to_string(),
                        });
                    }
                }
            }
        }

        // Bucket 3: Best Left Alone
        for (p, name, en_h, fa_h) in [
            (
                PathBuf::from(format!("{sys_drive}\\Program Files")),
                "Program Files (64-bit Apps)",
                "Use App Uninstaller instead of deleting folders directly.",
                "به‌جای حذف دستی پوشه، از بخش App Uninstaller استفاده کنید.",
            ),
            (
                PathBuf::from(format!("{sys_drive}\\Program Files (x86)")),
                "Program Files (x86)",
                "Use App Uninstaller to cleanly remove 32-bit applications.",
                "برای حذف برنامه‌های ۳۲ بیتی از App Uninstaller استفاده کنید.",
            ),
            (
                PathBuf::from(&prog_data),
                "ProgramData (Shared App Data)",
                "Shared licenses, configs, and services data — best left alone.",
                "داده‌های مشترک، لایسنس‌ها و سرویس‌های برنامه‌ها — بهتر است دست نخورد.",
            ),
        ] {
            if p.exists() {
                let sz = lookup_size(&p);
                if sz > 0 {
                    left_alone.push(EverythingElseItem {
                        name: name.to_string(),
                        path: p.to_string_lossy().to_string(),
                        size_bytes: sz,
                        hint_en: en_h.to_string(),
                        hint_fa: fa_h.to_string(),
                    });
                }
            }
        }

        // Bucket 4: Managed by Windows
        for (p, name, en_h, fa_h) in [
            (
                PathBuf::from(&win_dir),
                "Windows Operating System",
                "Core OS files managed exclusively by Windows Update & DISM.",
                "فایل‌های هسته سیستم‌عامل تحت مدیریت انحصاری Windows Update و DISM.",
            ),
            (
                PathBuf::from(format!("{sys_drive}\\hiberfil.sys")),
                "hiberfil.sys",
                "Windows Fast Startup & Hibernation image.",
                "فایل تصویر Hibernation و Fast Startup ویندوز.",
            ),
            (
                PathBuf::from(format!("{sys_drive}\\pagefile.sys")),
                "pagefile.sys",
                "Windows virtual memory paging file.",
                "فایل حافظه مجازی ویندوز.",
            ),
        ] {
            if p.exists() {
                let sz = if p.is_file() {
                    std::fs::metadata(&p).map(|m| m.len()).unwrap_or(0)
                } else {
                    lookup_size(&p)
                };
                if sz > 0 {
                    managed_by_os.push(EverythingElseItem {
                        name: name.to_string(),
                        path: p.to_string_lossy().to_string(),
                        size_bytes: sz,
                        hint_en: en_h.to_string(),
                        hint_fa: fa_h.to_string(),
                    });
                }
            }
        }
    } else if let Ok(rd) = std::fs::read_dir(&norm) {
        // Non-C: drive: bucket top-level folders into Your Files vs Managed in Apps
        for ent in rd.flatten().take(30) {
            let p = ent.path();
            if !p.is_dir() {
                continue;
            }
            let name = ent.file_name().to_string_lossy().to_string();
            if name.starts_with('$') || name.eq_ignore_ascii_case("System Volume Information") {
                continue;
            }
            let sz = lookup_size(&p);
            if sz == 0 {
                continue;
            }
            let low = name.to_lowercase();
            let item = EverythingElseItem {
                name,
                path: p.to_string_lossy().to_string(),
                size_bytes: sz,
                hint_en: "Explore this folder in Disk Explorer or Large Files.".to_string(),
                hint_fa: "این پوشه را در Disk Explorer یا Large Files بررسی کنید.".to_string(),
            };
            if low.contains("steam") || low.contains("game") || low.contains("program") {
                managed_in_apps.push(item);
            } else {
                your_files.push(item);
            }
        }
    }

    managed_in_apps.sort_by_key(|a| std::cmp::Reverse(a.size_bytes));
    your_files.sort_by_key(|a| std::cmp::Reverse(a.size_bytes));
    left_alone.sort_by_key(|a| std::cmp::Reverse(a.size_bytes));
    managed_by_os.sort_by_key(|a| std::cmp::Reverse(a.size_bytes));

    vec![
        EverythingElseBucket {
            key: "managed_in_apps".to_string(),
            title_en: "Managed Inside Other Apps".to_string(),
            title_fa: "مدیریت‌شده در برنامه‌های دیگر".to_string(),
            description_en: "Game libraries, cloud drives, and virtual disks that are safest to manage from their own apps.".to_string(),
            description_fa: "کتابخانه بازی‌ها، فضای ابری و دیسک‌های مجازی که امن‌ترین راه مدیریت آن‌ها داخل خود برنامه است.".to_string(),
            total_bytes: managed_in_apps.iter().map(|i| i.size_bytes).sum(),
            items: managed_in_apps,
        },
        EverythingElseBucket {
            key: "your_files".to_string(),
            title_en: "Your Personal Files".to_string(),
            title_fa: "فایل‌های شخصی شما".to_string(),
            description_en: "Videos, photos, documents, and downloads. WinMedic never auto-cleans personal folders.".to_string(),
            description_fa: "ویدیوها، عکس‌ها، اسناد و دانلودها. WinMedic هرگز پوشه‌های شخصی را خودکار پاک نمی‌کند.".to_string(),
            total_bytes: your_files.iter().map(|i| i.size_bytes).sum(),
            items: your_files,
        },
        EverythingElseBucket {
            key: "left_alone".to_string(),
            title_en: "Installed Apps & Shared Data".to_string(),
            title_fa: "برنامه‌های نصب‌شده و داده‌های مشترک".to_string(),
            description_en: "Application binaries and ProgramData. Remove apps cleanly via the Apps tab.".to_string(),
            description_fa: "فایل‌های اجرایی و ProgramData. برای حذف برنامه‌ها از تب Apps استفاده کنید.".to_string(),
            total_bytes: left_alone.iter().map(|i| i.size_bytes).sum(),
            items: left_alone,
        },
        EverythingElseBucket {
            key: "managed_by_os".to_string(),
            title_en: "Managed by Windows".to_string(),
            title_fa: "تحت مدیریت سیستم‌عامل ویندوز".to_string(),
            description_en: "Core Windows OS components, hibernation, and paging files protected by design.".to_string(),
            description_fa: "فایل‌های هسته ویندوز، Hibernation و حافظه مجازی که برای پایداری سیستم محافظت می‌شوند.".to_string(),
            total_bytes: managed_by_os.iter().map(|i| i.size_bytes).sum(),
            items: managed_by_os,
        },
    ]
}
