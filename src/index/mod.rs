pub mod everything_else;
pub mod growth;
pub mod store;
pub mod system_data;

use crate::index::store::{normalize_drive_root, query_inaccessible_summary};
use crate::index::system_data::{inspect_hidden_system_data, SystemDataItem};
use crate::models::{IssueCategory, RiskLevel, ScanReport};
use crate::utils::fs_utils::get_drive_space;
use serde::{Deserialize, Serialize};
use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use windows::core::PCWSTR;
use windows::Win32::UI::Shell::{SHQueryRecycleBinW, SHQUERYRBINFO};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StorageSegment {
    pub key: String,
    pub label_en: String,
    pub label_fa: String,
    pub bytes: u64,
    pub percent: f32,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DiskOverviewBreakdown {
    pub drive_root: String,
    pub total_bytes: u64,
    pub free_bytes: u64,
    pub used_bytes: u64,
    pub trash_bytes: u64,
    pub safe_reclaimable_bytes: u64,
    pub total_reclaimable_bytes: u64,
    pub segments: Vec<StorageSegment>,
    pub system_data_items: Vec<SystemDataItem>,
    pub inaccessible_dirs_count: usize,
    pub inaccessible_dirs_sample: Vec<String>,
    pub is_indexed: bool,
    pub indexed_at: Option<String>,
}

fn query_drive_recycle_bin_bytes(drive_root: &str) -> u64 {
    let wide: Vec<u16> = OsStr::new(drive_root)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    unsafe {
        let mut info = SHQUERYRBINFO {
            cbSize: std::mem::size_of::<SHQUERYRBINFO>() as u32,
            i64Size: 0,
            i64NumItems: 0,
        };
        if SHQueryRecycleBinW(PCWSTR(wide.as_ptr()), &mut info).is_ok() {
            info.i64Size.max(0) as u64
        } else {
            0
        }
    }
}

/// Computes the unified, non-double-counted whole-disk storage breakdown matching OS totals
/// exactly (Purge + Ballast Overview Storage Bar invariant: sum(segments) == total_bytes).
pub fn compute_disk_overview_breakdown(
    drive_root: &str,
    cached_report: Option<&ScanReport>,
) -> DiskOverviewBreakdown {
    let norm = normalize_drive_root(drive_root);
    let (total_bytes, free_bytes) = get_drive_space(&norm);
    let used_bytes = total_bytes.saturating_sub(free_bytes);
    let trash_bytes = query_drive_recycle_bin_bytes(&norm).min(used_bytes);

    let sys_drive_root = normalize_drive_root(
        &std::env::var("SystemDrive").unwrap_or_else(|_| "C:".to_string()),
    );
    let is_sys_drive = norm.eq_ignore_ascii_case(&sys_drive_root);

    let mut caches_bytes = 0u64;
    let mut dev_bytes = 0u64;
    let mut leftovers_bytes = 0u64;
    let mut safe_reclaimable_bytes = 0u64;

    // Only apply the system-drive ScanReport breakdown when viewing the system drive
    // (never attribute C:\ temp/dev/leftovers onto secondary data drives like D:\ or E:\).
    if is_sys_drive {
        if let Some(rep) = cached_report {
            for iss in &rep.issues {
                if iss.status == "fixed" {
                    continue;
                }
                if iss.auto_fixable && iss.risk_level == RiskLevel::Safe {
                    safe_reclaimable_bytes =
                        safe_reclaimable_bytes.saturating_add(iss.reclaimable_bytes);
                }
                match iss.category {
                    IssueCategory::TempFiles => {
                        caches_bytes = caches_bytes.saturating_add(iss.reclaimable_bytes);
                    }
                    IssueCategory::DevCaches => {
                        dev_bytes = dev_bytes.saturating_add(iss.reclaimable_bytes);
                    }
                    IssueCategory::DeletedLeftovers => {
                        // Do not double count Recycle Bin inside leftovers
                        if iss.id != "deleted_recycle_bin" {
                            leftovers_bytes = leftovers_bytes.saturating_add(iss.reclaimable_bytes);
                        }
                    }
                    _ => {}
                }
            }
        }
    }

    let system_data_items = if is_sys_drive {
        inspect_hidden_system_data()
    } else {
        vec![]
    };
    let system_bytes: u64 = system_data_items
        .iter()
        .map(|s| s.size_bytes)
        .sum::<u64>()
        .min(used_bytes);

    // Pull indexed Apps & Large Files buckets if SQLite index exists
    let (inaccessible_dirs_count, inaccessible_dirs_sample, indexed_at) =
        query_inaccessible_summary(&norm);
    let is_indexed = indexed_at.is_some();

    let mut apps_bytes = 0u64;
    let mut large_files_bytes = 0u64;
    if is_indexed {
        if let Ok(conn) = store::open_index_db(&store::default_index_db_path()) {
            if let Ok(vid) = conn.query_row(
                "SELECT volume_id FROM volumes WHERE root_path = ?1 COLLATE NOCASE LIMIT 1",
                rusqlite::params![norm],
                |r| r.get::<_, String>(0),
            ) {
                apps_bytes = conn
                    .query_row(
                        "SELECT COALESCE(SUM(size_bytes), 0) FROM entries WHERE volume_id = ?1 AND is_dir = 1 AND parent_path = ?2 COLLATE NOCASE AND category_bucket = 'apps'",
                        rusqlite::params![vid, norm],
                        |r| r.get::<_, i64>(0),
                    )
                    .unwrap_or(0)
                    .max(0) as u64;
                // Exclude files already accounted for in apps/system/dev/caches to avoid double-counting.
                large_files_bytes = conn
                    .query_row(
                        "SELECT COALESCE(SUM(size_bytes), 0) FROM entries WHERE volume_id = ?1 AND is_dir = 0 AND size_bytes >= 104857600 AND category_bucket NOT IN ('apps', 'system', 'dev', 'caches')",
                        rusqlite::params![vid],
                        |r| r.get::<_, i64>(0),
                    )
                    .unwrap_or(0)
                    .max(0) as u64;
            }
        }
    }

    // Enforce exact non-overlapping budget so segments NEVER exceed `used_bytes`
    let mut remaining = used_bytes;
    let mut alloc = |desired: u64| -> u64 {
        let take = desired.min(remaining);
        remaining = remaining.saturating_sub(take);
        take
    };

    let s_trash = alloc(trash_bytes);
    let s_caches = alloc(caches_bytes);
    let s_dev = alloc(dev_bytes);
    let s_leftovers = alloc(leftovers_bytes);
    let s_apps = alloc(apps_bytes);
    let s_large = alloc(large_files_bytes);
    let s_system = alloc(system_bytes);
    let s_other = remaining; // Everything Else fills the exact remainder of `used_bytes`

    let denom = total_bytes.max(1) as f64;
    let mk = |key: &str, en: &str, fa: &str, bytes: u64| StorageSegment {
        key: key.to_string(),
        label_en: en.to_string(),
        label_fa: fa.to_string(),
        bytes,
        percent: ((bytes as f64 / denom) * 100.0) as f32,
    };

    let segments = vec![
        mk("apps", "Apps", "برنامه‌ها", s_apps),
        mk("caches", "App Caches & Temp", "کش و تمپ", s_caches),
        mk("dev", "Dev & AI", "توسعه و AI", s_dev),
        mk("large_files", "Large Files", "فایل‌های حجیم", s_large),
        mk("leftovers", "Leftovers", "باقی‌مانده‌ها", s_leftovers),
        mk("system", "System Data", "فضای سیستم", s_system),
        mk("other", "Everything Else", "سایر موارد", s_other),
        mk("trash", "Recycle Bin", "سطل بازیافت", s_trash),
        mk("free", "Available Free", "فضای آزاد", free_bytes),
    ];

    let total_reclaimable_bytes = s_caches
        .saturating_add(s_dev)
        .saturating_add(s_leftovers)
        .saturating_add(s_trash);

    DiskOverviewBreakdown {
        drive_root: norm,
        total_bytes,
        free_bytes,
        used_bytes,
        trash_bytes: s_trash,
        safe_reclaimable_bytes,
        total_reclaimable_bytes,
        segments,
        system_data_items,
        inaccessible_dirs_count,
        inaccessible_dirs_sample,
        is_indexed,
        indexed_at,
    }
}
