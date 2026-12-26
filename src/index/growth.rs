use crate::index::store::{default_index_db_path, normalize_drive_root, open_index_db};
use crate::utils::fs_utils::app_data_dir;
use chrono::{Duration, Utc};
use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

static INITIALIZED_GROWTH_DBS: OnceLock<Mutex<HashSet<PathBuf>>> = OnceLock::new();

const MIN_TRACKED_DIR_BYTES: i64 = 20 * 1024 * 1024; // 20 MB threshold (Ballast design)

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GrowthEntry {
    pub path: String,
    pub name: String,
    pub current_bytes: u64,
    pub previous_bytes: u64,
    pub delta_bytes: u64,
    pub window_days: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GrowthReport {
    pub drive_root: String,
    pub window_days: u32,
    pub baseline_date: Option<String>,
    pub latest_date: Option<String>,
    pub total_delta_bytes: u64,
    pub items: Vec<GrowthEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DiskSnapshotInfo {
    pub snap_id: String,
    pub drive_root: String,
    pub created_at: String,
    pub label: String,
    pub total_indexed_bytes: u64,
    pub folder_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SnapshotDiffEntry {
    pub path: String,
    pub name: String,
    pub before_bytes: u64,
    pub after_bytes: u64,
    pub delta_bytes: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SnapshotDiffReport {
    pub drive_root: String,
    pub before_snap_id: String,
    pub after_snap_id: String,
    pub before_label: String,
    pub after_label: String,
    pub total_grew_bytes: u64,
    pub total_shrank_bytes: u64,
    pub net_delta_bytes: i64,
    pub grew_items: Vec<SnapshotDiffEntry>,
    pub shrank_items: Vec<SnapshotDiffEntry>,
}

pub fn default_growth_db_path() -> PathBuf {
    app_data_dir().join("growth.sqlite")
}

pub fn open_growth_db(db_path: &Path) -> Result<Connection, String> {
    if let Some(parent) = db_path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let conn =
        Connection::open(db_path).map_err(|e| format!("Failed opening growth.sqlite: {e}"))?;
    let _ = conn.busy_timeout(std::time::Duration::from_secs(5));

    let cache = INITIALIZED_GROWTH_DBS.get_or_init(|| Mutex::new(HashSet::new()));
    let key = db_path.to_path_buf();
    let already_init = cache.lock().map(|s| s.contains(&key)).unwrap_or(false) && db_path.exists();

    if !already_init {
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             CREATE TABLE IF NOT EXISTS snapshots (
                 snap_date TEXT NOT NULL,
                 drive_root TEXT NOT NULL,
                 path TEXT NOT NULL,
                 name TEXT NOT NULL,
                 size_bytes INTEGER NOT NULL,
                 PRIMARY KEY (snap_date, drive_root, path)
             );
             CREATE TABLE IF NOT EXISTS snapshot_meta (
                 snap_id TEXT NOT NULL,
                 drive_root TEXT NOT NULL,
                 created_at TEXT NOT NULL,
                 label TEXT NOT NULL,
                 total_indexed_bytes INTEGER NOT NULL,
                 folder_count INTEGER NOT NULL,
                 PRIMARY KEY (snap_id, drive_root)
             );
             CREATE INDEX IF NOT EXISTS idx_growth_drive_date ON snapshots(drive_root, snap_date);",
        )
        .map_err(|e| format!("Failed creating growth schema: {e}"))?;
        if let Ok(mut s) = cache.lock() {
            s.insert(key);
        }
    }
    Ok(conn)
}

/// Copies all indexed folders >= 20 MB into today's daily snapshot in `growth.sqlite`.
pub fn record_snapshot_from_index(drive_root: &str, volume_id: &str) -> Result<usize, String> {
    let idx_conn = open_index_db(&default_index_db_path())?;
    let mut stmt = idx_conn
        .prepare(
            "SELECT path, name, size_bytes FROM entries
             WHERE volume_id = ?1 AND is_dir = 1 AND size_bytes >= ?2",
        )
        .map_err(|e| format!("Failed reading indexed dirs for growth: {e}"))?;
    let dirs: Vec<(String, String, u64)> = stmt
        .query_map(params![volume_id, MIN_TRACKED_DIR_BYTES], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, i64>(2)?.max(0) as u64,
            ))
        })
        .map_err(|e| format!("Growth query failed: {e}"))?
        .flatten()
        .collect();

    let today = Utc::now().format("%Y-%m-%d").to_string();
    record_snapshot_rows(&default_growth_db_path(), drive_root, &today, &dirs)
}

pub fn record_snapshot_rows(
    growth_db: &Path,
    drive_root: &str,
    snap_date: &str,
    dirs: &[(String, String, u64)],
) -> Result<usize, String> {
    let norm = normalize_drive_root(drive_root);
    let mut conn = open_growth_db(growth_db)?;
    let tx = conn
        .transaction()
        .map_err(|e| format!("Failed growth tx: {e}"))?;
    {
        let mut ins = tx
            .prepare(
                "INSERT OR REPLACE INTO snapshots (snap_date, drive_root, path, name, size_bytes)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
            )
            .map_err(|e| format!("Failed growth prepare: {e}"))?;
        for (path, name, size) in dirs {
            let _ = ins.execute(params![snap_date, norm, path, name, *size as i64]);
        }
    }
    tx.commit().map_err(|e| format!("Failed growth commit: {e}"))?;
    Ok(dirs.len())
}

/// Computes "What Grew" over `window_days` (1, 7, or 30) WITHOUT double-counting ancestors & children:
/// If both a parent folder and one of its descendants grew, the descendant's delta is deducted from
/// the parent so only the true leaf/net contributors appear in the report.
pub fn compute_growth_report(drive_root: &str, window_days: u32) -> Result<GrowthReport, String> {
    compute_growth_report_in(&default_growth_db_path(), drive_root, window_days)
}

pub fn compute_growth_report_in(
    growth_db: &Path,
    drive_root: &str,
    window_days: u32,
) -> Result<GrowthReport, String> {
    let norm = normalize_drive_root(drive_root);
    let conn = open_growth_db(growth_db)?;

    let mut date_stmt = conn
        .prepare(
            "SELECT DISTINCT snap_date FROM snapshots WHERE lower(drive_root) = lower(?1) ORDER BY snap_date DESC",
        )
        .map_err(|e| format!("Failed listing snapshot dates: {e}"))?;
    let dates: Vec<String> = date_stmt
        .query_map(params![norm], |r| r.get(0))
        .map_err(|e| format!("Date query error: {e}"))?
        .flatten()
        .collect();

    if dates.len() < 2 {
        return Ok(GrowthReport {
            drive_root: norm,
            window_days,
            baseline_date: dates.last().cloned(),
            latest_date: dates.first().cloned(),
            total_delta_bytes: 0,
            items: vec![],
        });
    }

    let latest_date = dates[0].clone();
    let target_cutoff = (Utc::now() - Duration::days(window_days as i64))
        .format("%Y-%m-%d")
        .to_string();
    // Pick the closest snapshot <= target_cutoff, or oldest available snapshot if history is newer
    let baseline_date = dates
        .iter()
        .skip(1)
        .find(|d| d.as_str() <= target_cutoff.as_str())
        .cloned()
        .or_else(|| dates.last().cloned())
        .unwrap_or_else(|| latest_date.clone());

    let load_map = |date: &str| -> HashMap<String, (String, String, u64)> {
        let mut map = HashMap::new();
        if let Ok(mut s) = conn.prepare(
            "SELECT path, name, size_bytes FROM snapshots WHERE lower(drive_root) = lower(?1) AND snap_date = ?2",
        ) {
            if let Ok(rows) = s.query_map(params![norm, date], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, i64>(2)?.max(0) as u64,
                ))
            }) {
                for (p, n, sz) in rows.flatten() {
                    let key = p.replace('/', "\\").trim_end_matches('\\').to_lowercase();
                    map.insert(key, (p, n, sz));
                }
            }
        }
        map
    };

    let latest = load_map(&latest_date);
    let base = load_map(&baseline_date);

    // Compute raw positive deltas (case-insensitive Windows path keys)
    let mut raw_deltas: Vec<(String, String, u64, u64, u64)> = Vec::new();
    for (key, (path, name, cur_sz)) in &latest {
        let prev_sz = base.get(key).map(|(_, _, s)| *s).unwrap_or(0);
        if *cur_sz > prev_sz {
            raw_deltas.push((path.clone(), name.clone(), *cur_sz, prev_sz, *cur_sz - prev_sz));
        }
    }

    // Sort deepest paths first so we can attribute child growth cleanly and prevent parent double-counting
    raw_deltas.sort_by_key(|a| std::cmp::Reverse(a.0.matches('\\').count()));

    let mut kept: Vec<GrowthEntry> = Vec::new();
    let mut attributed_child_deltas: HashMap<String, u64> = HashMap::new();

    for (path, name, cur_sz, prev_sz, raw_delta) in raw_deltas {
        let low = path.replace('/', "\\").trim_end_matches('\\').to_lowercase();
        let child_sum = attributed_child_deltas.get(&low).copied().unwrap_or(0);
        let net_delta = raw_delta.saturating_sub(child_sum);

        // Propagate THIS folder's raw_delta to its direct parent (so parent deducts child growth once)
        if let Some(parent) = Path::new(&path).parent() {
            let parent_low = parent
                .to_string_lossy()
                .replace('/', "\\")
                .trim_end_matches('\\')
                .to_lowercase();
            let e = attributed_child_deltas.entry(parent_low).or_insert(0);
            *e = e.saturating_add(raw_delta);
        }

        // Only emit folders with meaningful net growth >= 5 MB
        if net_delta >= 5 * 1024 * 1024 {
            kept.push(GrowthEntry {
                path,
                name,
                current_bytes: cur_sz,
                previous_bytes: prev_sz,
                delta_bytes: net_delta,
                window_days,
            });
        }
    }

    kept.sort_by_key(|a| std::cmp::Reverse(a.delta_bytes));
    kept.truncate(40);
    let total_delta_bytes: u64 = kept.iter().map(|i| i.delta_bytes).sum();

    Ok(GrowthReport {
        drive_root: norm,
        window_days,
        baseline_date: Some(baseline_date),
        latest_date: Some(latest_date),
        total_delta_bytes,
        items: kept,
    })
}

/// Takes a named manual snapshot of all indexed folders >= 20 MB in `growth.sqlite`.
pub fn take_manual_snapshot_from_index(
    drive_root: &str,
    label: Option<&str>,
) -> Result<DiskSnapshotInfo, String> {
    let norm = normalize_drive_root(drive_root);
    let idx_conn = open_index_db(&default_index_db_path())?;
    let volume_id: String = idx_conn
        .query_row(
            "SELECT volume_id FROM volumes WHERE lower(root_path) = lower(?1) LIMIT 1",
            params![norm],
            |r| r.get(0),
        )
        .map_err(|_| format!("Drive {norm} is not indexed yet. Build the disk index first."))?;
    let mut stmt = idx_conn
        .prepare(
            "SELECT path, name, size_bytes FROM entries
             WHERE volume_id = ?1 AND is_dir = 1 AND size_bytes >= ?2",
        )
        .map_err(|e| format!("Failed reading indexed dirs: {e}"))?;
    let dirs: Vec<(String, String, u64)> = stmt
        .query_map(params![volume_id, MIN_TRACKED_DIR_BYTES], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, i64>(2)?.max(0) as u64,
            ))
        })
        .map_err(|e| format!("Snapshot index query failed: {e}"))?
        .flatten()
        .collect();

    let now = Utc::now();
    let snap_id = format!("snap_{}", now.format("%Y%m%d_%H%M%S"));
    let clean_label = label
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .unwrap_or_else(|| format!("Snapshot {}", now.format("%Y-%m-%d %H:%M")));
    save_manual_snapshot_rows_in(
        &default_growth_db_path(),
        &norm,
        &snap_id,
        &clean_label,
        &now.to_rfc3339(),
        &dirs,
    )
}

pub fn save_manual_snapshot_rows_in(
    growth_db: &Path,
    drive_root: &str,
    snap_id: &str,
    label: &str,
    created_at: &str,
    dirs: &[(String, String, u64)],
) -> Result<DiskSnapshotInfo, String> {
    let norm = normalize_drive_root(drive_root);
    let mut conn = open_growth_db(growth_db)?;
    let total_bytes: u64 = dirs
        .iter()
        .filter(|(p, _, _)| p.matches('\\').count() <= 2)
        .map(|(_, _, s)| *s)
        .sum();
    let tx = conn
        .transaction()
        .map_err(|e| format!("Failed snapshot tx: {e}"))?;
    {
        let mut ins = tx
            .prepare(
                "INSERT OR REPLACE INTO snapshots (snap_date, drive_root, path, name, size_bytes)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
            )
            .map_err(|e| format!("Failed snapshot prepare: {e}"))?;
        for (path, name, size) in dirs {
            let _ = ins.execute(params![snap_id, norm, path, name, *size as i64]);
        }
        tx.execute(
            "INSERT OR REPLACE INTO snapshot_meta (snap_id, drive_root, created_at, label, total_indexed_bytes, folder_count)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![snap_id, norm, created_at, label, total_bytes as i64, dirs.len() as i64],
        )
        .map_err(|e| format!("Failed snapshot meta insert: {e}"))?;
    }
    tx.commit().map_err(|e| format!("Failed snapshot commit: {e}"))?;
    Ok(DiskSnapshotInfo {
        snap_id: snap_id.to_string(),
        drive_root: norm,
        created_at: created_at.to_string(),
        label: label.to_string(),
        total_indexed_bytes: total_bytes,
        folder_count: dirs.len(),
    })
}

pub fn list_disk_snapshots(drive_root: &str) -> Result<Vec<DiskSnapshotInfo>, String> {
    list_disk_snapshots_in(&default_growth_db_path(), drive_root)
}

pub fn list_disk_snapshots_in(
    growth_db: &Path,
    drive_root: &str,
) -> Result<Vec<DiskSnapshotInfo>, String> {
    let norm = normalize_drive_root(drive_root);
    let conn = open_growth_db(growth_db)?;
    let mut out = Vec::new();
    let mut seen = HashSet::new();

    if let Ok(mut stmt) = conn.prepare(
        "SELECT snap_id, created_at, label, total_indexed_bytes, folder_count
         FROM snapshot_meta WHERE lower(drive_root) = lower(?1) ORDER BY created_at DESC",
    ) {
        if let Ok(rows) = stmt.query_map(params![norm], |r| {
            Ok(DiskSnapshotInfo {
                snap_id: r.get(0)?,
                drive_root: norm.clone(),
                created_at: r.get(1)?,
                label: r.get(2)?,
                total_indexed_bytes: r.get::<_, i64>(3)?.max(0) as u64,
                folder_count: r.get::<_, i64>(4)?.max(0) as usize,
            })
        }) {
            for info in rows.flatten() {
                seen.insert(info.snap_id.clone());
                out.push(info);
            }
        }
    }

    if let Ok(mut stmt) = conn.prepare(
        "SELECT snap_date, COUNT(*), COALESCE(SUM(size_bytes), 0)
         FROM snapshots WHERE lower(drive_root) = lower(?1)
         GROUP BY snap_date ORDER BY snap_date DESC",
    ) {
        if let Ok(rows) = stmt.query_map(params![norm], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, i64>(1)?.max(0) as usize,
                r.get::<_, i64>(2)?.max(0) as u64,
            ))
        }) {
            for (snap_date, count, sum_bytes) in rows.flatten() {
                if seen.insert(snap_date.clone()) {
                    out.push(DiskSnapshotInfo {
                        snap_id: snap_date.clone(),
                        drive_root: norm.clone(),
                        created_at: snap_date.clone(),
                        label: format!("Daily {snap_date}"),
                        total_indexed_bytes: sum_bytes,
                        folder_count: count,
                    });
                }
            }
        }
    }

    out.sort_by(|a, b| b.created_at.cmp(&a.created_at));
    Ok(out)
}

pub fn delete_disk_snapshot(drive_root: &str, snap_id: &str) -> Result<(), String> {
    delete_disk_snapshot_in(&default_growth_db_path(), drive_root, snap_id)
}

pub fn delete_disk_snapshot_in(
    growth_db: &Path,
    drive_root: &str,
    snap_id: &str,
) -> Result<(), String> {
    let norm = normalize_drive_root(drive_root);
    let mut conn = open_growth_db(growth_db)?;
    let tx = conn
        .transaction()
        .map_err(|e| format!("Failed delete snapshot tx: {e}"))?;
    let _ = tx.execute(
        "DELETE FROM snapshots WHERE lower(drive_root) = lower(?1) AND snap_date = ?2",
        params![norm, snap_id],
    );
    let _ = tx.execute(
        "DELETE FROM snapshot_meta WHERE lower(drive_root) = lower(?1) AND snap_id = ?2",
        params![norm, snap_id],
    );
    tx.commit()
        .map_err(|e| format!("Failed delete snapshot commit: {e}"))?;
    Ok(())
}

pub fn compare_snapshots(
    drive_root: &str,
    before_snap_id: &str,
    after_snap_id: &str,
) -> Result<SnapshotDiffReport, String> {
    compare_snapshots_in(&default_growth_db_path(), drive_root, before_snap_id, after_snap_id)
}

pub fn compare_snapshots_in(
    growth_db: &Path,
    drive_root: &str,
    before_snap_id: &str,
    after_snap_id: &str,
) -> Result<SnapshotDiffReport, String> {
    let norm = normalize_drive_root(drive_root);
    let conn = open_growth_db(growth_db)?;

    let load_label = |sid: &str| -> String {
        conn.query_row(
            "SELECT label FROM snapshot_meta WHERE lower(drive_root) = lower(?1) AND snap_id = ?2 LIMIT 1",
            params![norm, sid],
            |r| r.get::<_, String>(0),
        )
        .unwrap_or_else(|_| sid.to_string())
    };

    let load_map = |sid: &str| -> HashMap<String, (String, String, u64)> {
        let mut map = HashMap::new();
        if let Ok(mut s) = conn.prepare(
            "SELECT path, name, size_bytes FROM snapshots WHERE lower(drive_root) = lower(?1) AND snap_date = ?2",
        ) {
            if let Ok(rows) = s.query_map(params![norm, sid], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, i64>(2)?.max(0) as u64,
                ))
            }) {
                for (p, n, sz) in rows.flatten() {
                    let key = p.replace('/', "\\").trim_end_matches('\\').to_lowercase();
                    map.insert(key, (p, n, sz));
                }
            }
        }
        map
    };

    let before_map = load_map(before_snap_id);
    let after_map = load_map(after_snap_id);

    let mut all_keys: HashSet<String> = HashSet::new();
    for k in before_map.keys() {
        all_keys.insert(k.clone());
    }
    for k in after_map.keys() {
        all_keys.insert(k.clone());
    }

    let mut grew_raw: Vec<(String, String, u64, u64, u64)> = Vec::new();
    let mut shrank_raw: Vec<(String, String, u64, u64, u64)> = Vec::new();
    for key in all_keys {
        let (path, name, after_sz) = after_map
            .get(&key)
            .cloned()
            .unwrap_or_else(|| {
                let (bp, bn, _) = before_map.get(&key).cloned().unwrap();
                (bp, bn, 0)
            });
        let before_sz = before_map.get(&key).map(|(_, _, s)| *s).unwrap_or(0);
        if after_sz > before_sz {
            grew_raw.push((path, name, before_sz, after_sz, after_sz - before_sz));
        } else if before_sz > after_sz {
            shrank_raw.push((path, name, before_sz, after_sz, before_sz - after_sz));
        }
    }

    let attribute_leaves = |mut raw: Vec<(String, String, u64, u64, u64)>, positive: bool| -> Vec<SnapshotDiffEntry> {
        raw.sort_by_key(|a| std::cmp::Reverse(a.0.matches('\\').count()));
        let mut kept = Vec::new();
        let mut child_sum_by_parent: HashMap<String, u64> = HashMap::new();
        for (path, name, before_sz, after_sz, raw_delta) in raw {
            let low = path.replace('/', "\\").trim_end_matches('\\').to_lowercase();
            let child_sum = child_sum_by_parent.get(&low).copied().unwrap_or(0);
            let net = raw_delta.saturating_sub(child_sum);
            if let Some(parent) = Path::new(&path).parent() {
                let parent_low = parent
                    .to_string_lossy()
                    .replace('/', "\\")
                    .trim_end_matches('\\')
                    .to_lowercase();
                let e = child_sum_by_parent.entry(parent_low).or_insert(0);
                *e = e.saturating_add(raw_delta);
            }
            if net >= 5 * 1024 * 1024 {
                kept.push(SnapshotDiffEntry {
                    path,
                    name,
                    before_bytes: before_sz,
                    after_bytes: after_sz,
                    delta_bytes: if positive { net as i64 } else { -(net as i64) },
                });
            }
        }
        kept.sort_by_key(|a| std::cmp::Reverse(a.delta_bytes.unsigned_abs()));
        kept.truncate(40);
        kept
    };

    let grew_items = attribute_leaves(grew_raw, true);
    let shrank_items = attribute_leaves(shrank_raw, false);
    let total_grew_bytes: u64 = grew_items.iter().map(|i| i.delta_bytes.max(0) as u64).sum();
    let total_shrank_bytes: u64 = shrank_items
        .iter()
        .map(|i| i.delta_bytes.unsigned_abs())
        .sum();
    let net_delta_bytes = total_grew_bytes as i64 - total_shrank_bytes as i64;

    let before_label = load_label(before_snap_id);
    let after_label = load_label(after_snap_id);

    Ok(SnapshotDiffReport {
        drive_root: norm,
        before_snap_id: before_snap_id.to_string(),
        after_snap_id: after_snap_id.to_string(),
        before_label,
        after_label,
        total_grew_bytes,
        total_shrank_bytes,
        net_delta_bytes,
        grew_items,
        shrank_items,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    #[test]
    fn test_growth_delta_prevents_parent_child_double_counting() {
        let tmp = std::env::temp_dir().join(format!("winmedic_growth_{}.sqlite", Uuid::new_v4()));
        let day1 = vec![
            (r"C:\Code".to_string(), "Code".to_string(), 100_000_000),
            (
                r"C:\Code\app".to_string(),
                "app".to_string(),
                100_000_000,
            ),
        ];
        let day2 = vec![
            (r"C:\Code".to_string(), "Code".to_string(), 250_000_000),
            (
                r"C:\Code\app".to_string(),
                "app".to_string(),
                250_000_000,
            ),
        ];
        record_snapshot_rows(&tmp, r"C:\", "2026-12-20", &day1).unwrap();
        record_snapshot_rows(&tmp, r"C:\", "2026-12-26", &day2).unwrap();

        let report = compute_growth_report_in(&tmp, r"C:\", 7).unwrap();
        assert_eq!(report.items.len(), 1);
        assert_eq!(report.items[0].path, r"C:\Code\app");
        assert_eq!(report.items[0].delta_bytes, 150_000_000);
        assert_eq!(report.total_delta_bytes, 150_000_000);

        let _ = fs::remove_file(&tmp);
    }

    #[test]
    fn test_time_machine_snapshot_diff_grew_and_shrank_leaves() {
        let tmp = std::env::temp_dir().join(format!("winmedic_tm_{}.sqlite", Uuid::new_v4()));
        let snap1 = vec![
            (r"C:\Work".to_string(), "Work".to_string(), 500_000_000),
            (r"C:\Work\proj_a".to_string(), "proj_a".to_string(), 200_000_000),
            (r"C:\Work\proj_b".to_string(), "proj_b".to_string(), 300_000_000),
        ];
        let snap2 = vec![
            (r"C:\Work".to_string(), "Work".to_string(), 550_000_000),
            (r"C:\Work\proj_a".to_string(), "proj_a".to_string(), 350_000_000),
            (r"C:\Work\proj_b".to_string(), "proj_b".to_string(), 200_000_000),
        ];
        save_manual_snapshot_rows_in(&tmp, r"C:\", "s1", "Before", "2026-12-20T10:00:00Z", &snap1).unwrap();
        save_manual_snapshot_rows_in(&tmp, r"C:\", "s2", "After", "2026-12-26T10:00:00Z", &snap2).unwrap();

        let list = list_disk_snapshots_in(&tmp, r"C:\").unwrap();
        assert_eq!(list.len(), 2);

        let diff = compare_snapshots_in(&tmp, r"C:\", "s1", "s2").unwrap();
        assert_eq!(diff.grew_items.len(), 1);
        assert_eq!(diff.grew_items[0].path, r"C:\Work\proj_a");
        assert_eq!(diff.grew_items[0].delta_bytes, 150_000_000);
        assert_eq!(diff.shrank_items.len(), 1);
        assert_eq!(diff.shrank_items[0].path, r"C:\Work\proj_b");
        assert_eq!(diff.shrank_items[0].delta_bytes, -100_000_000);
        assert_eq!(diff.net_delta_bytes, 50_000_000);

        delete_disk_snapshot_in(&tmp, r"C:\", "s1").unwrap();
        assert_eq!(list_disk_snapshots_in(&tmp, r"C:\").unwrap().len(), 1);

        let _ = fs::remove_file(&tmp);
    }
}
