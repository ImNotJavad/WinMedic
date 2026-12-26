use crate::safety::verdict::{
    CleanupBatchRecord, OperationItemMessage, PutBackResult, YearlyRecapStats,
};
use crate::utils::fs_utils::{app_data_dir, strip_extended_path_prefix};
use chrono::{Datelike, Utc};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

fn ledger_path() -> PathBuf {
    app_data_dir().join("cleanup_ledger.json")
}

fn yearly_stats_path() -> PathBuf {
    app_data_dir().join("yearly_stats.json")
}

pub fn load_ledger() -> Vec<CleanupBatchRecord> {
    load_ledger_from(&ledger_path())
}

pub fn load_ledger_from(path: &Path) -> Vec<CleanupBatchRecord> {
    fs::read_to_string(path)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

fn atomic_write_json(path: &Path, json: &str) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("Failed creating ledger dir: {e}"))?;
    }
    let tmp = path.with_extension(format!("json.{}.tmp", uuid::Uuid::new_v4()));
    fs::write(&tmp, json).map_err(|e| format!("Failed writing temp file: {e}"))?;
    if fs::rename(&tmp, path).is_err() {
        fs::write(path, json).map_err(|e| format!("Failed writing target file: {e}"))?;
        let _ = fs::remove_file(&tmp);
    }
    Ok(())
}

pub fn save_ledger_to(path: &Path, batches: &[CleanupBatchRecord]) -> Result<(), String> {
    let json = serde_json::to_string_pretty(batches)
        .map_err(|e| format!("Failed serializing ledger: {e}"))?;
    atomic_write_json(path, &json)
}

pub fn append_ledger_batch(batch: CleanupBatchRecord) {
    let p = ledger_path();
    let mut all = load_ledger_from(&p);
    all.insert(0, batch);
    if all.len() > 100 {
        all.truncate(100);
    }
    let _ = save_ledger_to(&p, &all);
}

/// Records privacy-safe aggregate bytes freed for Year Recap (NEVER stores file or app names).
pub fn record_yearly_recap(category: &str, freed_bytes: u64, items_cleaned: usize) {
    record_yearly_recap_at(&yearly_stats_path(), category, freed_bytes, items_cleaned);
}

pub fn record_yearly_recap_at(
    path: &Path,
    category: &str,
    freed_bytes: u64,
    items_cleaned: usize,
) {
    if freed_bytes == 0 && items_cleaned == 0 {
        return;
    }
    let now = Utc::now();
    let year = now.year();
    let month_key = format!("{:02}", now.month());

    // Before rolling over to a new year on Jan 1, preserve the previous year's stats in an archive file.
    if let Ok(raw) = fs::read_to_string(path) {
        if let Ok(existing) = serde_json::from_str::<YearlyRecapStats>(&raw) {
            if existing.year != year && existing.total_cleanups > 0 {
                let archive_path = path.with_file_name(format!("yearly_stats_{}.json", existing.year));
                if !archive_path.exists() {
                    let _ = atomic_write_json(&archive_path, &raw);
                }
            }
        }
    }

    let mut stats = load_yearly_recap_from(path, year);
    stats.total_freed_bytes = stats.total_freed_bytes.saturating_add(freed_bytes);
    stats.total_cleanups += 1;
    stats.total_items_cleaned += items_cleaned;
    let cat_entry = stats.by_category.entry(category.to_string()).or_insert(0);
    *cat_entry = cat_entry.saturating_add(freed_bytes);
    let month_entry = stats.by_month.entry(month_key).or_insert(0);
    *month_entry = month_entry.saturating_add(freed_bytes);

    if let Ok(json) = serde_json::to_string_pretty(&stats) {
        let _ = atomic_write_json(path, &json);
    }
}

pub fn load_yearly_recap() -> YearlyRecapStats {
    load_yearly_recap_from(&yearly_stats_path(), Utc::now().year())
}

pub fn load_yearly_recap_from(path: &Path, year: i32) -> YearlyRecapStats {
    if let Ok(raw) = fs::read_to_string(path) {
        if let Ok(stats) = serde_json::from_str::<YearlyRecapStats>(&raw) {
            if stats.year == year {
                return stats;
            }
        }
    }
    YearlyRecapStats {
        year,
        total_freed_bytes: 0,
        total_cleanups: 0,
        total_items_cleaned: 0,
        by_category: HashMap::new(),
        by_month: HashMap::new(),
    }
}

/// Parses a Windows Vista/10/11 Recycle Bin `$I` metadata file to extract the original path
/// and Windows FILETIME deletion timestamp.
/// Format v2 (Win10/11): [0..8]=u64 version(2), [8..16]=i64 size, [16..24]=i64 filetime, [24..28]=u32 path_chars, [28..]=UTF-16LE path
/// Format v1 (Vista-8):  [0..8]=u64 version(1), [8..16]=i64 size, [16..24]=i64 filetime, [24..]=UTF-16LE NUL-terminated path
pub fn parse_recycle_bin_info_bytes(bytes: &[u8]) -> Option<(String, i64)> {
    if bytes.len() < 28 {
        return None;
    }
    let version = u64::from_le_bytes(bytes[0..8].try_into().ok()?);
    let deleted_ft = i64::from_le_bytes(bytes[16..24].try_into().ok()?);

    let utf16_slice = if version == 2 {
        let char_len = u32::from_le_bytes(bytes[24..28].try_into().ok()?) as usize;
        let byte_end = 28usize.saturating_add(char_len.saturating_mul(2)).min(bytes.len());
        &bytes[28..byte_end]
    } else if version == 1 {
        &bytes[24..]
    } else {
        return None;
    };

    let u16s: Vec<u16> = utf16_slice
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&c| u16::from_le_bytes(c))
        .take_while(|&c| c != 0)
        .collect();
    if u16s.is_empty() {
        return None;
    }
    let orig = String::from_utf16_lossy(&u16s).trim().to_string();
    if orig.is_empty() {
        None
    } else {
        Some((orig, deleted_ft))
    }
}

fn norm_ci(path: &str) -> String {
    strip_extended_path_prefix(Path::new(path))
        .to_string_lossy()
        .replace('/', "\\")
        .trim_end_matches('\\')
        .to_lowercase()
}

/// Finds the newest matching `($I_path, $R_path)` pair inside a Recycle Bin folder (or `$Recycle.Bin\<SID>` subdirectories)
/// for `original_path`.
pub fn find_recycle_bin_entry_in_root(
    recycle_root: &Path,
    original_path: &str,
) -> Option<(PathBuf, PathBuf)> {
    if !recycle_root.exists() {
        return None;
    }
    let target_norm = norm_ci(original_path);
    let mut candidate_dirs = vec![recycle_root.to_path_buf()];
    if let Ok(rd) = fs::read_dir(recycle_root) {
        for ent in rd.flatten() {
            let p = ent.path();
            if p.is_dir() {
                candidate_dirs.push(p);
            }
        }
    }

    let mut best: Option<(i64, PathBuf, PathBuf)> = None;
    for dir in candidate_dirs {
        let Ok(rd) = fs::read_dir(&dir) else {
            continue;
        };
        for ent in rd.flatten() {
            let fname = ent.file_name().to_string_lossy().to_string();
            if !(fname.starts_with("$I") || fname.starts_with("$i")) {
                continue;
            }
            let i_path = ent.path();
            let Ok(bytes) = fs::read(&i_path) else {
                continue;
            };
            let Some((orig, ft)) = parse_recycle_bin_info_bytes(&bytes) else {
                continue;
            };
            if norm_ci(&orig) != target_norm {
                continue;
            }
            let r_name = format!("$R{}", &fname[2..]);
            let r_path = dir.join(r_name);
            if fs::symlink_metadata(&r_path).is_err() {
                continue;
            }
            if best.as_ref().map(|(prev_ft, _, _)| ft > *prev_ft).unwrap_or(true) {
                best = Some((ft, i_path, r_path));
            }
        }
    }

    best.map(|(_, i, r)| (i, r))
}

fn drive_recycle_root_for(original_path: &str) -> Option<PathBuf> {
    let clean = strip_extended_path_prefix(Path::new(original_path));
    let clean_str = clean.to_string_lossy();
    let bytes = clean_str.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        let letter = (bytes[0] as char).to_ascii_uppercase();
        return Some(PathBuf::from(format!(r"{letter}:\$Recycle.Bin")));
    }
    None
}

/// Restores a previously trashed batch from the Recycle Bin (`Put Back`).
/// Safety invariant (Ballast): NEVER overwrites a newly created file or folder at `original_path`!
pub fn put_back_batch(batch_id: &str) -> Result<PutBackResult, String> {
    put_back_batch_with_paths(&ledger_path(), batch_id, None)
}

pub fn put_back_batch_with_paths(
    ledger_file: &Path,
    batch_id: &str,
    override_recycle_root: Option<&Path>,
) -> Result<PutBackResult, String> {
    let mut batches = load_ledger_from(ledger_file);
    let idx = batches
        .iter()
        .position(|b| b.batch_id == batch_id)
        .ok_or_else(|| format!("Cleanup batch '{batch_id}' not found in ledger."))?;

    let mut restored_count = 0usize;
    let mut skipped_conflict_count = 0usize;
    let mut failed_count = 0usize;
    let mut messages = Vec::new();

    for item in &mut batches[idx].items {
        if item.restored {
            continue;
        }
        let dest = PathBuf::from(&item.original_path);
        // SAFETY INVARIANT: Never overwrite a newly created item (or dangling symlink) at the original path!
        if fs::symlink_metadata(&dest).is_ok() {
            skipped_conflict_count += 1;
            messages.push(OperationItemMessage {
                path: item.original_path.clone(),
                ok: false,
                reason_en: "Skipped Put Back: a new file or folder already exists at the original location (never overwritten)."
                    .to_string(),
                reason_fa: "بازگردانی رد شد: یک فایل یا پوشه جدید در مسیر اصلی ساخته شده است (برای ایمنی رونویسی نمی‌شود)."
                    .to_string(),
            });
            continue;
        }

        let recycle_root = override_recycle_root
            .map(PathBuf::from)
            .or_else(|| drive_recycle_root_for(&item.original_path));

        let Some(root) = recycle_root else {
            failed_count += 1;
            messages.push(OperationItemMessage {
                path: item.original_path.clone(),
                ok: false,
                reason_en: "Could not locate drive Recycle Bin folder.".to_string(),
                reason_fa: "پوشه سطل بازیافت این درایو یافت نشد.".to_string(),
            });
            continue;
        };

        let Some((i_path, r_path)) = find_recycle_bin_entry_in_root(&root, &item.original_path)
        else {
            failed_count += 1;
            messages.push(OperationItemMessage {
                path: item.original_path.clone(),
                ok: false,
                reason_en: "Item is no longer in the Recycle Bin (it may have been emptied or restored already)."
                    .to_string(),
                reason_fa: "این مورد دیگر در سطل بازیافت نیست (ممکن است قبلاً خالی یا بازگردانی شده باشد)."
                    .to_string(),
            });
            continue;
        };

        if let Some(parent) = dest.parent() {
            let _ = fs::create_dir_all(parent);
        }

        match fs::rename(&r_path, &dest) {
            Ok(()) => {
                let _ = fs::remove_file(&i_path);
                item.restored = true;
                restored_count += 1;
                messages.push(OperationItemMessage {
                    path: item.original_path.clone(),
                    ok: true,
                    reason_en: "Restored to original location.".to_string(),
                    reason_fa: "با موفقیت به مسیر اصلی بازگردانده شد.".to_string(),
                });
            }
            Err(e) => {
                failed_count += 1;
                messages.push(OperationItemMessage {
                    path: item.original_path.clone(),
                    ok: false,
                    reason_en: format!("Restore failed: {e}"),
                    reason_fa: format!("خطا در بازگردانی: {e}"),
                });
            }
        }
    }

    batches[idx].restored_count = batches[idx].items.iter().filter(|i| i.restored).count();
    save_ledger_to(ledger_file, &batches)?;

    Ok(PutBackResult {
        batch_id: batch_id.to_string(),
        restored_count,
        skipped_conflict_count,
        failed_count,
        messages,
    })
}

/// Helper to build a synthetic Windows v2 `$I` buffer for unit tests.
#[cfg(test)]
fn build_v2_recycle_info(original_path: &str, size: i64, filetime: i64) -> Vec<u8> {
    let mut wide: Vec<u16> = original_path.encode_utf16().collect();
    wide.push(0);
    let mut buf = Vec::with_capacity(28 + wide.len() * 2);
    buf.extend_from_slice(&2u64.to_le_bytes());
    buf.extend_from_slice(&size.to_le_bytes());
    buf.extend_from_slice(&filetime.to_le_bytes());
    buf.extend_from_slice(&(wide.len() as u32).to_le_bytes());
    for u in wide {
        buf.extend_from_slice(&u.to_le_bytes());
    }
    buf
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::safety::verdict::TrashedItemRecord;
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
    fn test_put_back_restores_and_never_overwrites_conflict() {
        let tmp = TestTempDir::new("winmedic_ledger_putback");
        let recycle_sid = tmp.0.join("RecycleBin\\S-1-5-21-test");
        fs::create_dir_all(&recycle_sid).unwrap();

        let orig_restore = tmp.0.join("restored_target.txt");
        let orig_conflict = tmp.0.join("conflict_target.txt");
        // Create a NEW file at `orig_conflict` so Put Back MUST refuse to overwrite it
        fs::write(&orig_conflict, b"brand_new_user_content").unwrap();

        // Populate simulated $I / $R pairs in recycle_sid
        fs::write(
            recycle_sid.join("$IAAA111.txt"),
            build_v2_recycle_info(&orig_restore.to_string_lossy(), 12, 1000),
        )
        .unwrap();
        fs::write(recycle_sid.join("$RAAA111.txt"), b"old_content!").unwrap();

        fs::write(
            recycle_sid.join("$IBBB222.txt"),
            build_v2_recycle_info(&orig_conflict.to_string_lossy(), 12, 1000),
        )
        .unwrap();
        fs::write(recycle_sid.join("$RBBB222.txt"), b"stale_trash!").unwrap();

        let ledger_file = tmp.0.join("cleanup_ledger.json");
        let batch = CleanupBatchRecord {
            batch_id: "batch_1".to_string(),
            timestamp: Utc::now().to_rfc3339(),
            category: "caches".to_string(),
            total_bytes: 24,
            restored_count: 0,
            items: vec![
                TrashedItemRecord {
                    id: "1".to_string(),
                    original_path: orig_restore.to_string_lossy().to_string(),
                    label: "restored_target.txt".to_string(),
                    size_bytes: 12,
                    is_dir: false,
                    trashed_at: Utc::now().to_rfc3339(),
                    restored: false,
                },
                TrashedItemRecord {
                    id: "2".to_string(),
                    original_path: orig_conflict.to_string_lossy().to_string(),
                    label: "conflict_target.txt".to_string(),
                    size_bytes: 12,
                    is_dir: false,
                    trashed_at: Utc::now().to_rfc3339(),
                    restored: false,
                },
            ],
        };
        save_ledger_to(&ledger_file, &[batch]).unwrap();

        let res = put_back_batch_with_paths(
            &ledger_file,
            "batch_1",
            Some(&tmp.0.join("RecycleBin")),
        )
        .unwrap();

        assert_eq!(res.restored_count, 1);
        assert_eq!(res.skipped_conflict_count, 1);
        assert_eq!(res.failed_count, 0);
        assert_eq!(fs::read(&orig_restore).unwrap(), b"old_content!");
        assert_eq!(fs::read(&orig_conflict).unwrap(), b"brand_new_user_content");
        assert!(!recycle_sid.join("$IAAA111.txt").exists());
        assert!(recycle_sid.join("$IBBB222.txt").exists());
    }

    #[test]
    fn test_yearly_recap_aggregates_without_storing_filenames() {
        let tmp = TestTempDir::new("winmedic_recap");
        let stats_file = tmp.0.join("yearly_stats.json");
        record_yearly_recap_at(&stats_file, "dev_ai", 1_500_000_000, 3);
        record_yearly_recap_at(&stats_file, "caches", 500_000_000, 2);

        let stats = load_yearly_recap_from(&stats_file, Utc::now().year());
        assert_eq!(stats.total_freed_bytes, 2_000_000_000);
        assert_eq!(stats.total_cleanups, 2);
        assert_eq!(stats.total_items_cleaned, 5);
        assert_eq!(stats.by_category.get("dev_ai"), Some(&1_500_000_000));
    }

    #[test]
    fn test_yearly_recap_archives_prior_year_before_rollover() {
        let tmp = TestTempDir::new("winmedic_recap_rollover");
        let stats_file = tmp.0.join("yearly_stats.json");
        let prev_year = Utc::now().year() - 1;
        let old = YearlyRecapStats {
            year: prev_year,
            total_freed_bytes: 999_000,
            total_cleanups: 3,
            total_items_cleaned: 10,
            by_category: HashMap::new(),
            by_month: HashMap::new(),
        };
        fs::write(&stats_file, serde_json::to_string_pretty(&old).unwrap()).unwrap();

        record_yearly_recap_at(&stats_file, "caches", 123_000, 1);

        let archived = tmp.0.join(format!("yearly_stats_{prev_year}.json"));
        assert!(archived.exists(), "prior year stats must be archived");
        let archived_stats: YearlyRecapStats =
            serde_json::from_str(&fs::read_to_string(&archived).unwrap()).unwrap();
        assert_eq!(archived_stats.total_freed_bytes, 999_000);

        let cur = load_yearly_recap_from(&stats_file, Utc::now().year());
        assert_eq!(cur.total_freed_bytes, 123_000);
    }

    #[test]
    fn test_drive_recycle_root_handles_extended_path_prefix() {
        let root =
            drive_recycle_root_for(r"\\?\D:\Users\demo\file.txt").expect("must extract drive recycle root");
        assert_eq!(root, PathBuf::from(r"D:\$Recycle.Bin"));
    }
}
