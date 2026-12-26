use crate::models::{
    IgnoreRule, IgnoreTargetKind, ScanProfileEntry, SkippedItemRecord, SpaceLensEntry,
    SpaceLensReport,
};
use crate::utils::debug_log::DebugHub;
use crate::utils::fs_utils::{get_drive_space, is_reparse_point, strip_extended_path_prefix};
use crate::utils::ignore_list::{apply_ignore_rules_to_space_lens, load_ignore_rules};
use chrono::{DateTime, SecondsFormat, Utc};
use rayon::prelude::*;
use std::cmp::Reverse;
use std::collections::BinaryHeap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Instant, SystemTime};

const TOP_CANDIDATE_BUFFER: usize = 64;
const TOP_LIMIT: usize = 15;
const MAX_FOLDER_DEPTH: usize = 4;

#[derive(Clone, Eq, PartialEq)]
struct FileCandidate {
    size_bytes: u64,
    path: String,
    name: String,
    last_modified: Option<String>,
}

impl Ord for FileCandidate {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.size_bytes
            .cmp(&other.size_bytes)
            .then_with(|| self.path.cmp(&other.path))
    }
}

impl PartialOrd for FileCandidate {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

struct SubtreeAccum {
    scanned_files: u64,
    scanned_dirs: u64,
    skipped_entries: u64,
    folders: Vec<SpaceLensEntry>,
    top_files: BinaryHeap<Reverse<FileCandidate>>,
    verbose_debug: bool,
    total_drive_bytes: u64,
}

impl SubtreeAccum {
    fn new(verbose_debug: bool, total_drive_bytes: u64) -> Self {
        Self {
            scanned_files: 0,
            scanned_dirs: 0,
            skipped_entries: 0,
            folders: Vec::new(),
            top_files: BinaryHeap::with_capacity(TOP_CANDIDATE_BUFFER + 1),
            verbose_debug,
            total_drive_bytes,
        }
    }

    fn qualifies_for_top(&self, size_bytes: u64) -> bool {
        if self.top_files.len() < TOP_CANDIDATE_BUFFER {
            true
        } else if let Some(min_top) = self.top_files.peek() {
            size_bytes > min_top.0.size_bytes
        } else {
            true
        }
    }

    fn push_file(&mut self, cand: FileCandidate) {
        if self.top_files.len() < TOP_CANDIDATE_BUFFER {
            self.top_files.push(Reverse(cand));
        } else if let Some(min_top) = self.top_files.peek() {
            if cand.size_bytes > min_top.0.size_bytes {
                self.top_files.pop();
                self.top_files.push(Reverse(cand));
            }
        }
    }
}

fn system_time_to_iso(st: SystemTime) -> String {
    let dt: DateTime<Utc> = st.into();
    dt.to_rfc3339_opts(SecondsFormat::Secs, true)
}

fn pct_of_drive(size: u64, total: u64) -> f32 {
    if total == 0 {
        return 0.0;
    }
    ((size as f64 / total as f64) * 100.0) as f32
}

fn walk_dir_recursive(dir: &Path, depth: usize, acc: &mut SubtreeAccum) -> (u64, u64) {
    if is_reparse_point(dir) {
        acc.skipped_entries += 1;
        return (0, 0);
    }

    let rd = match fs::read_dir(dir) {
        Ok(r) => r,
        Err(e) => {
            acc.skipped_entries += 1;
            if acc.verbose_debug {
                DebugHub::global().record_skipped(SkippedItemRecord {
                    timestamp: Utc::now().to_rfc3339(),
                    operation: "space_lens_read_dir".to_string(),
                    path_or_key: dir.to_string_lossy().to_string(),
                    os_error_code: e.raw_os_error(),
                    os_error_message: e.to_string(),
                    locking_process: None,
                    locking_pid: None,
                    scheduled_for_reboot: false,
                });
            }
            return (0, 0);
        }
    };

    acc.scanned_dirs += 1;
    let mut dir_bytes = 0u64;
    let mut dir_items = 0u64;
    let mut max_child_dir_bytes = 0u64;

    for ent_res in rd {
        let Ok(ent) = ent_res else {
            acc.skipped_entries += 1;
            continue;
        };
        let p = ent.path();
        let Ok(ft) = ent.file_type() else {
            acc.skipped_entries += 1;
            continue;
        };
        // Skip symlinks/junctions immediately
        if ft.is_symlink() || (ft.is_dir() && is_reparse_point(&p)) {
            acc.skipped_entries += 1;
            continue;
        }

        if ft.is_dir() {
            let (sub_bytes, sub_items) = walk_dir_recursive(&p, depth + 1, acc);
            dir_bytes = dir_bytes.saturating_add(sub_bytes);
            dir_items = dir_items.saturating_add(sub_items).saturating_add(1);
            if sub_bytes > max_child_dir_bytes {
                max_child_dir_bytes = sub_bytes;
            }
        } else if ft.is_file() {
            match ent.metadata() {
                Ok(meta) => {
                    let sz = meta.len();
                    dir_bytes = dir_bytes.saturating_add(sz);
                    dir_items = dir_items.saturating_add(1);
                    acc.scanned_files += 1;

                    // Avoid allocating path strings / formatting ISO timestamps for files below min-heap threshold.
                    if acc.qualifies_for_top(sz) {
                        let mtime = meta.modified().ok().map(system_time_to_iso);
                        let clean_p = strip_extended_path_prefix(&p);
                        let name = clean_p
                            .file_name()
                            .map(|n| n.to_string_lossy().to_string())
                            .unwrap_or_else(|| clean_p.to_string_lossy().to_string());

                        acc.push_file(FileCandidate {
                            size_bytes: sz,
                            path: clean_p.to_string_lossy().to_string(),
                            name,
                            last_modified: mtime,
                        });
                    }
                }
                Err(e) => {
                    acc.skipped_entries += 1;
                    if acc.verbose_debug {
                        DebugHub::global().record_skipped(SkippedItemRecord {
                            timestamp: Utc::now().to_rfc3339(),
                            operation: "space_lens_metadata".to_string(),
                            path_or_key: p.to_string_lossy().to_string(),
                            os_error_code: e.raw_os_error(),
                            os_error_message: e.to_string(),
                            locking_process: None,
                            locking_pid: None,
                            scheduled_for_reboot: false,
                        });
                    }
                }
            }
        }
    }

    if (1..=MAX_FOLDER_DEPTH).contains(&depth) && dir_bytes > 0 {
        // Non-redundant pass-through filter: if a single immediate child accounts for > 98% of
        // this folder's size (and depth < MAX_FOLDER_DEPTH), skip duplicating the pass-through parent.
        let is_passthrough =
            depth < MAX_FOLDER_DEPTH && (max_child_dir_bytes as f64) > (dir_bytes as f64 * 0.98);
        if !is_passthrough {
            let clean_dir = strip_extended_path_prefix(dir);
            let name = clean_dir
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_else(|| clean_dir.to_string_lossy().to_string());
            let mtime = fs::metadata(dir)
                .ok()
                .and_then(|m| m.modified().ok())
                .map(system_time_to_iso);

            acc.folders.push(SpaceLensEntry {
                path: clean_dir.to_string_lossy().to_string(),
                name,
                size_bytes: dir_bytes,
                is_dir: true,
                item_count: Some(dir_items),
                last_modified: mtime,
                percent_of_drive: pct_of_drive(dir_bytes, acc.total_drive_bytes),
            });
        }
    }

    (dir_bytes, dir_items)
}

pub fn scan_space_lens(drive_root: Option<&str>) -> Result<SpaceLensReport, String> {
    let raw = drive_root.unwrap_or(r"C:\").trim();
    let normalized = if raw.is_empty() {
        r"C:\".to_string()
    } else if raw.len() == 2 && raw.ends_with(':') {
        format!(r"{raw}\")
    } else {
        raw.to_string()
    };

    let root_path = Path::new(&normalized);
    if !root_path.exists() || !root_path.is_dir() {
        return Err(format!("Drive root does not exist: {normalized}"));
    }

    let (total_bytes, free_bytes) = get_drive_space(&normalized);
    let rules = load_ignore_rules();
    scan_space_lens_root(root_path, total_bytes, free_bytes, &rules)
}

pub fn scan_space_lens_root(
    root: &Path,
    total_bytes: u64,
    free_bytes: u64,
    ignore_rules: &[IgnoreRule],
) -> Result<SpaceLensReport, String> {
    let start = Instant::now();
    let verbose = DebugHub::global().is_verbose();

    let rd = fs::read_dir(root)
        .map_err(|e| format!("Failed to read drive root {}: {e}", root.display()))?;

    let mut top_dirs: Vec<PathBuf> = Vec::new();
    let mut root_files: Vec<FileCandidate> = Vec::new();
    let mut root_skipped: u64 = 0;
    let mut root_files_count: u64 = 0;
    let mut used_fallback_total: u64 = 0;

    for ent_res in rd {
        let Ok(ent) = ent_res else {
            root_skipped += 1;
            continue;
        };
        let p = ent.path();
        let Ok(ft) = ent.file_type() else {
            root_skipped += 1;
            continue;
        };
        if ft.is_symlink() || (ft.is_dir() && is_reparse_point(&p)) {
            root_skipped += 1;
            continue;
        }
        if ft.is_dir() {
            top_dirs.push(p);
        } else if ft.is_file() {
            if let Ok(meta) = ent.metadata() {
                let sz = meta.len();
                used_fallback_total = used_fallback_total.saturating_add(sz);
                root_files_count += 1;
                let clean_p = strip_extended_path_prefix(&p);
                let name = clean_p
                    .file_name()
                    .map(|n| n.to_string_lossy().to_string())
                    .unwrap_or_else(|| clean_p.to_string_lossy().to_string());
                root_files.push(FileCandidate {
                    size_bytes: sz,
                    path: clean_p.to_string_lossy().to_string(),
                    name,
                    last_modified: meta.modified().ok().map(system_time_to_iso),
                });
            } else {
                root_skipped += 1;
            }
        }
    }

    let effective_total = total_bytes.max(1);
    let results: Vec<(u64, SubtreeAccum)> = top_dirs
        .par_iter()
        .map(|dir| {
            let mut acc = SubtreeAccum::new(verbose, effective_total);
            let (sz, _) = walk_dir_recursive(dir, 1, &mut acc);
            (sz, acc)
        })
        .collect();

    let mut scanned_files = root_files_count;
    let mut scanned_dirs = 1u64;
    let mut skipped_entries = root_skipped;
    let mut all_folders: Vec<SpaceLensEntry> = Vec::new();
    let mut merged_files: BinaryHeap<Reverse<FileCandidate>> =
        BinaryHeap::with_capacity(TOP_CANDIDATE_BUFFER + 1);

    for rf in root_files {
        if merged_files.len() < TOP_CANDIDATE_BUFFER {
            merged_files.push(Reverse(rf));
        } else if let Some(min_top) = merged_files.peek() {
            if rf.size_bytes > min_top.0.size_bytes {
                merged_files.pop();
                merged_files.push(Reverse(rf));
            }
        }
    }

    for (sz, acc) in results {
        used_fallback_total = used_fallback_total.saturating_add(sz);
        scanned_files += acc.scanned_files;
        scanned_dirs += acc.scanned_dirs;
        skipped_entries += acc.skipped_entries;
        all_folders.extend(acc.folders);
        for Reverse(fc) in acc.top_files {
            if merged_files.len() < TOP_CANDIDATE_BUFFER {
                merged_files.push(Reverse(fc));
            } else if let Some(min_top) = merged_files.peek() {
                if fc.size_bytes > min_top.0.size_bytes {
                    merged_files.pop();
                    merged_files.push(Reverse(fc));
                }
            }
        }
    }

    let drive_denom = if total_bytes > 0 {
        total_bytes
    } else {
        used_fallback_total.max(1)
    };

    if total_bytes == 0 {
        for f in &mut all_folders {
            f.percent_of_drive = pct_of_drive(f.size_bytes, drive_denom);
        }
    }

    all_folders.sort_by_key(|a| std::cmp::Reverse(a.size_bytes));
    all_folders.truncate(TOP_CANDIDATE_BUFFER);

    let mut top_files: Vec<SpaceLensEntry> = merged_files
        .into_iter()
        .map(|Reverse(f)| SpaceLensEntry {
            path: f.path,
            name: f.name,
            size_bytes: f.size_bytes,
            is_dir: false,
            item_count: None,
            last_modified: f.last_modified,
            percent_of_drive: pct_of_drive(f.size_bytes, drive_denom),
        })
        .collect();
    top_files.sort_by_key(|a| std::cmp::Reverse(a.size_bytes));

    let duration_ms = start.elapsed().as_millis() as u64;
    let mut report = SpaceLensReport {
        drive_root: strip_extended_path_prefix(root)
            .to_string_lossy()
            .to_string(),
        total_bytes,
        free_bytes,
        scanned_files,
        scanned_dirs,
        skipped_entries,
        duration_ms,
        top_folders: all_folders,
        top_files,
    };

    let path_rules: Vec<IgnoreRule> = ignore_rules
        .iter()
        .filter(|r| r.kind == IgnoreTargetKind::Path)
        .cloned()
        .collect();
    apply_ignore_rules_to_space_lens(&mut report, &path_rules);

    report.top_folders.truncate(TOP_LIMIT);
    report.top_files.truncate(TOP_LIMIT);

    DebugHub::global().record_profile(ScanProfileEntry {
        scanner: "space_lens".to_string(),
        step: report.drive_root.clone(),
        duration_ms,
        items_found: report.top_folders.len() + report.top_files.len(),
        thread_name: std::thread::current()
            .name()
            .unwrap_or("space_lens")
            .to_string(),
        timestamp: Utc::now().to_rfc3339(),
    });

    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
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
    fn test_space_lens_parallel_scan_passthrough_and_ignore() {
        let tmp = TestTempDir::new("winmedic_spacelens");
        let root = tmp.0.clone();

        // Pass-through parent `Users` -> single child `Users\alice` (>98%)
        let alice = root.join("Users\\alice");
        fs::create_dir_all(&alice).unwrap();
        fs::write(alice.join("big_video.bin"), vec![1u8; 4096]).unwrap();

        // Independent folder `Logs`
        let logs = root.join("Logs");
        fs::create_dir_all(&logs).unwrap();
        fs::write(logs.join("app.log"), vec![2u8; 1024]).unwrap();

        // Ignored folder `IgnoredDir`
        let ign = root.join("IgnoredDir");
        fs::create_dir_all(&ign).unwrap();
        fs::write(ign.join("huge.dat"), vec![3u8; 8192]).unwrap();

        let rules = vec![IgnoreRule {
            id: "r1".to_string(),
            kind: IgnoreTargetKind::Path,
            pattern: ign.to_string_lossy().to_string(),
            label: "IgnoredDir".to_string(),
            created_at: String::new(),
        }];

        let report = scan_space_lens_root(&root, 100_000, 50_000, &rules).unwrap();
        assert_eq!(report.scanned_files, 3);
        assert!(!report.top_folders.iter().any(|f| f.name == "IgnoredDir"));
        // Pass-through `Users` should be deduplicated in favor of `alice`
        assert!(!report.top_folders.iter().any(|f| f.name == "Users"));
        assert!(report.top_folders.iter().any(|f| f.name == "alice" && f.size_bytes == 4096));
        assert_eq!(report.top_files.first().map(|f| f.name.as_str()), Some("big_video.bin"));
    }
}
