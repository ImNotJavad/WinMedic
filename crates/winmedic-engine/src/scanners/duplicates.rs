use crate::utils::fs_utils::{is_reparse_point, strip_extended_path_prefix};
use chrono::{DateTime, SecondsFormat, Utc};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::{BufReader, Read, Seek, SeekFrom};
use std::os::windows::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::Instant;
use walkdir::WalkDir;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DuplicateFileEntry {
    pub path: String,
    pub name: String,
    pub parent_dir: String,
    pub modified_at: Option<String>,
    pub is_recommended_keeper: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DuplicateGroup {
    pub hash_sha256: String,
    pub size_bytes: u64,
    pub reclaimable_bytes: u64,
    pub files: Vec<DuplicateFileEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DuplicatesScanReport {
    pub groups: Vec<DuplicateGroup>,
    pub total_duplicate_files: usize,
    pub total_reclaimable_bytes: u64,
    pub skipped_hardlinks: usize,
    pub duration_ms: u64,
}

const FULL_INLINE_HASH_LIMIT: u64 = 128 * 1024;

/// Stage 2 fast partial hash:
/// - For files <= 128 KB, hashes the ENTIRE file once (`is_full = true`) so Stage 3 can be skipped completely.
/// - For larger files, hashes first 64 KB + last 64 KB + exact byte size (`is_full = false`).
fn stage2_hash(path: &Path, size: u64) -> Option<(bool, String)> {
    let mut f = File::open(path).ok()?;
    let mut hasher = Sha256::new();

    if size <= FULL_INLINE_HASH_LIMIT {
        let mut buf = vec![0u8; size as usize];
        f.read_exact(&mut buf).ok()?;
        hasher.update(&buf);
        return Some((true, format!("{:x}", hasher.finalize())));
    }

    hasher.update(size.to_le_bytes());
    let chunk = 65_536usize;
    let mut head = vec![0u8; chunk];
    f.read_exact(&mut head).ok()?;
    hasher.update(&head);

    let tail_start = size.saturating_sub(chunk as u64);
    f.seek(SeekFrom::Start(tail_start)).ok()?;
    let mut tail = vec![0u8; chunk];
    let n = f.read(&mut tail).ok()?;
    hasher.update(&tail[..n]);

    Some((false, format!("{:x}", hasher.finalize())))
}

/// Stage 3 full byte-for-byte SHA-256 hash.
fn full_sha256(path: &Path) -> Option<String> {
    let f = File::open(path).ok()?;
    let mut reader = BufReader::with_capacity(128 * 1024, f);
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 128 * 1024];
    loop {
        let n = reader.read(&mut buf).ok()?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Some(format!("{:x}", hasher.finalize()))
}

/// Smart Keeper scoring: prefers clean organized locations (outside Downloads/Temp/Copy),
/// shorter path depth, and canonical filename without `(1)` / `- Copy` suffixes.
fn keeper_score(path: &str) -> i32 {
    let low = path.to_lowercase();
    let mut score = 100;
    if low.contains("\\downloads\\") {
        score -= 35;
    }
    if low.contains("\\temp\\") || low.contains("\\desktop\\") {
        score -= 20;
    }
    if low.contains(" - copy") || low.contains("(1)") || low.contains("(2)") || low.contains("_copy") {
        score -= 30;
    }
    score -= (path.matches('\\').count() as i32) * 2;
    score
}

pub fn scan_duplicates(min_mb: u64, extra_roots: &[PathBuf]) -> DuplicatesScanReport {
    let user = std::env::var("USERPROFILE").map(PathBuf::from).unwrap_or_default();
    let mut roots = Vec::new();
    if !user.as_os_str().is_empty() {
        for sub in ["Downloads", "Desktop", "Documents", "Pictures", "Videos", "Music"] {
            let p = user.join(sub);
            if p.exists() && p.is_dir() {
                roots.push(p);
            }
        }
    }
    for ef in extra_roots {
        if ef.exists() && ef.is_dir() {
            roots.push(ef.clone());
        }
    }
    let mut seen = HashSet::new();
    roots.retain(|r| seen.insert(r.to_string_lossy().to_lowercase()));

    scan_duplicates_in_roots(&roots, min_mb.max(1) * 1024 * 1024)
}

/// Checks Windows file attributes to detect OneDrive / cloud-only dehydrated placeholders
/// (`FILE_ATTRIBUTE_OFFLINE | FILE_ATTRIBUTE_RECALL_ON_OPEN | FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS`).
/// Hashing these would trigger Windows to download gigabytes from the cloud!
fn is_cloud_only_placeholder(meta: &fs::Metadata) -> bool {
    const FILE_ATTRIBUTE_OFFLINE: u32 = 0x0000_1000;
    const FILE_ATTRIBUTE_RECALL_ON_OPEN: u32 = 0x0004_0000;
    const FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS: u32 = 0x0040_0000;
    (meta.file_attributes()
        & (FILE_ATTRIBUTE_OFFLINE
            | FILE_ATTRIBUTE_RECALL_ON_OPEN
            | FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS))
        != 0
}

/// Returns the NTFS file identity `(volume_serial, file_index_high, file_index_low)` when `nNumberOfLinks > 1`
/// so NTFS hardlinks pointing to the SAME underlying file are never flagged as space-wasting duplicates.
fn ntfs_hardlink_identity(path: &Path) -> Option<(u32, u32, u32)> {
    use std::os::windows::io::AsRawHandle;
    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::Storage::FileSystem::{
        GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION,
    };
    let file = File::open(path).ok()?;
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    let ok = unsafe {
        GetFileInformationByHandle(HANDLE(file.as_raw_handle()), &mut info).is_ok()
    };
    if ok && info.nNumberOfLinks > 1 {
        Some((info.dwVolumeSerialNumber, info.nFileIndexHigh, info.nFileIndexLow))
    } else {
        None
    }
}

/// 3-Stage Byte-for-Byte Duplicate Finder:
/// Stage 1: Exact file size grouping (skips unique sizes, OneDrive cloud placeholders, and NTFS hardlinks)
/// Stage 2: Parallel first/last 64 KB hash (eliminates 99%+ non-matches instantly)
/// Stage 3: Full SHA-256 verification (100% byte-for-byte certainty)
pub fn scan_duplicates_in_roots(roots: &[PathBuf], min_bytes: u64) -> DuplicatesScanReport {
    let start = Instant::now();
    let mut by_size: HashMap<u64, Vec<PathBuf>> = HashMap::new();
    let mut seen_paths = HashSet::new();
    let mut seen_hardlinks: HashSet<(u32, u32, u32)> = HashSet::new();
    let mut skipped_hardlinks = 0usize;

    // Stage 1: Group by exact size
    for root in roots {
        if !root.exists() || is_reparse_point(root) {
            continue;
        }
        let mut it = WalkDir::new(root)
            .max_depth(6)
            .follow_links(false)
            .into_iter();
        while let Some(ent_res) = it.next() {
            let Ok(ent) = ent_res else { continue };
            let p = ent.path();
            if ent.depth() > 0 && ent.file_type().is_dir() && is_reparse_point(p) {
                it.skip_current_dir();
                continue;
            }
            if !ent.file_type().is_file() {
                continue;
            }
            let Ok(meta) = ent.metadata() else { continue };
            if is_cloud_only_placeholder(&meta) {
                continue;
            }
            let sz = meta.len();
            if sz < min_bytes {
                continue;
            }
            let clean = strip_extended_path_prefix(p);
            if seen_paths.insert(clean.to_string_lossy().to_lowercase()) {
                by_size.entry(sz).or_default().push(clean);
            }
        }
    }

    // Keep only sizes with >= 2 files, deduplicating NTFS hardlinks pointing to the same file ID
    let mut stage1_candidates: Vec<(u64, PathBuf)> = Vec::new();
    for (sz, paths) in by_size {
        if paths.len() < 2 {
            continue;
        }
        let mut deduped = Vec::with_capacity(paths.len());
        for p in paths {
            if let Some(hl_id) = ntfs_hardlink_identity(&p) {
                if !seen_hardlinks.insert(hl_id) {
                    skipped_hardlinks += 1;
                    continue;
                }
            }
            deduped.push(p);
        }
        if deduped.len() >= 2 {
            for p in deduped {
                stage1_candidates.push((sz, p));
            }
        }
    }

    // Stage 2: Parallel 64 KB head+tail hash (or full SHA-256 inline for files <= 128 KB)
    let partial_hashed: Vec<((u64, bool, String), PathBuf)> = stage1_candidates
        .into_par_iter()
        .filter_map(|(sz, p)| stage2_hash(&p, sz).map(|(is_full, h)| ((sz, is_full, h), p)))
        .collect();

    let mut by_partial: HashMap<(u64, bool, String), Vec<PathBuf>> = HashMap::new();
    for (k, p) in partial_hashed {
        by_partial.entry(k).or_default().push(p);
    }

    let mut by_full: HashMap<(u64, String), Vec<PathBuf>> = HashMap::new();
    let mut stage2_candidates: Vec<(u64, PathBuf)> = Vec::new();
    for ((sz, is_full, hash), paths) in by_partial {
        if paths.len() < 2 {
            continue;
        }
        if is_full {
            // Already 100% full SHA-256 hashed in Stage 2 — skip Stage 3 re-read!
            by_full.entry((sz, hash)).or_default().extend(paths);
        } else {
            for p in paths {
                stage2_candidates.push((sz, p));
            }
        }
    }

    // Stage 3: Full SHA-256 hash only for > 128 KB candidates
    let full_hashed: Vec<((u64, String), PathBuf)> = stage2_candidates
        .into_par_iter()
        .filter_map(|(sz, p)| full_sha256(&p).map(|h| ((sz, h), p)))
        .collect();

    for (k, p) in full_hashed {
        by_full.entry(k).or_default().push(p);
    }

    let mut groups: Vec<DuplicateGroup> = Vec::new();
    for ((size_bytes, hash_sha256), paths) in by_full {
        if paths.len() < 2 {
            continue;
        }
        let mut entries: Vec<(i32, DuplicateFileEntry)> = paths
            .into_iter()
            .map(|p| {
                let p_str = p.to_string_lossy().to_string();
                let name = p
                    .file_name()
                    .map(|n| n.to_string_lossy().to_string())
                    .unwrap_or_else(|| p_str.clone());
                let parent_dir = p
                    .parent()
                    .map(|pr| pr.to_string_lossy().to_string())
                    .unwrap_or_default();
                let modified_at = fs::metadata(&p)
                    .ok()
                    .and_then(|m| m.modified().ok())
                    .map(|t| {
                        let dt: DateTime<Utc> = t.into();
                        dt.to_rfc3339_opts(SecondsFormat::Secs, true)
                    });
                let score = keeper_score(&p_str);
                (
                    score,
                    DuplicateFileEntry {
                        path: p_str,
                        name,
                        parent_dir,
                        modified_at,
                        is_recommended_keeper: false,
                    },
                )
            })
            .collect();

        // Highest score wins Smart Keeper recommendation
        entries.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.path.cmp(&b.1.path)));
        let mut files: Vec<DuplicateFileEntry> = entries.into_iter().map(|(_, e)| e).collect();
        if let Some(first) = files.first_mut() {
            first.is_recommended_keeper = true;
        }

        let extra_copies = files.len().saturating_sub(1) as u64;
        groups.push(DuplicateGroup {
            hash_sha256,
            size_bytes,
            reclaimable_bytes: size_bytes.saturating_mul(extra_copies),
            files,
        });
    }

    groups.sort_by_key(|a| std::cmp::Reverse(a.reclaimable_bytes));
    groups.truncate(150);

    let total_duplicate_files: usize = groups.iter().map(|g| g.files.len().saturating_sub(1)).sum();
    let total_reclaimable_bytes: u64 = groups.iter().map(|g| g.reclaimable_bytes).sum();

    DuplicatesScanReport {
        groups,
        total_duplicate_files,
        total_reclaimable_bytes,
        skipped_hardlinks,
        duration_ms: start.elapsed().as_millis() as u64,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    #[test]
    fn test_three_stage_duplicates_and_smart_keeper() {
        let tmp = std::env::temp_dir().join(format!("winmedic_dups_{}", Uuid::new_v4()));
        let docs = tmp.join("Documents");
        let dl = tmp.join("Downloads");
        fs::create_dir_all(&docs).unwrap();
        fs::create_dir_all(&dl).unwrap();

        let payload = vec![0x5Au8; 160_000];
        let mut same_size_diff_middle = payload.clone();
        same_size_diff_middle[80_000] = 0xAA;

        fs::write(docs.join("report.pdf"), &payload).unwrap();
        fs::write(dl.join("report (1).pdf"), &payload).unwrap();
        // Same size + same first/last 64KB, different middle -> Stage 3 SHA-256 MUST separate it!
        fs::write(dl.join("almost_same.pdf"), &same_size_diff_middle).unwrap();

        let res = scan_duplicates_in_roots(std::slice::from_ref(&tmp), 10_000);
        assert_eq!(res.groups.len(), 1);
        assert_eq!(res.groups[0].files.len(), 2);
        assert_eq!(res.total_duplicate_files, 1);
        assert_eq!(res.total_reclaimable_bytes, 160_000);
        // Documents\report.pdf MUST be selected as Smart Keeper over Downloads\report (1).pdf
        let keeper = res.groups[0]
            .files
            .iter()
            .find(|f| f.is_recommended_keeper)
            .unwrap();
        assert!(keeper.path.ends_with(r"Documents\report.pdf"));

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_ntfs_hardlinks_are_deduplicated_and_not_counted_as_reclaimable() {
        let tmp = std::env::temp_dir().join(format!("winmedic_hl_{}", Uuid::new_v4()));
        fs::create_dir_all(&tmp).unwrap();
        let a = tmp.join("orig.bin");
        let b = tmp.join("hardlink_copy.bin");
        fs::write(&a, vec![0x77u8; 64_000]).unwrap();
        fs::hard_link(&a, &b).expect("create NTFS hardlink");

        let res = scan_duplicates_in_roots(std::slice::from_ref(&tmp), 10_000);
        assert_eq!(res.skipped_hardlinks, 1);
        assert!(res.groups.is_empty());
        assert_eq!(res.total_reclaimable_bytes, 0);

        let _ = fs::remove_dir_all(&tmp);
    }
}
