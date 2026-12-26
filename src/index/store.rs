use crate::safety::guard::is_system_protected_path;
use crate::safety::verdict::SafetyVerdict;
use crate::utils::fs_utils::{
    app_data_dir, get_drive_space, is_reparse_point, strip_extended_path_prefix,
};
use chrono::Utc;
use rayon::prelude::*;
use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::ffi::OsStr;
use std::fs;
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::UNIX_EPOCH;
use windows::core::PCWSTR;
use windows::Win32::Storage::FileSystem::{
    GetDriveTypeW, GetLogicalDrives, GetVolumeInformationW,
};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VolumeInfo {
    pub volume_id: String,
    pub root_path: String,
    pub label: String,
    pub file_system: String,
    pub total_bytes: u64,
    pub free_bytes: u64,
    pub is_fixed: bool,
    pub is_connected: bool,
    pub is_read_only: bool,
    pub last_indexed_at: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct IndexedEntry {
    pub path: String,
    pub parent_path: String,
    pub name: String,
    pub is_dir: bool,
    pub size_bytes: u64,
    pub item_count: u64,
    pub modified_ts: i64,
    pub extension: String,
    pub category_bucket: String,
    pub verdict: SafetyVerdict,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BreadcrumbItem {
    pub name: String,
    pub path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExplorerNodeReport {
    pub volume_id: String,
    pub drive_root: String,
    pub current_path: String,
    pub total_bytes: u64,
    pub children: Vec<IndexedEntry>,
    pub breadcrumbs: Vec<BreadcrumbItem>,
    pub inaccessible_count: usize,
    pub indexed_at: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IndexBuildStats {
    pub volume_id: String,
    pub drive_root: String,
    pub indexed_dirs: usize,
    pub indexed_files: usize,
    pub inaccessible_dirs: usize,
    pub duration_ms: u64,
    pub indexed_at: String,
}

fn to_wide(s: &OsStr) -> Vec<u16> {
    s.encode_wide().chain(std::iter::once(0)).collect()
}

static INITIALIZED_INDEX_DBS: OnceLock<Mutex<HashSet<PathBuf>>> = OnceLock::new();

/// Lightweight static verdict for read-only explorer/search rows (zero Restart Manager RPC calls;
/// live lock verification is performed at delete time in `verify_before_delete`).
fn evaluate_path_verdict_static(path: &Path) -> SafetyVerdict {
    if is_system_protected_path(path) {
        return SafetyVerdict::Protected {
            reason_en: "Protected Windows system or critical folder".to_string(),
            reason_fa: "پوشه سیستمی یا حیاتی محافظت‌شده ویندوز".to_string(),
        };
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

pub fn default_index_db_path() -> PathBuf {
    app_data_dir().join("disk_index.sqlite")
}

pub fn open_index_db(db_path: &Path) -> Result<Connection, String> {
    if let Some(parent) = db_path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let conn =
        Connection::open(db_path).map_err(|e| format!("Failed opening SQLite disk index: {e}"))?;
    let _ = conn.busy_timeout(std::time::Duration::from_secs(5));

    let cache = INITIALIZED_INDEX_DBS.get_or_init(|| Mutex::new(HashSet::new()));
    let key = db_path.to_path_buf();
    let already_init = cache
        .lock()
        .map(|s| s.contains(&key))
        .unwrap_or(false)
        && db_path.exists();

    if !already_init {
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             CREATE TABLE IF NOT EXISTS volumes (
                 volume_id TEXT PRIMARY KEY,
                 root_path TEXT NOT NULL,
                 label TEXT NOT NULL,
                 file_system TEXT NOT NULL,
                 total_bytes INTEGER NOT NULL,
                 free_bytes INTEGER NOT NULL,
                 is_fixed INTEGER NOT NULL,
                 is_connected INTEGER NOT NULL,
                 is_read_only INTEGER NOT NULL,
                 last_indexed_at TEXT
             );
             CREATE TABLE IF NOT EXISTS entries (
                 volume_id TEXT NOT NULL,
                 path TEXT NOT NULL,
                 parent_path TEXT NOT NULL,
                 name TEXT NOT NULL,
                 is_dir INTEGER NOT NULL,
                 size_bytes INTEGER NOT NULL,
                 item_count INTEGER NOT NULL,
                 modified_ts INTEGER NOT NULL,
                 extension TEXT NOT NULL,
                 category_bucket TEXT NOT NULL,
                 PRIMARY KEY (volume_id, path)
             );
             CREATE TABLE IF NOT EXISTS inaccessible_dirs (
                 volume_id TEXT NOT NULL,
                 path TEXT NOT NULL,
                 PRIMARY KEY (volume_id, path)
             );",
        )
        .map_err(|e| format!("Failed initializing SQLite schema: {e}"))?;

        let pk_cols: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM pragma_table_info('entries') WHERE pk > 0",
                [],
                |r| r.get(0),
            )
            .unwrap_or(2);
        if pk_cols == 1 {
            let _ = conn.execute_batch(
                "BEGIN IMMEDIATE;
                 CREATE TABLE entries_v2 (
                     volume_id TEXT NOT NULL,
                     path TEXT NOT NULL,
                     parent_path TEXT NOT NULL,
                     name TEXT NOT NULL,
                     is_dir INTEGER NOT NULL,
                     size_bytes INTEGER NOT NULL,
                     item_count INTEGER NOT NULL,
                     modified_ts INTEGER NOT NULL,
                     extension TEXT NOT NULL,
                     category_bucket TEXT NOT NULL,
                     PRIMARY KEY (volume_id, path)
                 );
                 INSERT OR REPLACE INTO entries_v2
                     (volume_id, path, parent_path, name, is_dir, size_bytes, item_count, modified_ts, extension, category_bucket)
                 SELECT volume_id, path, parent_path, name, is_dir, size_bytes, item_count, modified_ts, extension, category_bucket
                 FROM entries;
                 DROP TABLE entries;
                 ALTER TABLE entries_v2 RENAME TO entries;
                 COMMIT;",
            );
        }

        conn.execute_batch(
            "CREATE INDEX IF NOT EXISTS idx_entries_vol_parent_nc ON entries(volume_id, parent_path COLLATE NOCASE, size_bytes DESC);
             CREATE INDEX IF NOT EXISTS idx_entries_vol_path_nc ON entries(volume_id, path COLLATE NOCASE);
             CREATE INDEX IF NOT EXISTS idx_entries_vol_size ON entries(volume_id, size_bytes DESC);
             CREATE INDEX IF NOT EXISTS idx_entries_vol_name_nc ON entries(volume_id, name COLLATE NOCASE);
             CREATE INDEX IF NOT EXISTS idx_volumes_root_nc ON volumes(root_path COLLATE NOCASE);",
        )
        .map_err(|e| format!("Failed creating SQLite indexes: {e}"))?;

        if let Ok(mut s) = cache.lock() {
            s.insert(key);
        }
    }
    Ok(conn)
}

pub fn normalize_drive_root(raw: &str) -> String {
    let t = raw.trim().replace('/', "\\");
    if t.is_empty() {
        return r"C:\".to_string();
    }
    if t.len() == 2 && t.ends_with(':') {
        return format!("{}\\", t.to_uppercase());
    }
    if t.len() == 3 && t.as_bytes()[1] == b':' && t.as_bytes()[2] == b'\\' {
        return t.to_uppercase();
    }
    t.trim_end_matches('\\').to_string()
}

fn query_live_volume_info(root: &str) -> Option<VolumeInfo> {
    let wide = to_wide(OsStr::new(root));
    let dtype = unsafe { GetDriveTypeW(PCWSTR(wide.as_ptr())) };
    // DRIVE_REMOVABLE = 2, DRIVE_FIXED = 3
    if dtype != 2 && dtype != 3 {
        return None;
    }
    let (total_bytes, free_bytes) = get_drive_space(root);
    if total_bytes == 0 {
        return None;
    }

    let mut vol_name = [0u16; 261];
    let mut fs_name = [0u16; 64];
    let mut serial: u32 = 0;
    let mut max_comp: u32 = 0;
    let mut flags: u32 = 0;
    let ok = unsafe {
        GetVolumeInformationW(
            PCWSTR(wide.as_ptr()),
            Some(&mut vol_name),
            Some(&mut serial),
            Some(&mut max_comp),
            Some(&mut flags),
            Some(&mut fs_name),
        )
    };

    let (label, file_system, is_read_only, volume_id) = if ok.is_ok() {
        let nul_l = vol_name.iter().position(|&c| c == 0).unwrap_or(vol_name.len());
        let nul_f = fs_name.iter().position(|&c| c == 0).unwrap_or(fs_name.len());
        let lbl = String::from_utf16_lossy(&vol_name[..nul_l]).trim().to_string();
        let fs = String::from_utf16_lossy(&fs_name[..nul_f]).trim().to_string();
        const FILE_READ_ONLY_VOLUME: u32 = 0x00080000;
        let ro = (flags & FILE_READ_ONLY_VOLUME) != 0;
        let vid = format!("vol_{:08X}_{}", serial, root.chars().next().unwrap_or('C'));
        (
            if lbl.is_empty() {
                format!("Local Disk ({})", root.trim_end_matches('\\'))
            } else {
                lbl
            },
            if fs.is_empty() { "NTFS".to_string() } else { fs },
            ro,
            vid,
        )
    } else {
        (
            format!("Disk ({})", root.trim_end_matches('\\')),
            "Unknown".to_string(),
            false,
            format!("vol_root_{}", root.chars().next().unwrap_or('C')),
        )
    };

    Some(VolumeInfo {
        volume_id,
        root_path: root.to_string(),
        label,
        file_system,
        total_bytes,
        free_bytes,
        is_fixed: dtype == 3,
        is_connected: true,
        is_read_only,
        last_indexed_at: None,
    })
}

/// Lists all live fixed/removable Windows volumes PLUS previously indexed disconnected external drives
/// remembered in SQLite (Ballast multi-drive memory).
pub fn list_volumes_with_history() -> Vec<VolumeInfo> {
    let mask = unsafe { GetLogicalDrives() };
    let mut live: Vec<VolumeInfo> = Vec::new();
    for i in 0..26 {
        if (mask & (1 << i)) != 0 {
            let letter = (b'A' + i as u8) as char;
            let root = format!("{letter}:\\");
            if let Some(v) = query_live_volume_info(&root) {
                live.push(v);
            }
        }
    }

    if let Ok(conn) = open_index_db(&default_index_db_path()) {
        if let Ok(mut stmt) = conn.prepare(
            "SELECT volume_id, root_path, label, file_system, total_bytes, free_bytes, is_fixed, is_read_only, last_indexed_at FROM volumes",
        ) {
            let stored_rows = stmt
                .query_map([], |row| {
                    Ok(VolumeInfo {
                        volume_id: row.get(0)?,
                        root_path: row.get(1)?,
                        label: row.get(2)?,
                        file_system: row.get(3)?,
                        total_bytes: row.get::<_, i64>(4)?.max(0) as u64,
                        free_bytes: row.get::<_, i64>(5)?.max(0) as u64,
                        is_fixed: row.get::<_, i64>(6)? != 0,
                        is_connected: false,
                        is_read_only: row.get::<_, i64>(7)? != 0,
                        last_indexed_at: row.get(8)?,
                    })
                })
                .ok();

            if let Some(rows) = stored_rows {
                for sv in rows.flatten() {
                    if let Some(existing) = live.iter_mut().find(|l| {
                        l.volume_id == sv.volume_id
                            || l.root_path.eq_ignore_ascii_case(&sv.root_path)
                    }) {
                        existing.last_indexed_at = sv.last_indexed_at;
                    } else if sv.last_indexed_at.is_some() {
                        // Remember disconnected external drive in read-only mode
                        live.push(sv);
                    }
                }
            }
        }
    }

    live
}

fn classify_bucket(path_lower: &str, ext_lower: &str) -> &'static str {
    if path_lower.contains("\\windows\\")
        || path_lower.ends_with("\\windows")
        || path_lower.contains("\\system volume information")
        || path_lower.contains("\\hiberfil.sys")
        || path_lower.contains("\\pagefile.sys")
    {
        return "system";
    }
    if path_lower.contains("\\program files") || path_lower.contains("\\appdata\\local\\programs") {
        return "apps";
    }
    if path_lower.contains("\\node_modules")
        || path_lower.contains("\\.cargo")
        || path_lower.contains("\\.gradle")
        || path_lower.contains("\\.nuget")
        || path_lower.contains("\\target\\")
        || path_lower.contains("\\.venv")
        || path_lower.contains("\\.ollama")
        || path_lower.contains("\\.lmstudio")
    {
        return "dev";
    }
    if path_lower.contains("\\cache")
        || path_lower.contains("\\temp")
        || path_lower.contains("\\gpucache")
    {
        return "caches";
    }
    if matches!(
        ext_lower,
        "mp4" | "mkv" | "mov" | "avi" | "iso" | "vhdx" | "vmdk" | "gguf" | "safetensors" | "zip" | "7z" | "rar"
    ) {
        return "large_files";
    }
    "other"
}

#[derive(Clone)]
struct RawRow {
    path: String,
    parent_path: String,
    name: String,
    is_dir: bool,
    size_bytes: u64,
    item_count: u64,
    modified_ts: i64,
    extension: String,
    category_bucket: String,
}

struct WalkAccum {
    rows: Vec<RawRow>,
    inaccessible: Vec<String>,
    dir_count: usize,
    file_count: usize,
}

const MAX_STORE_DEPTH: usize = 6;
const MIN_FILE_BYTES_TO_STORE: u64 = 1024 * 1024; // Store all dirs up to depth 6 + files >= 1 MB (keeps SQLite fast & lean!)

fn walk_for_index(dir: &Path, depth: usize, acc: &mut WalkAccum) -> (u64, u64) {
    if is_reparse_point(dir) {
        return (0, 0);
    }
    let rd = match fs::read_dir(dir) {
        Ok(r) => r,
        Err(_) => {
            acc.inaccessible
                .push(strip_extended_path_prefix(dir).to_string_lossy().to_string());
            return (0, 0);
        }
    };

    acc.dir_count += 1;
    let clean_dir = strip_extended_path_prefix(dir);
    let dir_str = clean_dir.to_string_lossy().to_string();

    let mut total_bytes = 0u64;
    let mut total_items = 0u64;

    for ent_res in rd {
        let Ok(ent) = ent_res else {
            continue;
        };
        let p = ent.path();
        let Ok(ft) = ent.file_type() else {
            continue;
        };
        if ft.is_symlink() || (ft.is_dir() && is_reparse_point(&p)) {
            continue;
        }
        if ft.is_dir() {
            let (sub_bytes, sub_items) = walk_for_index(&p, depth + 1, acc);
            total_bytes = total_bytes.saturating_add(sub_bytes);
            total_items = total_items.saturating_add(sub_items).saturating_add(1);
        } else if ft.is_file() {
            if let Ok(meta) = ent.metadata() {
                let sz = meta.len();
                total_bytes = total_bytes.saturating_add(sz);
                total_items = total_items.saturating_add(1);
                acc.file_count += 1;

                if depth <= MAX_STORE_DEPTH && sz >= MIN_FILE_BYTES_TO_STORE {
                    let clean_f = strip_extended_path_prefix(&p);
                    let f_str = clean_f.to_string_lossy().to_string();
                    let name = clean_f
                        .file_name()
                        .map(|n| n.to_string_lossy().to_string())
                        .unwrap_or_default();
                    let ext = clean_f
                        .extension()
                        .map(|e| e.to_string_lossy().to_lowercase())
                        .unwrap_or_default();
                    let mtime = meta
                        .modified()
                        .ok()
                        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                        .map(|d| d.as_secs() as i64)
                        .unwrap_or(0);
                    let bucket = classify_bucket(&f_str.to_lowercase(), &ext).to_string();

                    acc.rows.push(RawRow {
                        path: f_str,
                        parent_path: dir_str.clone(),
                        name,
                        is_dir: false,
                        size_bytes: sz,
                        item_count: 1,
                        modified_ts: mtime,
                        extension: ext,
                        category_bucket: bucket,
                    });
                }
            }
        }
    }

    if (1..=MAX_STORE_DEPTH).contains(&depth) {
        let parent_str = clean_dir
            .parent()
            .map(|p| strip_extended_path_prefix(p).to_string_lossy().to_string())
            .unwrap_or_default();
        let name = clean_dir
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| dir_str.clone());
        let mtime = fs::metadata(dir)
            .ok()
            .and_then(|m| m.modified().ok())
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        let bucket = classify_bucket(&dir_str.to_lowercase(), "").to_string();

        acc.rows.push(RawRow {
            path: dir_str,
            parent_path: parent_str,
            name,
            is_dir: true,
            size_bytes: total_bytes,
            item_count: total_items,
            modified_ts: mtime,
            extension: String::new(),
            category_bucket: bucket,
        });
    }

    (total_bytes, total_items)
}

/// Builds or refreshes the SQLite whole-disk index for `drive_root`, records daily growth snapshot,
/// and returns build metrics.
pub fn build_disk_index(drive_root: &str) -> Result<IndexBuildStats, String> {
    let norm = normalize_drive_root(drive_root);
    let vol = query_live_volume_info(&norm).unwrap_or_else(|| {
        let (total_bytes, free_bytes) = get_drive_space(&norm);
        VolumeInfo {
            volume_id: format!("vol_{}", norm.replace(['\\', ':'], "_")),
            root_path: norm.clone(),
            label: norm.clone(),
            file_system: "NTFS".to_string(),
            total_bytes,
            free_bytes,
            is_fixed: true,
            is_connected: true,
            is_read_only: false,
            last_indexed_at: None,
        }
    });
    let stats = build_disk_index_into(&default_index_db_path(), Path::new(&norm), &vol)?;
    // Also record daily growth snapshot (>= 20MB folders)
    let _ = crate::index::growth::record_snapshot_from_index(&norm, &vol.volume_id);
    Ok(stats)
}

pub fn build_disk_index_into(
    db_path: &Path,
    root: &Path,
    vol: &VolumeInfo,
) -> Result<IndexBuildStats, String> {
    let start = std::time::Instant::now();
    if !root.exists() || !root.is_dir() {
        return Err(format!("Drive root does not exist: {}", root.display()));
    }

    let rd = fs::read_dir(root)
        .map_err(|e| format!("Failed reading root {}: {e}", root.display()))?;
    let clean_root = strip_extended_path_prefix(root);
    let root_str = clean_root.to_string_lossy().to_string();

    let mut top_dirs = Vec::new();
    let mut root_files = Vec::new();
    let mut root_inaccessible = Vec::new();

    for ent_res in rd {
        let Ok(ent) = ent_res else {
            continue;
        };
        let p = ent.path();
        let Ok(ft) = ent.file_type() else {
            continue;
        };
        if ft.is_symlink() || (ft.is_dir() && is_reparse_point(&p)) {
            continue;
        }
        if ft.is_dir() {
            top_dirs.push(p);
        } else if ft.is_file() {
            if let Ok(meta) = ent.metadata() {
                let sz = meta.len();
                let clean_f = strip_extended_path_prefix(&p);
                let f_str = clean_f.to_string_lossy().to_string();
                let name = clean_f
                    .file_name()
                    .map(|n| n.to_string_lossy().to_string())
                    .unwrap_or_default();
                let ext = clean_f
                    .extension()
                    .map(|e| e.to_string_lossy().to_lowercase())
                    .unwrap_or_default();
                let mtime = meta
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                    .map(|d| d.as_secs() as i64)
                    .unwrap_or(0);
                let bucket = classify_bucket(&f_str.to_lowercase(), &ext).to_string();
                root_files.push(RawRow {
                    path: f_str,
                    parent_path: root_str.clone(),
                    name,
                    is_dir: false,
                    size_bytes: sz,
                    item_count: 1,
                    modified_ts: mtime,
                    extension: ext,
                    category_bucket: bucket,
                });
            } else {
                root_inaccessible.push(p.to_string_lossy().to_string());
            }
        }
    }

    let sub_results: Vec<WalkAccum> = top_dirs
        .par_iter()
        .map(|d| {
            let mut acc = WalkAccum {
                rows: Vec::new(),
                inaccessible: Vec::new(),
                dir_count: 0,
                file_count: 0,
            };
            let _ = walk_for_index(d, 1, &mut acc);
            acc
        })
        .collect();

    let mut total_dirs = 1usize;
    let mut total_files = root_files.len();
    let mut all_inaccessible = root_inaccessible;

    let mut conn = open_index_db(db_path)?;
    let now = Utc::now().to_rfc3339();
    let tx = conn
        .transaction()
        .map_err(|e| format!("Failed starting SQLite transaction: {e}"))?;

    tx.execute(
        "INSERT OR REPLACE INTO volumes
         (volume_id, root_path, label, file_system, total_bytes, free_bytes, is_fixed, is_connected, is_read_only, last_indexed_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 1, ?8, ?9)",
        params![
            vol.volume_id,
            root_str,
            vol.label,
            vol.file_system,
            vol.total_bytes as i64,
            vol.free_bytes as i64,
            if vol.is_fixed { 1 } else { 0 },
            if vol.is_read_only { 1 } else { 0 },
            now
        ],
    )
    .map_err(|e| format!("Failed upserting volume: {e}"))?;

    tx.execute("DELETE FROM entries WHERE volume_id = ?1", params![vol.volume_id])
        .map_err(|e| format!("Failed clearing previous entries: {e}"))?;
    tx.execute(
        "DELETE FROM inaccessible_dirs WHERE volume_id = ?1",
        params![vol.volume_id],
    )
    .map_err(|e| format!("Failed clearing previous inaccessible list: {e}"))?;

    {
        let mut insert_entry = tx
            .prepare(
                "INSERT OR REPLACE INTO entries
                 (path, volume_id, parent_path, name, is_dir, size_bytes, item_count, modified_ts, extension, category_bucket)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            )
            .map_err(|e| format!("Failed preparing insert: {e}"))?;

        for r in &root_files {
            let _ = insert_entry.execute(params![
                r.path,
                vol.volume_id,
                r.parent_path,
                r.name,
                0i64,
                r.size_bytes as i64,
                r.item_count as i64,
                r.modified_ts,
                r.extension,
                r.category_bucket
            ]);
        }

        for acc in &sub_results {
            total_dirs += acc.dir_count;
            total_files += acc.file_count;
            all_inaccessible.extend(acc.inaccessible.iter().cloned());
            for r in &acc.rows {
                let _ = insert_entry.execute(params![
                    r.path,
                    vol.volume_id,
                    r.parent_path,
                    r.name,
                    if r.is_dir { 1i64 } else { 0i64 },
                    r.size_bytes as i64,
                    r.item_count as i64,
                    r.modified_ts,
                    r.extension,
                    r.category_bucket
                ]);
            }
        }
    }

    {
        let mut insert_inacc = tx
            .prepare("INSERT OR IGNORE INTO inaccessible_dirs (volume_id, path) VALUES (?1, ?2)")
            .map_err(|e| format!("Failed preparing inaccessible insert: {e}"))?;
        for p in all_inaccessible.iter().take(500) {
            let _ = insert_inacc.execute(params![vol.volume_id, p]);
        }
    }

    tx.commit()
        .map_err(|e| format!("Failed committing SQLite index: {e}"))?;

    Ok(IndexBuildStats {
        volume_id: vol.volume_id.clone(),
        drive_root: root_str,
        indexed_dirs: total_dirs,
        indexed_files: total_files,
        inaccessible_dirs: all_inaccessible.len(),
        duration_ms: start.elapsed().as_millis() as u64,
        indexed_at: now,
    })
}

fn build_breadcrumbs(drive_root: &str, current_path: &str) -> Vec<BreadcrumbItem> {
    let root = normalize_drive_root(drive_root);
    let mut crumbs = vec![BreadcrumbItem {
        name: root.clone(),
        path: root.clone(),
    }];
    let norm_cur = current_path.trim().replace('/', "\\");
    if norm_cur.eq_ignore_ascii_case(&root) || norm_cur.eq_ignore_ascii_case(root.trim_end_matches('\\')) {
        return crumbs;
    }
    let rel = norm_cur
        .strip_prefix(&root)
        .or_else(|| {
            if norm_cur
                .get(..root.len())
                .is_some_and(|prefix| prefix.eq_ignore_ascii_case(&root))
            {
                norm_cur.get(root.len()..)
            } else {
                None
            }
        })
        .unwrap_or("");
    let mut acc = root.trim_end_matches('\\').to_string();
    for seg in rel.split('\\').filter(|s| !s.is_empty()) {
        acc.push('\\');
        acc.push_str(seg);
        crumbs.push(BreadcrumbItem {
            name: seg.to_string(),
            path: acc.clone(),
        });
    }
    crumbs
}

/// Queries the SQLite index for the direct children of `target_path` (sorted largest first).
/// Falls back to a quick live directory listing if `target_path` is deeper than `MAX_STORE_DEPTH`.
pub fn browse_explorer_node(
    drive_root: &str,
    target_path: Option<&str>,
) -> Result<ExplorerNodeReport, String> {
    browse_explorer_node_in(&default_index_db_path(), drive_root, target_path)
}

pub fn browse_explorer_node_in(
    db_path: &Path,
    drive_root: &str,
    target_path: Option<&str>,
) -> Result<ExplorerNodeReport, String> {
    let norm_root = normalize_drive_root(drive_root);
    let current = target_path
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(|s| s.replace('/', "\\"))
        .unwrap_or_else(|| norm_root.clone());

    let conn = open_index_db(db_path)?;
    let vol_row: Option<(String, Option<String>)> = conn
        .query_row(
            "SELECT volume_id, last_indexed_at FROM volumes WHERE root_path = ?1 COLLATE NOCASE LIMIT 1",
            params![norm_root],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .ok();

    let (volume_id, indexed_at) = match vol_row {
        Some(v) => v,
        None => {
            return Ok(ExplorerNodeReport {
                volume_id: String::new(),
                drive_root: norm_root.clone(),
                current_path: current.clone(),
                total_bytes: 0,
                children: vec![],
                breadcrumbs: build_breadcrumbs(&norm_root, &current),
                inaccessible_count: 0,
                indexed_at: None,
            });
        }
    };

    let inaccessible_count: usize = conn
        .query_row(
            "SELECT COUNT(*) FROM inaccessible_dirs WHERE volume_id = ?1",
            params![volume_id],
            |r| r.get::<_, i64>(0),
        )
        .unwrap_or(0) as usize;

    let mut stmt = conn
        .prepare(
            "SELECT path, parent_path, name, is_dir, size_bytes, item_count, modified_ts, extension, category_bucket
             FROM entries
             WHERE volume_id = ?1 AND parent_path = ?2 COLLATE NOCASE
             ORDER BY size_bytes DESC
             LIMIT 250",
        )
        .map_err(|e| format!("Query prepare failed: {e}"))?;

    let mut children: Vec<IndexedEntry> = stmt
        .query_map(params![volume_id, current], |row| {
            let p: String = row.get(0)?;
            let verdict = evaluate_path_verdict_static(Path::new(&p));
            Ok(IndexedEntry {
                path: p,
                parent_path: row.get(1)?,
                name: row.get(2)?,
                is_dir: row.get::<_, i64>(3)? != 0,
                size_bytes: row.get::<_, i64>(4)?.max(0) as u64,
                item_count: row.get::<_, i64>(5)?.max(0) as u64,
                modified_ts: row.get(6)?,
                extension: row.get(7)?,
                category_bucket: row.get(8)?,
                verdict,
            })
        })
        .map_err(|e| format!("Explorer browse failed: {e}"))?
        .flatten()
        .collect();

    // Live fallback if user drills down past MAX_STORE_DEPTH
    if children.is_empty() && Path::new(&current).is_dir() {
        if let Ok(rd) = fs::read_dir(&current) {
            for ent in rd.flatten().take(200) {
                let p = ent.path();
                let clean = strip_extended_path_prefix(&p);
                let p_str = clean.to_string_lossy().to_string();
                let is_dir = p.is_dir();
                let sz = if is_dir {
                    crate::utils::fs_utils::scan_directory_safe(&p, Some(2), 1).total_bytes
                } else {
                    ent.metadata().map(|m| m.len()).unwrap_or(0)
                };
                let name = ent.file_name().to_string_lossy().to_string();
                let ext = clean
                    .extension()
                    .map(|e| e.to_string_lossy().to_lowercase())
                    .unwrap_or_default();
                let mtime = ent
                    .metadata()
                    .ok()
                    .and_then(|m| m.modified().ok())
                    .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                    .map(|d| d.as_secs() as i64)
                    .unwrap_or(0);
                children.push(IndexedEntry {
                    verdict: evaluate_path_verdict_static(&clean),
                    category_bucket: classify_bucket(&p_str.to_lowercase(), &ext).to_string(),
                    path: p_str,
                    parent_path: current.clone(),
                    name,
                    is_dir,
                    size_bytes: sz,
                    item_count: 1,
                    modified_ts: mtime,
                    extension: ext,
                });
            }
            children.sort_by_key(|a| std::cmp::Reverse(a.size_bytes));
        }
    }

    let total_bytes: u64 = children.iter().map(|c| c.size_bytes).sum();

    Ok(ExplorerNodeReport {
        volume_id,
        drive_root: norm_root.clone(),
        current_path: current.clone(),
        total_bytes,
        children,
        breadcrumbs: build_breadcrumbs(&norm_root, &current),
        inaccessible_count,
        indexed_at,
    })
}

fn escape_sqlite_like(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '^' | '%' | '_' => {
                out.push('^');
                out.push(ch);
            }
            _ => out.push(ch),
        }
    }
    out
}

/// Instant whole-disk search over the SQLite index (`Ctrl+F`).
pub fn search_disk_index(
    drive_root: &str,
    query: &str,
    limit: usize,
) -> Result<Vec<IndexedEntry>, String> {
    search_disk_index_in(&default_index_db_path(), drive_root, query, limit)
}

pub fn search_disk_index_in(
    db_path: &Path,
    drive_root: &str,
    query: &str,
    limit: usize,
) -> Result<Vec<IndexedEntry>, String> {
    let q = query.trim();
    if q.is_empty() {
        return Ok(vec![]);
    }
    let norm_root = normalize_drive_root(drive_root);
    let conn = open_index_db(db_path)?;
    let vol_id: Option<String> = conn
        .query_row(
            "SELECT volume_id FROM volumes WHERE root_path = ?1 COLLATE NOCASE LIMIT 1",
            params![norm_root],
            |r| r.get(0),
        )
        .ok();
    let Some(vid) = vol_id else {
        return Ok(vec![]);
    };

    let escaped = escape_sqlite_like(&q.to_lowercase());
    let pattern = format!("%{escaped}%");
    let mut stmt = conn
        .prepare(
            "SELECT path, parent_path, name, is_dir, size_bytes, item_count, modified_ts, extension, category_bucket
             FROM entries
             WHERE volume_id = ?1 AND (lower(name) LIKE ?2 ESCAPE '^' OR lower(path) LIKE ?2 ESCAPE '^')
             ORDER BY size_bytes DESC
             LIMIT ?3",
        )
        .map_err(|e| format!("Search query failed: {e}"))?;

    let rows = stmt
        .query_map(params![vid, pattern, limit.clamp(1, 200) as i64], |row| {
            let p: String = row.get(0)?;
            Ok(IndexedEntry {
                verdict: evaluate_path_verdict_static(Path::new(&p)),
                path: p,
                parent_path: row.get(1)?,
                name: row.get(2)?,
                is_dir: row.get::<_, i64>(3)? != 0,
                size_bytes: row.get::<_, i64>(4)?.max(0) as u64,
                item_count: row.get::<_, i64>(5)?.max(0) as u64,
                modified_ts: row.get(6)?,
                extension: row.get(7)?,
                category_bucket: row.get(8)?,
            })
        })
        .map_err(|e| format!("Search map failed: {e}"))?
        .flatten()
        .collect();

    Ok(rows)
}

/// Removes a deleted path from the SQLite index immediately so UI stays synchronized without full rescan.
pub fn invalidate_path_in_index(path: &str) {
    invalidate_path_in_index_db(&default_index_db_path(), path);
}

pub fn invalidate_path_in_index_db(db_path: &Path, path: &str) {
    let Ok(mut conn) = open_index_db(db_path) else {
        return;
    };
    let clean = strip_extended_path_prefix(Path::new(path))
        .to_string_lossy()
        .replace('/', "\\")
        .trim_end_matches('\\')
        .to_string();
    if clean.is_empty() {
        return;
    }

    let target_meta: Vec<(String, i64, i64, bool)> = conn
        .prepare(
            "SELECT volume_id, size_bytes, item_count, is_dir
             FROM entries
             WHERE path = ?1 COLLATE NOCASE",
        )
        .ok()
        .and_then(|mut s| {
            s.query_map(params![clean], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, i64>(1)?.max(0),
                    r.get::<_, i64>(2)?.max(0),
                    r.get::<_, i64>(3)? != 0,
                ))
            })
            .ok()
            .map(|rows| rows.flatten().collect())
        })
        .unwrap_or_default();

    let escaped_prefix = escape_sqlite_like(&clean.to_lowercase());
    let prefix = format!("{escaped_prefix}\\%");

    let Ok(tx) = conn.transaction() else {
        return;
    };
    let _ = tx.execute(
        "DELETE FROM entries WHERE path = ?1 COLLATE NOCASE OR lower(path) LIKE ?2 ESCAPE '^'",
        params![clean, prefix],
    );

    if !target_meta.is_empty() {
        if let Ok(mut upd) = tx.prepare(
            "UPDATE entries
             SET size_bytes = MAX(0, size_bytes - ?1),
                 item_count = MAX(0, item_count - ?2)
             WHERE volume_id = ?3 AND path = ?4 COLLATE NOCASE AND is_dir = 1",
        ) {
            for (vid, delta_bytes, delta_items, is_dir) in target_meta {
                let item_dec = if is_dir {
                    delta_items.saturating_add(1)
                } else {
                    delta_items.max(1)
                };
                let mut cur = Path::new(&clean).parent();
                while let Some(anc) = cur {
                    let anc_str = anc.to_string_lossy().trim_end_matches('\\').to_string();
                    if anc_str.is_empty() || anc_str.len() <= 2 {
                        break;
                    }
                    let _ = upd.execute(params![delta_bytes, item_dec, vid, anc_str]);
                    cur = anc.parent();
                }
            }
        }
    }
    let _ = tx.commit();
}

pub fn query_inaccessible_summary(drive_root: &str) -> (usize, Vec<String>, Option<String>) {
    let norm_root = normalize_drive_root(drive_root);
    let Ok(conn) = open_index_db(&default_index_db_path()) else {
        return (0, vec![], None);
    };
    let vol: Option<(String, Option<String>)> = conn
        .query_row(
            "SELECT volume_id, last_indexed_at FROM volumes WHERE root_path = ?1 COLLATE NOCASE LIMIT 1",
            params![norm_root],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .ok();
    let Some((vid, indexed_at)) = vol else {
        return (0, vec![], None);
    };
    let count: usize = conn
        .query_row(
            "SELECT COUNT(*) FROM inaccessible_dirs WHERE volume_id = ?1",
            params![vid],
            |r| r.get::<_, i64>(0),
        )
        .unwrap_or(0) as usize;
    let mut sample = Vec::new();
    if let Ok(mut stmt) = conn
        .prepare("SELECT path FROM inaccessible_dirs WHERE volume_id = ?1 LIMIT 8")
    {
        if let Ok(rows) = stmt.query_map(params![vid], |r| r.get::<_, String>(0)) {
            sample = rows.flatten().collect();
        }
    }
    (count, sample, indexed_at)
}

fn format_report_bytes(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = KB * 1024.0;
    const GB: f64 = MB * 1024.0;
    let b = bytes as f64;
    if b >= GB || (b >= MB && (b / MB).round() >= 1024.0) {
        format!("{:.2} GB", b / GB)
    } else if b >= MB {
        format!("{:.1} MB", b / MB)
    } else if b >= KB {
        format!("{:.0} KB", b / KB)
    } else {
        format!("{bytes} B")
    }
}

/// Builds a human-readable plain-text Space Report (`SpaceReport.txt`) with an indented folder tree
/// (depth <= 5, >= 500 MB) and the top 40 largest files with full paths and virtual disk annotations.
pub fn build_space_tree_report_text(
    conn: &Connection,
    drive_root: &str,
    root_path: &str,
    total_bytes: u64,
    free_bytes: u64,
) -> String {
    let mut out = String::new();
    let now_str = Utc::now().format("%Y-%m-%d %H:%M UTC");
    let used = total_bytes.saturating_sub(free_bytes);
    out.push_str(&format!("WinMedic Space Report · {root_path} · {now_str}\n"));
    if total_bytes > 0 {
        out.push_str(&format!(
            "{} used of {}, {} free\n",
            format_report_bytes(used),
            format_report_bytes(total_bytes),
            format_report_bytes(free_bytes)
        ));
    }
    out.push_str("Folders shown down to 5 levels (>= 500 MB) + Top 40 largest files.\n\n");

    out.push_str("Biggest Folders\n---------------\n");
    const MIN_FOLDER_BYTES: u64 = 500 * 1024 * 1024;
    let mut stack: Vec<(String, usize)> = vec![(root_path.to_string(), 0)];
    let mut written_dirs = 0usize;
    while let Some((parent, depth)) = stack.pop() {
        if depth >= 5 || written_dirs >= 250 {
            continue;
        }
        let mut stmt = match conn.prepare(
            "SELECT path, size_bytes FROM entries
             WHERE drive_root = ?1 AND parent_path = ?2 COLLATE NOCASE AND is_dir = 1 AND size_bytes >= ?3
             ORDER BY size_bytes DESC LIMIT 30",
        ) {
            Ok(s) => s,
            Err(_) => break,
        };
        let rows: Vec<(String, u64)> = stmt
            .query_map(params![drive_root, parent, MIN_FOLDER_BYTES as i64], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?.max(0) as u64))
            })
            .ok()
            .into_iter()
            .flatten()
            .flatten()
            .collect();
        for (p, sz) in &rows {
            let indent = "  ".repeat(depth);
            out.push_str(&format!("{:>10}  {indent}{p}\n", format_report_bytes(*sz)));
            written_dirs += 1;
        }
        for (p, _) in rows.into_iter().rev() {
            stack.push((p, depth + 1));
        }
    }

    out.push_str("\nBiggest Files\n-------------\n");
    let wsl_bases = crate::utils::disk_label::load_wsl_distro_bases();
    let norm_prefix = format!(
        "{}\\",
        root_path.trim().trim_end_matches('\\')
    );
    if let Ok(mut stmt) = conn.prepare(
        "SELECT path, size_bytes FROM entries
         WHERE drive_root = ?1 AND is_dir = 0 AND path LIKE ?2 ESCAPE '^' COLLATE NOCASE
         ORDER BY size_bytes DESC LIMIT 40",
    ) {
        let pat = format!("{}%", escape_sqlite_like(&norm_prefix));
        if let Ok(rows) = stmt.query_map(params![drive_root, pat], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?.max(0) as u64))
        }) {
            for (p, sz) in rows.flatten() {
                let tag = crate::utils::disk_label::describe_virtual_disk_with_list(&p, &wsl_bases)
                    .map(|(en, _)| format!("  [{en}]"))
                    .unwrap_or_default();
                out.push_str(&format!("{:>10}  {p}{tag}\n", format_report_bytes(sz)));
            }
        }
    }
    out
}

/// Exports the current explorer directory listing to CSV, JSON, or plain-text Tree Report (`txt`)
/// in `%LOCALAPPDATA%\WinMedic\reports`.
pub fn export_explorer_view(
    drive_root: &str,
    target_path: Option<&str>,
    format: &str,
) -> Result<String, String> {
    let report = browse_explorer_node(drive_root, target_path)?;
    let dir = app_data_dir().join("reports");
    fs::create_dir_all(&dir).map_err(|e| format!("Failed creating reports dir: {e}"))?;
    let stamp = Utc::now().format("%Y%m%d_%H%M%S");

    let (ext, content) = if format.eq_ignore_ascii_case("txt") {
        let conn = open_index_db(&default_index_db_path())?;
        let norm_drive = normalize_drive_root(drive_root);
        let (total, free) = get_drive_space(&norm_drive);
        let text = build_space_tree_report_text(
            &conn,
            &norm_drive,
            &report.current_path,
            total,
            free,
        );
        ("txt", text)
    } else if format.eq_ignore_ascii_case("csv") {
        let mut lines = vec!["Name,Path,Type,SizeBytes,Items,Bucket".to_string()];
        for c in &report.children {
            let safe_name = c.name.replace('"', "\"\"");
            let safe_path = c.path.replace('"', "\"\"");
            lines.push(format!(
                "\"{safe_name}\",\"{safe_path}\",{},{},{},{}",
                if c.is_dir { "Folder" } else { "File" },
                c.size_bytes,
                c.item_count,
                c.category_bucket
            ));
        }
        ("csv", lines.join("\n"))
    } else {
        (
            "json",
            serde_json::to_string_pretty(&report)
                .map_err(|e| format!("JSON serialize failed: {e}"))?,
        )
    };

    let out_path = dir.join(format!("WinMedic_Explorer_{stamp}.{ext}"));
    fs::write(&out_path, content).map_err(|e| format!("Failed writing export: {e}"))?;
    let _ = crate::utils::fs_utils::open_in_explorer(&out_path);
    Ok(out_path.to_string_lossy().to_string())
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
    fn test_sqlite_index_build_browse_and_search() {
        let tmp = TestTempDir::new("winmedic_sqlite_idx");
        let root = tmp.0.join("DriveRoot");
        let proj = root.join("Projects\\demo");
        fs::create_dir_all(&proj).unwrap();
        // Write a 2MB file so it passes MIN_FILE_BYTES_TO_STORE
        fs::write(proj.join("bundle.bin"), vec![1u8; 2 * 1024 * 1024]).unwrap();
        fs::write(root.join("readme.txt"), b"small").unwrap();

        let db = tmp.0.join("test_idx.sqlite");
        let vol = VolumeInfo {
            volume_id: "vol_test".to_string(),
            root_path: root.to_string_lossy().to_string(),
            label: "TestDrive".to_string(),
            file_system: "NTFS".to_string(),
            total_bytes: 100_000_000,
            free_bytes: 80_000_000,
            is_fixed: true,
            is_connected: true,
            is_read_only: false,
            last_indexed_at: None,
        };

        let stats = build_disk_index_into(&db, &root, &vol).unwrap();
        assert!(stats.indexed_dirs >= 3);
        assert_eq!(stats.indexed_files, 2);

        let root_node =
            browse_explorer_node_in(&db, &root.to_string_lossy(), None).unwrap();
        assert!(root_node
            .children
            .iter()
            .any(|c| c.name == "Projects" && c.size_bytes >= 2 * 1024 * 1024));

        let hits = search_disk_index_in(&db, &root.to_string_lossy(), "bundle", 20).unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].name, "bundle.bin");
    }

    #[test]
    fn test_sqlite_like_escaping_and_targeted_invalidation() {
        assert_eq!(escape_sqlite_like("my_proj%1^a"), "my^_proj^%1^^a");

        let tmp = TestTempDir::new("winmedic_like_esc");
        let root = tmp.0.join("DriveRoot");
        let dir_underscore = root.join("my_app");
        let dir_similar = root.join("myXapp");
        fs::create_dir_all(&dir_underscore).unwrap();
        fs::create_dir_all(&dir_similar).unwrap();
        fs::write(dir_underscore.join("a.bin"), vec![1u8; 2 * 1024 * 1024]).unwrap();
        fs::write(dir_similar.join("b.bin"), vec![2u8; 2 * 1024 * 1024]).unwrap();

        let db = tmp.0.join("like_idx.sqlite");
        let vol = VolumeInfo {
            volume_id: "vol_like".to_string(),
            root_path: root.to_string_lossy().to_string(),
            label: "LikeDrive".to_string(),
            file_system: "NTFS".to_string(),
            total_bytes: 100_000_000,
            free_bytes: 80_000_000,
            is_fixed: true,
            is_connected: true,
            is_read_only: false,
            last_indexed_at: None,
        };
        build_disk_index_into(&db, &root, &vol).unwrap();

        // Searching with literal `_` MUST match `my_app` and NOT `myXapp`!
        let hits = search_disk_index_in(&db, &root.to_string_lossy(), "my_app", 20).unwrap();
        assert!(hits.iter().any(|h| h.name == "my_app"));
        assert!(!hits.iter().any(|h| h.name == "myXapp"));

        // Invalidating `my_app` (even with trailing slash) MUST NOT delete `myXapp`!
        let target_with_slash = format!("{}\\", dir_underscore.to_string_lossy());
        invalidate_path_in_index_db(&db, &target_with_slash);

        let root_node = browse_explorer_node_in(&db, &root.to_string_lossy(), None).unwrap();
        assert!(!root_node.children.iter().any(|c| c.name == "my_app"));
        assert!(root_node.children.iter().any(|c| c.name == "myXapp"));
    }

    #[test]
    fn test_build_breadcrumbs_non_ascii_safe() {
        let crumbs = build_breadcrumbs(r"C:\", r"C:\İSTANBUL\Docs");
        assert_eq!(crumbs.len(), 3);
        assert_eq!(crumbs[1].name, "İSTANBUL");
        assert_eq!(crumbs[2].name, "Docs");

        let crumbs_lower = build_breadcrumbs(r"C:\", r"c:\İSTANBUL");
        assert_eq!(crumbs_lower.len(), 2);
        assert_eq!(crumbs_lower[1].name, "İSTANBUL");
    }

    #[test]
    fn test_invalidate_path_decrements_ancestor_sizes() {
        let tmp = TestTempDir::new("winmedic_anc_dec");
        let root = tmp.0.join("DriveRoot");
        let child_dir = root.join("Workspace\\sub");
        fs::create_dir_all(&child_dir).unwrap();
        let big_file = child_dir.join("payload.bin");
        let keep_file = child_dir.join("keep.bin");
        fs::write(&big_file, vec![1u8; 2 * 1024 * 1024]).unwrap();
        fs::write(&keep_file, vec![2u8; 2 * 1024 * 1024]).unwrap();

        let db = tmp.0.join("anc_idx.sqlite");
        let vol = VolumeInfo {
            volume_id: "vol_anc".to_string(),
            root_path: root.to_string_lossy().to_string(),
            label: "AncDrive".to_string(),
            file_system: "NTFS".to_string(),
            total_bytes: 100_000_000,
            free_bytes: 80_000_000,
            is_fixed: true,
            is_connected: true,
            is_read_only: false,
            last_indexed_at: None,
        };
        build_disk_index_into(&db, &root, &vol).unwrap();

        let before = browse_explorer_node_in(&db, &root.to_string_lossy(), None).unwrap();
        let ws_before = before
            .children
            .iter()
            .find(|c| c.name == "Workspace")
            .unwrap()
            .size_bytes;
        assert_eq!(ws_before, 4 * 1024 * 1024);

        invalidate_path_in_index_db(&db, &big_file.to_string_lossy());

        let after = browse_explorer_node_in(&db, &root.to_string_lossy(), None).unwrap();
        let ws_after = after
            .children
            .iter()
            .find(|c| c.name == "Workspace")
            .unwrap()
            .size_bytes;
        assert_eq!(ws_after, 2 * 1024 * 1024);
    }
}
