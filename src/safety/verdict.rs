use serde::{Deserialize, Serialize};
use std::collections::HashMap;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SafetyVerdict {
    Safe,
    QuitFirst {
        app_name: String,
        process_names: Vec<String>,
        pids: Vec<u32>,
    },
    CheckFirst {
        reason_en: String,
        reason_fa: String,
    },
    Protected {
        reason_en: String,
        reason_fa: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum DeletionMode {
    RecycleBin,
    Permanent,
    NativeCommand,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CleanupQueueItem {
    pub id: String,
    pub path: String,
    pub label: String,
    pub size_bytes: u64,
    pub category: String,
    pub verdict: SafetyVerdict,
    #[serde(default)]
    pub knowledge_id: Option<String>,
    pub deletion_mode: DeletionMode,
    #[serde(default)]
    pub native_command: Option<String>,
    pub is_dir: bool,
    pub source_tab: String,
    #[serde(default)]
    pub row_note_en: Option<String>,
    #[serde(default)]
    pub row_note_fa: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrashedItemRecord {
    pub id: String,
    pub original_path: String,
    pub label: String,
    pub size_bytes: u64,
    pub is_dir: bool,
    pub trashed_at: String,
    pub restored: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CleanupBatchRecord {
    pub batch_id: String,
    pub timestamp: String,
    pub category: String,
    pub total_bytes: u64,
    pub items: Vec<TrashedItemRecord>,
    pub restored_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OperationItemMessage {
    pub path: String,
    pub ok: bool,
    pub reason_en: String,
    pub reason_fa: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BatchExecuteResult {
    pub batch_id: String,
    pub freed_bytes: u64,
    pub succeeded_count: usize,
    pub skipped_count: usize,
    pub permanent_count: usize,
    pub trashed_count: usize,
    pub messages: Vec<OperationItemMessage>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PutBackResult {
    pub batch_id: String,
    pub restored_count: usize,
    pub skipped_conflict_count: usize,
    pub failed_count: usize,
    pub messages: Vec<OperationItemMessage>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct YearlyRecapStats {
    pub year: i32,
    pub total_freed_bytes: u64,
    pub total_cleanups: usize,
    pub total_items_cleaned: usize,
    pub by_category: HashMap<String, u64>,
    pub by_month: HashMap<String, u64>,
}
