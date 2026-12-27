pub mod guard;
pub mod ledger;
pub mod process_control;

pub use winmedic_core::safety::{knowledge, verdict};

use crate::models::ActionLogEntry;
use crate::safety::guard::{verify_before_delete, DeleteGateDecision};
use crate::safety::ledger::{append_ledger_batch, record_yearly_recap};
use crate::safety::process_control::snapshot_process_tree;
use crate::safety::verdict::{
    BatchExecuteResult, CleanupBatchRecord, CleanupQueueItem, DeletionMode, OperationItemMessage,
    SafetyVerdict, TrashedItemRecord,
};
use crate::utils::backup::append_action_log;
use crate::utils::cmd_utils::run_silent_with_timeout;
use crate::utils::fs_utils::{
    clean_path_safe, clean_user_selected_path_permanent, deep_clean_temp_path,
    is_allowed_temp_path, is_temp_root_dir, move_dir_contents_to_recycle_bin, move_to_recycle_bin,
    move_user_selected_to_recycle_bin, scan_directory_safe,
};
use chrono::Utc;
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use uuid::Uuid;

fn find_running_from_snapshot(
    process_names: &[String],
    tree: &std::collections::HashMap<u32, crate::safety::process_control::ProcNode>,
) -> Vec<u32> {
    if process_names.is_empty() {
        return Vec::new();
    }
    let targets: HashSet<String> = process_names
        .iter()
        .map(|s| s.trim().to_lowercase())
        .filter(|s| !s.is_empty())
        .collect();
    if targets.is_empty() {
        return Vec::new();
    }
    let mut pids: Vec<u32> = tree
        .values()
        .filter(|n| targets.contains(&n.exe_name.to_lowercase()))
        .map(|n| n.pid)
        .collect();
    pids.sort_unstable();
    pids.dedup();
    pids
}

/// Executes a staged Cleanup Queue through the Delete-Time TOCTOU Re-Verification Gate:
/// - Default route: Windows Recycle Bin (`IFileOperation` + `FOFX_RECYCLEONDELETE`) + Cleanup Ledger (`Put Back`).
/// - Native command route: Verified built-in tool commands (`git worktree remove`, `docker builder prune`).
/// - Permanent route: Only when explicitly opted in by the user.
pub fn execute_cleanup_queue(items: &[CleanupQueueItem]) -> BatchExecuteResult {
    execute_cleanup_queue_with_logging(items, true)
}

fn execute_cleanup_queue_with_logging(
    items: &[CleanupQueueItem],
    persist_global_logs: bool,
) -> BatchExecuteResult {
    let batch_id = Uuid::new_v4().to_string();
    let now = Utc::now().to_rfc3339();

    let mut freed_bytes = 0u64;
    let mut trashed_bytes = 0u64;
    let mut succeeded_count = 0usize;
    let mut skipped_count = 0usize;
    let mut permanent_count = 0usize;
    let mut trashed_count = 0usize;
    let mut messages = Vec::new();
    let mut trashed_records = Vec::new();

    for item in items {
        if matches!(item.verdict, SafetyVerdict::Protected { .. }) {
            skipped_count += 1;
            messages.push(OperationItemMessage {
                path: item.path.clone(),
                ok: false,
                reason_en: "Protected item cannot be removed.".to_string(),
                reason_fa: "مورد محافظت‌شده قابل حذف نیست.".to_string(),
            });
            continue;
        }

        // Native command path (e.g. git worktree remove, docker builder prune)
        // NEVER fall through to RecycleBin if native_command is missing!
        if item.deletion_mode == DeletionMode::NativeCommand {
            let Some(ref cmd) = item.native_command else {
                skipped_count += 1;
                messages.push(OperationItemMessage {
                    path: item.path.clone(),
                    ok: false,
                    reason_en: "Native cleanup command missing — aborted for safety.".to_string(),
                    reason_fa: "دستور بومی پاکسازی مشخص نشده بود — برای ایمنی لغو شد.".to_string(),
                });
                continue;
            };
            let exec = run_verified_native_cleanup(cmd, &item.path);
            match exec {
                Ok((en, fa)) => {
                    freed_bytes = freed_bytes.saturating_add(item.size_bytes);
                    succeeded_count += 1;
                    permanent_count += 1;
                    messages.push(OperationItemMessage {
                        path: item.path.clone(),
                        ok: true,
                        reason_en: en,
                        reason_fa: fa,
                    });
                }
                Err((en, fa)) => {
                    skipped_count += 1;
                    messages.push(OperationItemMessage {
                        path: item.path.clone(),
                        ok: false,
                        reason_en: en,
                        reason_fa: fa,
                    });
                }
            }
            continue;
        }

        // Delete-Time TOCTOU owning-process check for ALL items (both scan-time QuitFirst AND
        // knowledge_id -> owning_processes, protecting directory caches even if launched after scan!).
        let mut owning_procs: Vec<String> = Vec::new();
        let mut owner_label = item.label.clone();
        if let SafetyVerdict::QuitFirst {
            ref app_name,
            ref process_names,
            ..
        } = item.verdict
        {
            owner_label = app_name.clone();
            owning_procs.extend(process_names.iter().cloned());
        }
        if let Some(kb) = item.knowledge_id.as_deref().and_then(knowledge::lookup) {
            if !kb.owning_processes.is_empty() {
                if owner_label.is_empty() {
                    owner_label = kb.name_en.clone();
                }
                owning_procs.extend(kb.owning_processes.iter().cloned());
            }
        }
        if !owning_procs.is_empty() {
            let live_tree = snapshot_process_tree();
            if !find_running_from_snapshot(&owning_procs, &live_tree).is_empty() {
                skipped_count += 1;
                messages.push(OperationItemMessage {
                    path: item.path.clone(),
                    ok: false,
                    reason_en: format!("Skipped: {owner_label} is currently running. Quit it first."),
                    reason_fa: format!("رد شد: برنامه {owner_label} در حال اجراست. ابتدا آن را ببندید."),
                });
                continue;
            }
        }

        let target = Path::new(&item.path);
        // Allow user-selected files (Large Files / Duplicates / Disk Explorer / App Caches / Apps / Dev & AI)
        // while STILL enforcing all system roots, profile roots, symlinks/junctions, ignore list & open locks.
        let allow_user_selected = matches!(
            item.source_tab.as_str(),
            "large_files"
                | "duplicates"
                | "explorer"
                | "disk_explorer"
                | "apps"
                | "dev_ai"
                | "drag_drop"
                | "caches"
                | "app_caches"
        );

        match verify_before_delete(target, allow_user_selected, true) {
            DeleteGateDecision::Block {
                reason_en,
                reason_fa,
                ..
            } => {
                skipped_count += 1;
                messages.push(OperationItemMessage {
                    path: item.path.clone(),
                    ok: false,
                    reason_en,
                    reason_fa,
                });
                continue;
            }
            DeleteGateDecision::Allow => {}
        }

        let measured_size = if item.size_bytes > 0 {
            item.size_bytes
        } else if target.is_file() {
            fs::metadata(target).map(|m| m.len()).unwrap_or(0)
        } else {
            scan_directory_safe(target, Some(4), 1).total_bytes
        };

        // Root cache/temp folders (e.g. %TEMP%, GPU shader cache) must clean their CONTENTS safely
        // without ever deleting or moving the root directory itself!
        let clean_contents_only = target.is_dir()
            && (is_temp_root_dir(target)
                || item.category == "system_temp"
                || item.id.starts_with("cache_user_temp")
                || item.id.starts_with("cache_gpu_shaders"));

        match item.deletion_mode {
            DeletionMode::RecycleBin => {
                if clean_contents_only {
                    let outcome = move_dir_contents_to_recycle_bin(target, allow_user_selected);
                    if !outcome.trashed.is_empty() {
                        let n_trashed = outcome.trashed.len();
                        freed_bytes = freed_bytes.saturating_add(outcome.freed_bytes);
                        trashed_bytes = trashed_bytes.saturating_add(outcome.freed_bytes);
                        succeeded_count += 1;
                        trashed_count += n_trashed;
                        for ch in outcome.trashed {
                            trashed_records.push(TrashedItemRecord {
                                id: Uuid::new_v4().to_string(),
                                original_path: ch.path,
                                label: ch.label,
                                size_bytes: ch.size_bytes,
                                is_dir: ch.is_dir,
                                trashed_at: Utc::now().to_rfc3339(),
                                restored: false,
                            });
                        }
                        let (en, fa) = if outcome.skipped_count > 0 {
                            (
                                format!(
                                    "Moved {n_trashed} item(s) inside folder to Recycle Bin ({} locked/in-use skipped; root folder preserved).",
                                    outcome.skipped_count
                                ),
                                format!(
                                    "{n_trashed} مورد داخل پوشه به سطل بازیافت منتقل شد ({} مورد قفل رد شد؛ پوشه اصلی حفظ شد).",
                                    outcome.skipped_count
                                ),
                            )
                        } else {
                            (
                                format!(
                                    "Moved {n_trashed} item(s) inside folder to Recycle Bin (root folder preserved)."
                                ),
                                format!(
                                    "{n_trashed} مورد داخل پوشه به سطل بازیافت منتقل شد (پوشه اصلی حفظ شد)."
                                ),
                            )
                        };
                        messages.push(OperationItemMessage {
                            path: item.path.clone(),
                            ok: true,
                            reason_en: en,
                            reason_fa: fa,
                        });
                    } else if outcome.skipped_count == 0 && outcome.errors.is_empty() {
                        messages.push(OperationItemMessage {
                            path: item.path.clone(),
                            ok: true,
                            reason_en: "Folder was already empty.".to_string(),
                            reason_fa: "پوشه از قبل خالی بود.".to_string(),
                        });
                    } else {
                        skipped_count += 1;
                        messages.push(OperationItemMessage {
                            path: item.path.clone(),
                            ok: false,
                            reason_en: outcome
                                .errors
                                .first()
                                .cloned()
                                .unwrap_or_else(|| "All items inside folder were locked/in-use.".to_string()),
                            reason_fa: "تمام موارد داخل پوشه در حال استفاده/قفل بودند.".to_string(),
                        });
                    }
                } else {
                    let trash_res = if allow_user_selected {
                        move_user_selected_to_recycle_bin(target)
                    } else {
                        move_to_recycle_bin(target)
                    };
                    match trash_res {
                        Ok(()) => {
                            freed_bytes = freed_bytes.saturating_add(measured_size);
                            trashed_bytes = trashed_bytes.saturating_add(measured_size);
                            succeeded_count += 1;
                            trashed_count += 1;
                            trashed_records.push(TrashedItemRecord {
                                id: Uuid::new_v4().to_string(),
                                original_path: item.path.clone(),
                                label: item.label.clone(),
                                size_bytes: measured_size,
                                is_dir: item.is_dir,
                                trashed_at: Utc::now().to_rfc3339(),
                                restored: false,
                            });
                            messages.push(OperationItemMessage {
                                path: item.path.clone(),
                                ok: true,
                                reason_en: "Moved to Recycle Bin (recoverable via Put Back).".to_string(),
                                reason_fa: "به سطل بازیافت منتقل شد (قابل بازگردانی با دکمه Put Back).".to_string(),
                            });
                        }
                        Err((_, err)) => {
                            skipped_count += 1;
                            messages.push(OperationItemMessage {
                                path: item.path.clone(),
                                ok: false,
                                reason_en: format!("Could not move to Recycle Bin: {err}"),
                                reason_fa: format!("انتقال به سطل بازیافت ناموفق بود: {err}"),
                            });
                        }
                    }
                }
            }
            DeletionMode::Permanent => {
                if clean_contents_only && is_allowed_temp_path(target) {
                    let deep = deep_clean_temp_path(target, true, false);
                    if deep.removed_count > 0 || deep.removed_dirs > 0 {
                        freed_bytes = freed_bytes.saturating_add(deep.freed_bytes);
                        succeeded_count += 1;
                        permanent_count += 1;
                        let (en, fa) = if deep.skipped_count > 0 {
                            (
                                format!(
                                    "Permanently cleaned {} temp file(s) ({} locked/in-use skipped; root folder preserved).",
                                    deep.removed_count, deep.skipped_count
                                ),
                                format!(
                                    "{} فایل تمپ به‌طور دائمی پاکسازی شد ({} مورد قفل رد شد؛ پوشه اصلی حفظ شد).",
                                    deep.removed_count, deep.skipped_count
                                ),
                            )
                        } else {
                            (
                                format!(
                                    "Permanently cleaned {} temp file(s) (root folder preserved).",
                                    deep.removed_count
                                ),
                                format!(
                                    "{} فایل تمپ به‌طور دائمی پاکسازی شد (پوشه اصلی حفظ شد).",
                                    deep.removed_count
                                ),
                            )
                        };
                        messages.push(OperationItemMessage {
                            path: item.path.clone(),
                            ok: true,
                            reason_en: en,
                            reason_fa: fa,
                        });
                    } else {
                        skipped_count += 1;
                        messages.push(OperationItemMessage {
                            path: item.path.clone(),
                            ok: false,
                            reason_en: deep
                                .errors
                                .first()
                                .cloned()
                                .unwrap_or_else(|| "All temp files were locked and skipped.".to_string()),
                            reason_fa: "همه فایل‌های موقت قفل بودند و رد شدند.".to_string(),
                        });
                    }
                } else {
                    let outcome = if allow_user_selected {
                        clean_user_selected_path_permanent(target, clean_contents_only)
                    } else {
                        clean_path_safe(target, clean_contents_only)
                    };
                    if outcome.removed_count > 0 {
                        let fully_clean = outcome.errors.is_empty() && outcome.skipped_count == 0;
                        let actual = if fully_clean {
                            outcome.freed_bytes.max(measured_size)
                        } else {
                            outcome.freed_bytes
                        };
                        freed_bytes = freed_bytes.saturating_add(actual);
                        succeeded_count += 1;
                        permanent_count += 1;
                        let (en, fa) = if fully_clean {
                            (
                                "Permanently removed as requested.".to_string(),
                                "به‌طور دائمی مطابق درخواست حذف شد.".to_string(),
                            )
                        } else {
                            (
                                format!(
                                    "Partially removed ({} file(s) deleted, {} locked/skipped).",
                                    outcome.removed_count, outcome.skipped_count
                                ),
                                format!(
                                    "حذف نسبی انجام شد ({} فایل پاک شد، {} مورد قفل/رد شد).",
                                    outcome.removed_count, outcome.skipped_count
                                ),
                            )
                        };
                        messages.push(OperationItemMessage {
                            path: item.path.clone(),
                            ok: true,
                            reason_en: en,
                            reason_fa: fa,
                        });
                    } else {
                        skipped_count += 1;
                        messages.push(OperationItemMessage {
                            path: item.path.clone(),
                            ok: false,
                            reason_en: outcome
                                .errors
                                .first()
                                .cloned()
                                .unwrap_or_else(|| "Some files were locked and skipped.".to_string()),
                            reason_fa: "برخی فایل‌ها قفل بودند و رد شدند.".to_string(),
                        });
                    }
                }
            }
            DeletionMode::NativeCommand => {
                // Handled above before filesystem deletion gate
                unreachable!("NativeCommand handled before filesystem branch");
            }
        }
    }

    let primary_cat = items
        .first()
        .map(|i| i.category.clone())
        .unwrap_or_else(|| "cleanup".to_string());

    if persist_global_logs {
        if !trashed_records.is_empty() {
            append_ledger_batch(CleanupBatchRecord {
                batch_id: batch_id.clone(),
                timestamp: now.clone(),
                category: primary_cat.clone(),
                total_bytes: trashed_bytes,
                items: trashed_records,
                restored_count: 0,
            });
        }

        if succeeded_count > 0 {
            record_yearly_recap(&primary_cat, freed_bytes, succeeded_count);
        }

        append_action_log(ActionLogEntry {
            id: batch_id.clone(),
            timestamp: now,
            action_type: "fix".to_string(),
            summary_en: format!(
                "Cleanup Dock: {succeeded_count} item(s) cleaned ({trashed_count} to Recycle Bin), {:.1} MB freed",
                freed_bytes as f64 / (1024.0 * 1024.0)
            ),
            summary_fa: format!(
                "سبد پاکسازی: {succeeded_count} مورد پاکسازی شد ({trashed_count} به سطل بازیافت)، {:.1} مگابایت آزاد شد",
                freed_bytes as f64 / (1024.0 * 1024.0)
            ),
            success: succeeded_count > 0 || skipped_count == 0,
            freed_bytes,
            items_affected: succeeded_count,
            details: messages
                .iter()
                .map(|m| format!("[{}] {} — {}", if m.ok { "OK" } else { "SKIP" }, m.path, m.reason_en))
                .collect::<Vec<_>>()
                .join("\n"),
        });
    }

    BatchExecuteResult {
        batch_id,
        freed_bytes,
        succeeded_count,
        skipped_count,
        permanent_count,
        trashed_count,
        messages,
    }
}

/// Whitelisted native tool cleanup commands — never executes arbitrary shell strings.
fn run_verified_native_cleanup(cmd_tag: &str, target_path: &str) -> Result<(String, String), (String, String)> {
    match cmd_tag {
        "docker_builder_prune" => {
            let res = run_silent_with_timeout("docker", &["builder", "prune", "-f"], 60_000)
                .map_err(|e| (e.clone(), format!("خطا در اجرای Docker: {e}")))?;
            if res.success {
                Ok((
                    "Docker build cache pruned safely (volumes untouched).".to_string(),
                    "کش بیلد Docker با موفقیت پاکسازی شد (Volumeها دست‌نخورده ماندند).".to_string(),
                ))
            } else {
                Err((
                    format!("Docker prune failed: {}", res.stderr.trim()),
                    format!("خطای Docker: {}", res.stderr.trim()),
                ))
            }
        }
        "docker_image_prune" => {
            let res = run_silent_with_timeout("docker", &["image", "prune", "-f"], 60_000)
                .map_err(|e| (e.clone(), format!("خطا در اجرای Docker: {e}")))?;
            if res.success {
                Ok((
                    "Dangling Docker images pruned safely.".to_string(),
                    "ایمیج‌های بلااستفاده Docker پاکسازی شدند.".to_string(),
                ))
            } else {
                Err((
                    format!("Docker image prune failed: {}", res.stderr.trim()),
                    format!("خطای Docker: {}", res.stderr.trim()),
                ))
            }
        }
        "git_worktree_remove" => {
            // Resolve main repository root from `<worktree>/.git` (`gitdir: <repo>/.git/worktrees/<name>`)
            // so `git.exe` does NOT hold a CWD handle on `target_path` while deleting it on Windows!
            let wt = Path::new(target_path);
            let repo_cwd = resolve_main_repo_for_worktree(wt)
                .unwrap_or_else(|| wt.parent().unwrap_or(wt).to_path_buf());
            let repo_cwd_str = repo_cwd.to_string_lossy().to_string();
            let res = run_silent_with_timeout(
                "git",
                &["-C", &repo_cwd_str, "worktree", "remove", "--", target_path],
                20_000,
            )
            .map_err(|e| (e.clone(), format!("خطا در حذف Git worktree: {e}")))?;
            if res.success {
                Ok((
                    "Git worktree removed cleanly (branch preserved).".to_string(),
                    "Worktree با موفقیت حذف شد (شاخه Git حفظ شد).".to_string(),
                ))
            } else {
                Err((
                    format!("Git worktree remove failed: {}", res.stderr.trim()),
                    format!("حذف Worktree ناموفق بود: {}", res.stderr.trim()),
                ))
            }
        }
        tag if tag.starts_with("ollama_rm:") => {
            let model = tag.trim_start_matches("ollama_rm:").trim();
            let valid_model = !model.is_empty()
                && model.len() <= 160
                && model
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | ':' | '/' | '-'));
            if !valid_model {
                return Err((
                    format!("Invalid Ollama model identifier: {model}"),
                    format!("شناسه نامعتبر مدل Ollama: {model}"),
                ));
            }
            let res = run_silent_with_timeout("ollama", &["rm", model], 60_000)
                .map_err(|e| (e.clone(), format!("خطا در اجرای Ollama: {e}")))?;
            if res.success {
                Ok((
                    format!("Removed Ollama model '{model}' safely (shared blobs kept for other models)."),
                    format!("مدل Ollama «{model}» با ایمنی حذف شد (بلاب‌های اشتراکی سایر مدل‌ها حفظ شدند)."),
                ))
            } else {
                Err((
                    format!("ollama rm failed: {}", res.stderr.trim()),
                    format!("حذف مدل Ollama ناموفق بود: {}", res.stderr.trim()),
                ))
            }
        }
        _ => Err((
            format!("Unsupported native cleanup tag: {cmd_tag}"),
            format!("دستور بومی نامعتبر: {cmd_tag}"),
        )),
    }
}

fn resolve_main_repo_for_worktree(worktree_path: &Path) -> Option<PathBuf> {
    let dot_git = worktree_path.join(".git");
    if !dot_git.is_file() {
        return None;
    }
    let content = fs::read_to_string(&dot_git).ok()?;
    let gitdir_raw = content
        .lines()
        .find_map(|l| l.trim().strip_prefix("gitdir:"))?
        .trim();
    let gitdir = {
        let p = PathBuf::from(gitdir_raw);
        if p.is_absolute() {
            p
        } else {
            worktree_path.join(p)
        }
    };
    // `<main_repo>/.git/worktrees/<name>` -> walk up 3 parents to `<main_repo>`
    let worktrees_dir = gitdir.parent()?;
    if worktrees_dir
        .file_name()
        .map(|n| n.eq_ignore_ascii_case("worktrees"))
        .unwrap_or(false)
    {
        let main_dot_git = worktrees_dir.parent()?;
        return main_dot_git.parent().map(Path::to_path_buf);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::safety::verdict::{CleanupQueueItem, DeletionMode, SafetyVerdict};
    use uuid::Uuid;

    #[test]
    fn test_ollama_rm_rejects_shell_metacharacters() {
        let err = run_verified_native_cleanup("ollama_rm:llama3; whoami", "ollama://llama3")
            .expect_err("must reject invalid model chars");
        assert!(err.0.contains("Invalid Ollama model identifier"));

        let err2 = run_verified_native_cleanup("ollama_rm:", "ollama://")
            .expect_err("must reject empty model name");
        assert!(err2.0.contains("Invalid Ollama model identifier"));
    }

    #[test]
    fn test_allow_user_selected_tabs_accepted_by_cleanup_queue() {
        // Create temp files for app_caches, disk_explorer, and duplicates and verify
        // execute_cleanup_queue accepts them cleanly without touching user AppData logs!
        let tmp = std::env::temp_dir().join(format!("winmedic_qtabs_{}", Uuid::new_v4()));
        std::fs::create_dir_all(&tmp).unwrap();
        let mut items = Vec::new();
        for (idx, tab) in ["app_caches", "disk_explorer", "duplicates"].iter().enumerate() {
            let fp = tmp.join(format!("sample_{idx}.tmp"));
            std::fs::write(&fp, b"winmedic test payload").unwrap();
            items.push(CleanupQueueItem {
                id: format!("t_{idx}"),
                path: fp.to_string_lossy().to_string(),
                label: format!("sample_{idx}.tmp"),
                size_bytes: 21,
                category: (*tab).to_string(),
                verdict: SafetyVerdict::Safe,
                knowledge_id: None,
                deletion_mode: DeletionMode::Permanent,
                native_command: None,
                is_dir: false,
                source_tab: (*tab).to_string(),
                row_note_en: None,
                row_note_fa: None,
            });
        }

        let res = execute_cleanup_queue_with_logging(&items, false);
        assert_eq!(res.succeeded_count, 3, "messages: {:?}", res.messages);
        assert_eq!(res.skipped_count, 0);
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_native_command_none_never_falls_through_to_recycle_bin() {
        let tmp = std::env::temp_dir().join(format!("winmedic_native_none_{}", Uuid::new_v4()));
        std::fs::create_dir_all(&tmp).unwrap();
        let fp = tmp.join("precious.txt");
        std::fs::write(&fp, b"must survive").unwrap();

        let item = CleanupQueueItem {
            id: "native_missing".to_string(),
            path: fp.to_string_lossy().to_string(),
            label: "precious.txt".to_string(),
            size_bytes: 12,
            category: "dev_ai".to_string(),
            verdict: SafetyVerdict::Safe,
            knowledge_id: None,
            deletion_mode: DeletionMode::NativeCommand,
            native_command: None,
            is_dir: false,
            source_tab: "dev_ai".to_string(),
            row_note_en: None,
            row_note_fa: None,
        };

        let res = execute_cleanup_queue_with_logging(&[item], false);
        assert_eq!(res.succeeded_count, 0);
        assert_eq!(res.skipped_count, 1);
        assert!(fp.exists(), "File must NOT be recycled when native_command is None");
        let _ = std::fs::remove_dir_all(&tmp);
    }
}
