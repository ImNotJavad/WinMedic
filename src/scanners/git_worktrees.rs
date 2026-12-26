use crate::safety::guard::inspect_git_safety;
use crate::safety::verdict::SafetyVerdict;
use crate::utils::cmd_utils::{run_silent_with_timeout, run_silent_with_timeout_in_dir};
use crate::utils::fs_utils::{is_reparse_point, scan_directory_safe};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GitWorktreeItem {
    pub id: String,
    pub repo_root: String,
    pub repo_name: String,
    pub worktree_path: String,
    pub branch: String,
    pub size_bytes: u64,
    pub is_clean: bool,
    pub is_merged: bool,
    pub has_stash: bool,
    pub is_locked: bool,
    pub pr_state: String, // "open" | "merged" | "closed" | "none"
    pub pr_number: Option<u64>,
    pub verdict: SafetyVerdict,
}

fn query_gh_pr_states(repo_root: &Path) -> HashMap<String, (String, u64)> {
    let mut map = HashMap::new();
    let Ok(res) = run_silent_with_timeout_in_dir(
        "gh",
        &[
            "pr",
            "list",
            "--state",
            "all",
            "--limit",
            "30",
            "--json",
            "headRefName,state,number",
        ],
        2500,
        Some(repo_root),
    ) else {
        return map;
    };
    if !res.success {
        return map;
    }
    if let Ok(arr) = serde_json::from_str::<Vec<Value>>(&res.stdout) {
        for item in arr {
            if let (Some(branch), Some(state), Some(num)) = (
                item.get("headRefName").and_then(|v| v.as_str()),
                item.get("state").and_then(|v| v.as_str()),
                item.get("number").and_then(|v| v.as_u64()),
            ) {
                let norm_state = match state.to_uppercase().as_str() {
                    "OPEN" => "open",
                    "MERGED" => "merged",
                    "CLOSED" => "closed",
                    _ => "none",
                };
                map.insert(branch.to_string(), (norm_state.to_string(), num));
            }
        }
    }
    map
}

fn check_branch_merged(repo_root: &Path, branch: &str) -> bool {
    if branch.is_empty() || branch == "HEAD" {
        return false;
    }
    let Some(dir_str) = repo_root.to_str() else {
        return false;
    };
    if let Ok(res) = run_silent_with_timeout("git", &["-C", dir_str, "branch", "--merged"], 2000) {
        if res.success {
            return res
                .stdout
                .lines()
                .any(|l| l.trim().trim_start_matches(['*', '+']).trim() == branch);
        }
    }
    false
}

/// Discovers Git repositories inside project roots and lists secondary Git Worktrees
/// with clean/dirty, stash, lock, merged, and optional GitHub PR state.
pub fn scan_git_worktrees(project_roots: &[PathBuf]) -> Vec<GitWorktreeItem> {
    let mut repos = Vec::new();
    let mut seen_repos = HashSet::new();

    for root in project_roots {
        if !root.exists() || is_reparse_point(root) {
            continue;
        }
        let mut it = WalkDir::new(root)
            .max_depth(3)
            .follow_links(false)
            .into_iter();
        while let Some(ent_res) = it.next() {
            let Ok(ent) = ent_res else { continue };
            if !ent.file_type().is_dir() {
                continue;
            }
            let p = ent.path();
            if p.join(".git").is_dir() {
                let key = p.to_string_lossy().to_lowercase();
                if seen_repos.insert(key) {
                    repos.push(p.to_path_buf());
                }
                it.skip_current_dir();
            }
        }
    }

    let mut out: Vec<GitWorktreeItem> = repos
        .par_iter()
        .flat_map_iter(|repo| {
            let mut local_out = Vec::new();
            let Some(repo_str) = repo.to_str() else {
                return local_out;
            };
            let Ok(res) = run_silent_with_timeout(
                "git",
                &["-C", repo_str, "worktree", "list", "--porcelain"],
                3000,
            ) else {
                return local_out;
            };
            if !res.success {
                return local_out;
            }

            let mut blocks: Vec<(String, String, bool)> = Vec::new();
            let mut cur_path = String::new();
            let mut cur_branch = String::new();
            let mut cur_locked = false;

            for line in res.stdout.lines().chain(std::iter::once("")) {
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    if !cur_path.is_empty() {
                        blocks.push((
                            std::mem::take(&mut cur_path),
                            std::mem::take(&mut cur_branch),
                            cur_locked,
                        ));
                        cur_locked = false;
                    }
                    continue;
                }
                if let Some(p) = trimmed.strip_prefix("worktree ") {
                    cur_path = p.trim().replace('/', "\\");
                } else if let Some(b) = trimmed.strip_prefix("branch refs/heads/") {
                    cur_branch = b.trim().to_string();
                } else if trimmed.starts_with("locked") {
                    cur_locked = true;
                }
            }

            // Only secondary worktrees (skip index 0 which is the main checkout!)
            if blocks.len() <= 1 {
                return local_out;
            }

            let pr_map = query_gh_pr_states(repo);
            let repo_name = repo
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_else(|| repo_str.to_string());

            for (wt_path, branch, is_locked) in blocks.into_iter().skip(1) {
                let wt_p = Path::new(&wt_path);
                let git_safe = inspect_git_safety(wt_p);
                let is_clean = !git_safe.is_dirty && !git_safe.has_active_rebase_or_merge;
                let is_merged = check_branch_merged(repo, &branch);
                let (pr_state, pr_number) = pr_map
                    .get(&branch)
                    .map(|(s, n)| (s.clone(), Some(*n)))
                    .unwrap_or_else(|| ("none".to_string(), None));

                let size_bytes = if wt_p.exists() {
                    scan_directory_safe(wt_p, Some(5), 1).total_bytes
                } else {
                    0
                };

                let verdict =
                    if is_locked || git_safe.has_index_lock || git_safe.has_active_rebase_or_merge {
                        SafetyVerdict::Protected {
                            reason_en: "Worktree is locked or has an active Git rebase/merge in progress."
                                .to_string(),
                            reason_fa: "این Worktree قفل است یا عملیات rebase/merge فعال دارد.".to_string(),
                        }
                    } else if !is_clean || git_safe.has_stash {
                        SafetyVerdict::CheckFirst {
                            reason_en: "Has uncommitted changes or Git stash entries — review before removing."
                                .to_string(),
                            reason_fa: "تغییرات کامیت‌نشده یا stash دارد — پیش از حذف بررسی کنید.".to_string(),
                        }
                    } else if is_merged || pr_state == "merged" || pr_state == "closed" {
                        SafetyVerdict::Safe
                    } else {
                        SafetyVerdict::CheckFirst {
                            reason_en: "Clean worktree, but branch is not yet merged (Git branch stays preserved)."
                                .to_string(),
                            reason_fa: "Worktree تمیز است اما شاخه هنوز مرج نشده (خود شاخه Git حفظ می‌شود)."
                                .to_string(),
                        }
                    };

                local_out.push(GitWorktreeItem {
                    id: String::new(),
                    repo_root: repo_str.to_string(),
                    repo_name: repo_name.clone(),
                    worktree_path: wt_path,
                    branch: if branch.is_empty() {
                        "detached HEAD".to_string()
                    } else {
                        branch
                    },
                    size_bytes,
                    is_clean,
                    is_merged,
                    has_stash: git_safe.has_stash,
                    is_locked,
                    pr_state,
                    pr_number,
                    verdict,
                });
            }
            local_out
        })
        .collect();

    out.sort_by_key(|a| std::cmp::Reverse(a.size_bytes));
    for (idx, item) in out.iter_mut().enumerate() {
        item.id = format!("wt_{idx}");
    }
    out
}
