use crate::safety::process_control::{snapshot_process_tree, ProcNode};
use crate::safety::verdict::SafetyVerdict;
use crate::utils::fs_utils::{is_reparse_point, scan_directory_safe};
use chrono::{DateTime, SecondsFormat, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

fn pids_from_tree(procs: &[&str], tree: &HashMap<u32, ProcNode>) -> Vec<u32> {
    if procs.is_empty() {
        return Vec::new();
    }
    let targets: HashSet<String> = procs.iter().map(|s| s.to_lowercase()).collect();
    let mut pids: Vec<u32> = tree
        .values()
        .filter(|n| targets.contains(&n.exe_name.to_lowercase()))
        .map(|n| n.pid)
        .collect();
    pids.sort_unstable();
    pids.dedup();
    pids
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AiAgentStorageItem {
    pub id: String,
    pub agent_name: String,
    pub brand_key: String,
    pub label_en: String,
    pub label_fa: String,
    pub path: String,
    pub size_bytes: u64,
    pub file_count: usize,
    pub verdict: SafetyVerdict,
    pub knowledge_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocalAiModelItem {
    pub id: String,
    pub runtime: String, // "ollama" | "lm_studio" | "huggingface" | "pytorch" | "gguf"
    pub name: String,
    pub path: String,
    pub total_bytes: u64,
    pub unique_reclaimable_bytes: u64,
    pub shared_blob_count: usize,
    pub modified_at: Option<String>,
    pub verdict: SafetyVerdict,
}

fn fmt_mtime(p: &Path) -> Option<String> {
    let m = fs::metadata(p).ok()?.modified().ok()?;
    let dt: DateTime<Utc> = m.into();
    Some(dt.to_rfc3339_opts(SecondsFormat::Secs, true))
}

/// Scans AI coding agent caches & rotated logs on Windows (Claude, Cursor, Codex, Antigravity/Gemini, Windsurf)
/// while STRICTLY preserving settings, API keys, skills, rules, and active conversations!
pub fn scan_ai_agent_storage() -> Vec<AiAgentStorageItem> {
    let home = std::env::var("USERPROFILE").map(PathBuf::from).unwrap_or_default();
    let local = std::env::var("LOCALAPPDATA").map(PathBuf::from).unwrap_or_default();
    let roaming = std::env::var("APPDATA").map(PathBuf::from).unwrap_or_default();
    scan_ai_agent_storage_with_roots(&home, &local, &roaming)
}

pub fn scan_ai_agent_storage_with_roots(
    home: &Path,
    local: &Path,
    roaming: &Path,
) -> Vec<AiAgentStorageItem> {
    struct AgentRule {
        id: &'static str,
        agent: &'static str,
        brand: &'static str,
        en: &'static str,
        fa: &'static str,
        path: PathBuf,
        procs: &'static [&'static str],
    }

    let rules = vec![
        AgentRule {
            id: "ai_cursor_cache",
            agent: "Cursor",
            brand: "cursor",
            en: "Cursor IDE Cache & GPUCache",
            fa: "کش و GPUCache ادیتور Cursor",
            path: roaming.join(r"Cursor\Cache"),
            procs: &["cursor.exe"],
        },
        AgentRule {
            id: "ai_cursor_cached_data",
            agent: "Cursor",
            brand: "cursor",
            en: "Cursor CachedData & Logs",
            fa: "داده‌های کش و لاگ‌های Cursor",
            path: roaming.join(r"Cursor\CachedData"),
            procs: &["cursor.exe"],
        },
        AgentRule {
            id: "ai_cursor_logs",
            agent: "Cursor",
            brand: "cursor",
            en: "Cursor Old Logs",
            fa: "لاگ‌های قدیمی Cursor",
            path: roaming.join(r"Cursor\logs"),
            procs: &["cursor.exe"],
        },
        AgentRule {
            id: "ai_claude_cache",
            agent: "Claude",
            brand: "claude",
            en: "Claude Desktop Cache",
            fa: "کش کلود دسکتاپ (Claude)",
            path: roaming.join(r"Claude\Cache"),
            procs: &["claude.exe"],
        },
        AgentRule {
            id: "ai_claude_logs",
            agent: "Claude",
            brand: "claude",
            en: "Claude Desktop Logs",
            fa: "لاگ‌های کلود دسکتاپ",
            path: roaming.join(r"Claude\logs"),
            procs: &["claude.exe"],
        },
        AgentRule {
            id: "ai_claude_code_debug",
            agent: "Claude Code",
            brand: "claude",
            en: "Claude Code Debug & Temp Files",
            fa: "لاگ‌های دیباگ و فایل‌های موقت Claude Code",
            path: home.join(r".claude\debug"),
            procs: &[],
        },
        AgentRule {
            id: "ai_codex_logs",
            agent: "OpenAI Codex",
            brand: "codex",
            en: "Codex CLI Logs & Cache",
            fa: "لاگ و کش Codex CLI",
            path: home.join(r".codex\log"),
            procs: &[],
        },
        AgentRule {
            id: "ai_windsurf_cache",
            agent: "Windsurf",
            brand: "windsurf",
            en: "Windsurf Cache & Logs",
            fa: "کش و لاگ‌های Windsurf",
            path: roaming.join(r"Windsurf\Cache"),
            procs: &["windsurf.exe"],
        },
        AgentRule {
            id: "ai_gemini_tmp",
            agent: "Gemini / Antigravity",
            brand: "gemini",
            en: "Gemini CLI Temporary Cache",
            fa: "کش موقت Gemini CLI",
            path: home.join(r".gemini\tmp"),
            procs: &[],
        },
        // NEVER target `%LOCALAPPDATA%\github-copilot` root (stores `hosts.json`/`apps.json` OAuth tokens!).
        // Scope strictly to verified non-credential log/cache subdirectories.
        AgentRule {
            id: "ai_copilot_logs",
            agent: "GitHub Copilot",
            brand: "github",
            en: "GitHub Copilot Logs (Auth Preserved)",
            fa: "لاگ‌های GitHub Copilot (بدون لمس توکن‌ها)",
            path: local.join(r"github-copilot\logs"),
            procs: &[],
        },
        AgentRule {
            id: "ai_copilot_cache",
            agent: "GitHub Copilot",
            brand: "github",
            en: "GitHub Copilot Cache (Auth Preserved)",
            fa: "کش GitHub Copilot (بدون لمس توکن‌ها)",
            path: local.join(r"github-copilot\cache"),
            procs: &[],
        },
    ];

    let proc_tree = snapshot_process_tree();
    let mut out = Vec::new();
    for rule in rules {
        if !rule.path.exists() || !rule.path.is_dir() || is_reparse_point(&rule.path) {
            continue;
        }
        let st = scan_directory_safe(&rule.path, None, 1);
        if st.total_bytes == 0 && st.file_count == 0 {
            continue;
        }
        let proc_vec: Vec<String> = rule.procs.iter().map(|s| s.to_string()).collect();
        let running = pids_from_tree(rule.procs, &proc_tree);
        let verdict = if !running.is_empty() {
            SafetyVerdict::QuitFirst {
                app_name: rule.agent.to_string(),
                process_names: proc_vec,
                pids: running,
            }
        } else {
            SafetyVerdict::Safe
        };

        out.push(AiAgentStorageItem {
            id: rule.id.to_string(),
            agent_name: rule.agent.to_string(),
            brand_key: rule.brand.to_string(),
            label_en: rule.en.to_string(),
            label_fa: rule.fa.to_string(),
            path: rule.path.to_string_lossy().to_string(),
            size_bytes: st.total_bytes,
            file_count: st.file_count,
            verdict,
            knowledge_id: Some("ai_agent_storage".to_string()),
        });
    }

    out.sort_by_key(|a| std::cmp::Reverse(a.size_bytes));
    out
}

/// Parses Ollama manifests and performs SHA-256 blob reference counting (Purge `AIModelScanner` algorithm!)
/// so each model reports BOTH its total footprint AND its exact unique reclaimable bytes (excluding shared layers).
pub fn scan_ollama_models_in(models_root: &Path) -> Vec<LocalAiModelItem> {
    let manifests_dir = models_root.join("manifests");
    let blobs_dir = models_root.join("blobs");
    if !manifests_dir.exists() || !blobs_dir.exists() {
        return vec![];
    }

    struct ParsedModel {
        name: String,
        manifest_path: PathBuf,
        digests: Vec<String>,
    }

    let mut parsed_models = Vec::new();
    let mut ref_counts: HashMap<String, usize> = HashMap::new();
    let mut blob_sizes: HashMap<String, u64> = HashMap::new();

    for ent in WalkDir::new(&manifests_dir)
        .follow_links(false)
        .into_iter()
        .flatten()
    {
        if !ent.file_type().is_file() {
            continue;
        }
        let p = ent.path();
        let Ok(raw) = fs::read_to_string(p) else {
            continue;
        };
        let Ok(json) = serde_json::from_str::<Value>(&raw) else {
            continue;
        };

        let mut digests = HashSet::new();
        if let Some(d) = json.pointer("/config/digest").and_then(|v| v.as_str()) {
            digests.insert(d.to_string());
        }
        if let Some(layers) = json.get("layers").and_then(|v| v.as_array()) {
            for layer in layers {
                if let Some(d) = layer.get("digest").and_then(|v| v.as_str()) {
                    digests.insert(d.to_string());
                }
            }
        }
        if digests.is_empty() {
            continue;
        }

        // Derive canonical Ollama `model:tag` identifier preserving non-library & third-party registries
        // (e.g. `registry.ollama.ai/library/llama3/latest` -> `llama3:latest`,
        //       `registry.ollama.ai/deepseek/r1/latest` -> `deepseek/r1:latest`,
        //       `hf.co/bartowski/Qwen2.5-7B-GGUF/Q4_K_M` -> `hf.co/bartowski/Qwen2.5-7B-GGUF:Q4_K_M`)
        let rel = p
            .strip_prefix(&manifests_dir)
            .ok()
            .map(|r| {
                let comps: Vec<String> = r
                    .components()
                    .map(|c| c.as_os_str().to_string_lossy().to_string())
                    .collect();
                if comps.len() >= 2 {
                    let tag = &comps[comps.len() - 1];
                    let model_parts = &comps[..comps.len() - 1];
                    if model_parts.len() == 3
                        && model_parts[0].eq_ignore_ascii_case("registry.ollama.ai")
                        && model_parts[1].eq_ignore_ascii_case("library")
                    {
                        format!("{}:{tag}", model_parts[2])
                    } else if model_parts.len() >= 3
                        && model_parts[0].eq_ignore_ascii_case("registry.ollama.ai")
                    {
                        format!("{}:{tag}", model_parts[1..].join("/"))
                    } else {
                        format!("{}:{tag}", model_parts.join("/"))
                    }
                } else {
                    r.to_string_lossy().to_string()
                }
            })
            .unwrap_or_else(|| {
                p.file_name()
                    .map(|n| n.to_string_lossy().to_string())
                    .unwrap_or_else(|| p.to_string_lossy().to_string())
            });

        let digest_vec: Vec<String> = digests.into_iter().collect();
        for d in &digest_vec {
            *ref_counts.entry(d.clone()).or_insert(0) += 1;
            blob_sizes.entry(d.clone()).or_insert_with(|| {
                let fname = d.replace(':', "-");
                fs::metadata(blobs_dir.join(fname))
                    .map(|m| m.len())
                    .unwrap_or(0)
            });
        }

        parsed_models.push(ParsedModel {
            name: rel,
            manifest_path: p.to_path_buf(),
            digests: digest_vec,
        });
    }

    let ollama_procs = ["ollama.exe", "ollama app.exe", "ollama_llama_server.exe"];
    let proc_tree = snapshot_process_tree();
    let ollama_running = pids_from_tree(&ollama_procs, &proc_tree);

    let mut out = Vec::new();
    for (idx, m) in parsed_models.into_iter().enumerate() {
        let mut total = 0u64;
        let mut unique = 0u64;
        let mut shared_count = 0usize;
        for d in &m.digests {
            let sz = blob_sizes.get(d).copied().unwrap_or(0);
            total = total.saturating_add(sz);
            if ref_counts.get(d).copied().unwrap_or(0) <= 1 {
                unique = unique.saturating_add(sz);
            } else {
                shared_count += 1;
            }
        }
        let verdict = if !ollama_running.is_empty() {
            SafetyVerdict::QuitFirst {
                app_name: "Ollama".to_string(),
                process_names: ollama_procs.iter().map(|s| s.to_string()).collect(),
                pids: ollama_running.clone(),
            }
        } else {
            SafetyVerdict::CheckFirst {
                reason_en: "Local LLM model — remove with `ollama rm` or move to Recycle Bin if no longer needed.".to_string(),
                reason_fa: "مدل هوش مصنوعی محلی — در صورت عدم نیاز قابل حذف یا انتقال به سطل بازیافت است.".to_string(),
            }
        };
        out.push(LocalAiModelItem {
            id: format!("ollama_{idx}"),
            runtime: "ollama".to_string(),
            name: m.name,
            path: m.manifest_path.to_string_lossy().to_string(),
            total_bytes: total,
            unique_reclaimable_bytes: unique,
            shared_blob_count: shared_count,
            modified_at: fmt_mtime(&m.manifest_path),
            verdict,
        });
    }

    out.sort_by_key(|a| std::cmp::Reverse(a.unique_reclaimable_bytes));
    out
}

pub fn scan_local_ai_models() -> Vec<LocalAiModelItem> {
    let home = std::env::var("USERPROFILE").map(PathBuf::from).unwrap_or_default();
    let mut models = Vec::new();

    // 1. Ollama (OLLAMA_MODELS or ~/.ollama/models)
    let ollama_root = std::env::var("OLLAMA_MODELS")
        .map(PathBuf::from)
        .unwrap_or_else(|_| home.join(r".ollama\models"));
    models.extend(scan_ollama_models_in(&ollama_root));

    // 2. LM Studio models
    for lms_root in [
        home.join(r".lmstudio\models"),
        home.join(r".cache\lm-studio\models"),
    ] {
        if !lms_root.exists() {
            continue;
        }
        for ent in WalkDir::new(&lms_root)
            .max_depth(4)
            .follow_links(false)
            .into_iter()
            .flatten()
        {
            if !ent.file_type().is_file() {
                continue;
            }
            let p = ent.path();
            let ext = p
                .extension()
                .map(|e| e.to_string_lossy().to_lowercase())
                .unwrap_or_default();
            if ext == "gguf" || ext == "safetensors" {
                let sz = ent.metadata().map(|m| m.len()).unwrap_or(0);
                if sz >= 50 * 1024 * 1024 {
                    models.push(LocalAiModelItem {
                        id: format!("lms_{}", models.len()),
                        runtime: "lm_studio".to_string(),
                        name: p
                            .file_name()
                            .map(|n| n.to_string_lossy().to_string())
                            .unwrap_or_else(|| p.to_string_lossy().to_string()),
                        path: p.to_string_lossy().to_string(),
                        total_bytes: sz,
                        unique_reclaimable_bytes: sz,
                        shared_blob_count: 0,
                        modified_at: fmt_mtime(p),
                        verdict: SafetyVerdict::CheckFirst {
                            reason_en: "LM Studio model file — can be re-downloaded anytime."
                                .to_string(),
                            reason_fa: "فایل مدل LM Studio — هر زمان قابل دانلود مجدد است."
                                .to_string(),
                        },
                    });
                }
            }
        }
    }

    // 3. Hugging Face Hub Cache (HF_HOME or ~/.cache/huggingface/hub)
    let hf_hub = std::env::var("HF_HOME")
        .map(|h| PathBuf::from(h).join("hub"))
        .unwrap_or_else(|_| home.join(r".cache\huggingface\hub"));
    if hf_hub.exists() {
        if let Ok(rd) = fs::read_dir(&hf_hub) {
            for ent in rd.flatten() {
                let p = ent.path();
                if !p.is_dir() || is_reparse_point(&p) {
                    continue;
                }
                let name = ent.file_name().to_string_lossy().to_string();
                if !name.starts_with("models--") {
                    continue;
                }
                let st = scan_directory_safe(&p, None, 1);
                if st.total_bytes >= 20 * 1024 * 1024 {
                    let pretty = name
                        .trim_start_matches("models--")
                        .replace("--", "/");
                    models.push(LocalAiModelItem {
                        id: format!("hf_{}", models.len()),
                        runtime: "huggingface".to_string(),
                        name: pretty,
                        path: p.to_string_lossy().to_string(),
                        total_bytes: st.total_bytes,
                        unique_reclaimable_bytes: st.total_bytes,
                        shared_blob_count: 0,
                        modified_at: fmt_mtime(&p),
                        verdict: SafetyVerdict::CheckFirst {
                            reason_en: "Cached Hugging Face model repository.".to_string(),
                            reason_fa: "مخزن کش‌شده مدل Hugging Face.".to_string(),
                        },
                    });
                }
            }
        }
    }

    // 4. PyTorch / Whisper cache
    for (rt, dir) in [
        ("pytorch", home.join(r".cache\torch\hub")),
        ("pytorch", home.join(r".cache\whisper")),
    ] {
        if dir.exists() && dir.is_dir() {
            let st = scan_directory_safe(&dir, None, 1);
            if st.total_bytes >= 20 * 1024 * 1024 {
                models.push(LocalAiModelItem {
                    id: format!("pt_{}", models.len()),
                    runtime: rt.to_string(),
                    name: dir
                        .file_name()
                        .map(|n| n.to_string_lossy().to_string())
                        .unwrap_or_else(|| dir.to_string_lossy().to_string()),
                    path: dir.to_string_lossy().to_string(),
                    total_bytes: st.total_bytes,
                    unique_reclaimable_bytes: st.total_bytes,
                    shared_blob_count: 0,
                    modified_at: fmt_mtime(&dir),
                    verdict: SafetyVerdict::CheckFirst {
                        reason_en: "Cached PyTorch / Whisper model weights.".to_string(),
                        reason_fa: "وزن‌های کش‌شده مدل‌های PyTorch / Whisper.".to_string(),
                    },
                });
            }
        }
    }

    models.sort_by_key(|a| std::cmp::Reverse(a.unique_reclaimable_bytes));
    models
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    #[test]
    fn test_ollama_blob_reference_counting_prevents_overcounting() {
        let tmp = std::env::temp_dir().join(format!("winmedic_ollama_{}", Uuid::new_v4()));
        let manifests = tmp.join(r"manifests\registry.ollama.ai\library");
        let blobs = tmp.join("blobs");
        fs::create_dir_all(manifests.join("llama3")).unwrap();
        fs::create_dir_all(manifests.join("llama3-custom")).unwrap();
        fs::create_dir_all(&blobs).unwrap();

        // Shared 10KB base layer + 2KB unique layer per model
        fs::write(blobs.join("sha256-sharedbase"), vec![1u8; 10_000]).unwrap();
        fs::write(blobs.join("sha256-uniqueA"), vec![2u8; 2_000]).unwrap();
        fs::write(blobs.join("sha256-uniqueB"), vec![3u8; 3_000]).unwrap();

        fs::write(
            manifests.join(r"llama3\latest"),
            r#"{"config":{"digest":"sha256:uniqueA"},"layers":[{"digest":"sha256:sharedbase"}]}"#,
        )
        .unwrap();
        fs::write(
            manifests.join(r"llama3-custom\v1"),
            r#"{"config":{"digest":"sha256:uniqueB"},"layers":[{"digest":"sha256:sharedbase"}]}"#,
        )
        .unwrap();

        let models = scan_ollama_models_in(&tmp);
        assert_eq!(models.len(), 2);

        let a = models.iter().find(|m| m.name == "llama3:latest").unwrap();
        assert_eq!(a.total_bytes, 12_000);
        assert_eq!(a.unique_reclaimable_bytes, 2_000);
        assert_eq!(a.shared_blob_count, 1);

        let b = models.iter().find(|m| m.name == "llama3-custom:v1").unwrap();
        assert_eq!(b.total_bytes, 13_000);
        assert_eq!(b.unique_reclaimable_bytes, 3_000);
        assert_eq!(b.shared_blob_count, 1);

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_ollama_namespaced_manifests_and_copilot_auth_exclusion() {
        let tmp = std::env::temp_dir().join(format!("winmedic_ollama_ns_{}", Uuid::new_v4()));
        let blobs = tmp.join("blobs");
        fs::create_dir_all(&blobs).unwrap();
        fs::write(blobs.join("sha256-hfblob"), vec![1u8; 4096]).unwrap();
        fs::write(blobs.join("sha256-dsblob"), vec![2u8; 4096]).unwrap();

        let hf_dir = tmp.join(r"manifests\hf.co\bartowski\Qwen2.5-7B-GGUF");
        fs::create_dir_all(&hf_dir).unwrap();
        fs::write(
            hf_dir.join("Q4_K_M"),
            r#"{"layers":[{"digest":"sha256:hfblob"}]}"#,
        )
        .unwrap();

        let ds_dir = tmp.join(r"manifests\registry.ollama.ai\deepseek\r1");
        fs::create_dir_all(&ds_dir).unwrap();
        fs::write(
            ds_dir.join("latest"),
            r#"{"layers":[{"digest":"sha256:dsblob"}]}"#,
        )
        .unwrap();

        let models = scan_ollama_models_in(&tmp);
        assert!(models.iter().any(|m| m.name == "hf.co/bartowski/Qwen2.5-7B-GGUF:Q4_K_M"));
        assert!(models.iter().any(|m| m.name == "deepseek/r1:latest"));

        // GitHub Copilot root hosts.json / apps.json MUST NEVER be targeted
        let home = tmp.join("home");
        let local = tmp.join("local");
        let roaming = tmp.join("roaming");
        fs::create_dir_all(local.join(r"github-copilot\logs")).unwrap();
        fs::write(local.join(r"github-copilot\hosts.json"), b"{\"oauth_token\":\"secret\"}").unwrap();
        fs::write(local.join(r"github-copilot\logs\agent.log"), b"log line").unwrap();

        let agents = scan_ai_agent_storage_with_roots(&home, &local, &roaming);
        for ag in &agents {
            let low = ag.path.to_lowercase();
            assert!(!low.ends_with(r"\github-copilot"), "Copilot auth root must NEVER be targeted: {}", ag.path);
        }
        assert!(agents.iter().any(|a| a.id == "ai_copilot_logs"));

        let _ = fs::remove_dir_all(&tmp);
    }
}
