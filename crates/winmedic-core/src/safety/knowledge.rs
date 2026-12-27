use serde::{Deserialize, Serialize};
use std::sync::OnceLock;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KnowledgeEntry {
    pub id: String,
    pub brand_key: String,
    pub name_en: String,
    pub name_fa: String,
    pub what_is_it_en: String,
    pub what_is_it_fa: String,
    pub if_deleted_en: String,
    pub if_deleted_fa: String,
    pub how_rebuilt_en: String,
    pub how_rebuilt_fa: String,
    #[serde(default)]
    pub native_cleanup_hint_en: Option<String>,
    #[serde(default)]
    pub native_cleanup_hint_fa: Option<String>,
    pub default_verdict: String,
    #[serde(default)]
    pub owning_processes: Vec<String>,
}

static KNOWLEDGE_BASE: OnceLock<Vec<KnowledgeEntry>> = OnceLock::new();

pub fn all_entries() -> &'static [KnowledgeEntry] {
    KNOWLEDGE_BASE.get_or_init(|| {
        let raw = include_str!("../../../../assets/resources/knowledge_base.json");
        serde_json::from_str::<Vec<KnowledgeEntry>>(raw)
            .expect("embedded knowledge_base.json must be valid JSON")
    })
}

pub fn lookup(id: &str) -> Option<&'static KnowledgeEntry> {
    all_entries().iter().find(|e| e.id == id)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_knowledge_base_is_valid_and_bilingual() {
        let entries = all_entries();
        assert!(entries.len() >= 25);
        for e in entries {
            assert!(!e.id.is_empty());
            assert!(!e.name_en.is_empty(), "missing name_en for {}", e.id);
            assert!(!e.name_fa.is_empty(), "missing name_fa for {}", e.id);
            assert!(!e.what_is_it_en.is_empty(), "missing what_is_it_en for {}", e.id);
            assert!(!e.what_is_it_fa.is_empty(), "missing what_is_it_fa for {}", e.id);
            assert!(!e.if_deleted_en.is_empty(), "missing if_deleted_en for {}", e.id);
            assert!(!e.if_deleted_fa.is_empty(), "missing if_deleted_fa for {}", e.id);
            assert!(
                matches!(
                    e.default_verdict.as_str(),
                    "safe" | "quit_first" | "check_first" | "protected"
                ),
                "invalid verdict '{}' for {}",
                e.default_verdict,
                e.id
            );
        }
        assert!(lookup("browser_chrome").is_some());
        assert!(lookup("sys_winsxs").is_some());
        assert!(lookup("ai_local_models").is_some());
    }
}
