use serde::{Deserialize, Serialize};
use std::time::Duration;

pub const RELEASES_PAGE_URL: &str = "https://github.com/WinMedic/WinMedic/releases/latest";
const GITHUB_LATEST_API: &str = "https://api.github.com/repos/WinMedic/WinMedic/releases/latest";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UpdateCheckResult {
    pub current_version: String,
    pub latest_version: Option<String>,
    pub update_available: bool,
    pub release_url: String,
    pub note_en: String,
    pub note_fa: String,
}

/// Parses `"v2.3.1"` or `"2.3.1"` into `(major, minor, patch)`.
pub fn parse_semver_tag(tag: &str) -> Option<(u32, u32, u32)> {
    let trimmed = tag.trim().trim_start_matches(['v', 'V']);
    let core = trimmed.split(['-', '+']).next()?.trim();
    let mut parts = core.split('.');
    let major = parts.next()?.parse::<u32>().ok()?;
    let minor = parts.next()?.parse::<u32>().ok()?;
    let patch = parts.next().and_then(|p| p.parse::<u32>().ok()).unwrap_or(0);
    Some((major, minor, patch))
}

pub fn is_newer_version(latest: &str, current: &str) -> bool {
    match (parse_semver_tag(latest), parse_semver_tag(current)) {
        (Some(l), Some(c)) => l > c,
        _ => false,
    }
}

/// Strictly manual, opt-in update check triggered ONLY when the user clicks "Check for Updates".
/// Sends zero PC telemetry and downloads nothing — reads only the latest release tag.
pub fn check_latest_github_release() -> UpdateCheckResult {
    let current = env!("CARGO_PKG_VERSION").to_string();
    let cfg = ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(8)))
        .build();
    let agent = ureq::Agent::new_with_config(cfg);

    let resp = agent
        .get(GITHUB_LATEST_API)
        .header("User-Agent", &format!("WinMedic/{current}"))
        .header("Accept", "application/vnd.github+json")
        .call();

    match resp {
        Ok(mut r) => match r.body_mut().read_json::<serde_json::Value>() {
            Ok(v) => {
                let tag = v
                    .get("tag_name")
                    .and_then(|t| t.as_str())
                    .map(|s| s.trim().trim_start_matches(['v', 'V']).to_string());
                let url = v
                    .get("html_url")
                    .and_then(|u| u.as_str())
                    .unwrap_or(RELEASES_PAGE_URL)
                    .to_string();
                let newer = tag
                    .as_deref()
                    .map(|t| is_newer_version(t, &current))
                    .unwrap_or(false);
                let (note_en, note_fa) = if newer {
                    let lt = tag.as_deref().unwrap_or("");
                    (
                        format!("WinMedic v{lt} is available (you are on v{current})."),
                        format!("نسخه جدید WinMedic v{lt} منتشر شده است (نسخه فعلی: v{current})."),
                    )
                } else {
                    (
                        format!("You are up to date on WinMedic v{current}."),
                        format!("شما آخرین نسخه WinMedic v{current} را دارید."),
                    )
                };
                UpdateCheckResult {
                    current_version: current,
                    latest_version: tag,
                    update_available: newer,
                    release_url: url,
                    note_en,
                    note_fa,
                }
            }
            Err(_) => UpdateCheckResult {
                current_version: current,
                latest_version: None,
                update_available: false,
                release_url: RELEASES_PAGE_URL.to_string(),
                note_en: "Could not parse release metadata from GitHub.".to_string(),
                note_fa: "خواندن اطلاعات نسخه جدید از GitHub ناموفق بود.".to_string(),
            },
        },
        Err(_) => UpdateCheckResult {
            current_version: current,
            latest_version: None,
            update_available: false,
            release_url: RELEASES_PAGE_URL.to_string(),
            note_en: "No internet access or no published GitHub release found yet.".to_string(),
            note_fa: "اتصال اینترنت در دسترس نیست یا هنوز انتشاری در GitHub ثبت نشده است.".to_string(),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_semver_tag_parsing_and_comparison() {
        assert_eq!(parse_semver_tag("v2.2.0"), Some((2, 2, 0)));
        assert_eq!(parse_semver_tag("2.1"), Some((2, 1, 0)));
        assert_eq!(parse_semver_tag("V3.0.1-beta.1"), Some((3, 0, 1)));
        assert_eq!(parse_semver_tag("not-a-ver"), None);
        assert!(is_newer_version("v2.1.0", "2.0.0"));
        assert!(!is_newer_version("v2.0.0", "2.0.0"));
        assert!(!is_newer_version("v1.9.9", "2.0.0"));
    }
}
