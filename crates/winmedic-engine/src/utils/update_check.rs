use serde::{Deserialize, Serialize};
use std::time::Duration;

pub const REPO_SLUG: &str = "ImNotJavad/WinMedic";
pub const RELEASES_PAGE_URL: &str = "https://github.com/ImNotJavad/WinMedic/releases/latest";
const REPO_URL_PREFIX: &str = "https://github.com/ImNotJavad/WinMedic/";
const GITHUB_LATEST_API: &str = "https://api.github.com/repos/ImNotJavad/WinMedic/releases/latest";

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

/// Validates that a release `html_url` points strictly to the `ImNotJavad/WinMedic` GitHub repository.
fn sanitize_release_url(raw_url: Option<&str>) -> String {
    match raw_url.map(str::trim) {
        Some(u)
            if u.starts_with(REPO_URL_PREFIX)
                && !u.chars().any(|c| {
                    c.is_control() || c.is_whitespace() || matches!(c, '"' | '\'' | '`' | '<' | '>')
                }) =>
        {
            u.to_string()
        }
        _ => RELEASES_PAGE_URL.to_string(),
    }
}

/// Evaluates a GitHub `/releases/latest` JSON payload against `current` semver version.
/// Returns `None` if `tag_name` is missing, empty, or not a recognizable semver tag.
pub fn evaluate_release_payload(
    body: &serde_json::Value,
    current: &str,
) -> Option<UpdateCheckResult> {
    let raw_tag = body.get("tag_name").and_then(|t| t.as_str())?;
    let normalized_tag = raw_tag.trim().trim_start_matches(['v', 'V']).to_string();
    if normalized_tag.is_empty() || parse_semver_tag(&normalized_tag).is_none() {
        return None;
    }

    let current_norm = current.trim().trim_start_matches(['v', 'V']).to_string();
    let release_url = sanitize_release_url(body.get("html_url").and_then(|u| u.as_str()));
    let newer = is_newer_version(&normalized_tag, &current_norm);

    let (note_en, note_fa) = if newer {
        (
            format!("WinMedic v{normalized_tag} is available (you are on v{current_norm})."),
            format!(
                "نسخه جدید WinMedic v{normalized_tag} منتشر شده است (نسخه فعلی: v{current_norm})."
            ),
        )
    } else {
        (
            format!("You are up to date on WinMedic v{current_norm}."),
            format!("شما آخرین نسخه WinMedic v{current_norm} را دارید."),
        )
    };

    Some(UpdateCheckResult {
        current_version: current_norm,
        latest_version: Some(normalized_tag),
        update_available: newer,
        release_url,
        note_en,
        note_fa,
    })
}

/// Builds an HTTPS-capable `ureq::Agent` configured explicitly for the host's native TLS stack
/// (Windows SChannel + system root store via `NativeTls` + `PlatformVerifier`).
///
/// NOTE: `ureq` 3.x defaults `TlsProvider` to `Rustls` even when only the `native-tls` Cargo
/// feature is enabled, which panics on the first `https://` request unless configured explicitly.
pub fn build_https_agent_config(timeout: Duration) -> ureq::config::Config {
    let tls = ureq::tls::TlsConfig::builder()
        .provider(ureq::tls::TlsProvider::NativeTls)
        .root_certs(ureq::tls::RootCerts::PlatformVerifier)
        .build();
    ureq::Agent::config_builder()
        .timeout_global(Some(timeout))
        .tls_config(tls)
        .build()
}

pub fn build_https_agent(timeout: Duration) -> ureq::Agent {
    ureq::Agent::new_with_config(build_https_agent_config(timeout))
}

/// Checks the latest published release on GitHub (`ImNotJavad/WinMedic`).
/// Triggered automatically on startup when `auto_check_updates` is enabled, or manually from Settings.
/// Sends zero PC telemetry and downloads nothing — reads only public release metadata.
pub fn check_latest_github_release() -> UpdateCheckResult {
    let current = env!("CARGO_PKG_VERSION").to_string();
    let agent = build_https_agent(Duration::from_secs(8));

    let resp = agent
        .get(GITHUB_LATEST_API)
        .header("User-Agent", &format!("WinMedic/{current}"))
        .header("Accept", "application/vnd.github+json")
        .call();

    match resp {
        Ok(mut r) => match r
            .body_mut()
            .read_json::<serde_json::Value>()
            .ok()
            .and_then(|v| evaluate_release_payload(&v, &current))
        {
            Some(result) => result,
            None => UpdateCheckResult {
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

    #[test]
    fn test_https_agent_uses_native_tls_without_panicking() {
        let cfg = build_https_agent_config(Duration::from_secs(2));
        assert_eq!(cfg.tls_config().provider(), ureq::tls::TlsProvider::NativeTls);
        assert!(matches!(
            cfg.tls_config().root_certs(),
            ureq::tls::RootCerts::PlatformVerifier
        ));

        // Exercise the real ureq HTTPS transport & NativeTlsConnector chain offline against
        // a loopback TCP listener that closes immediately (must return Err, NEVER panic).
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let port = listener.local_addr().expect("local_addr").port();
        let server = std::thread::spawn(move || {
            if let Ok((stream, _)) = listener.accept() {
                drop(stream);
            }
        });

        let agent = ureq::Agent::new_with_config(cfg);
        let res = agent.get(&format!("https://127.0.0.1:{port}/")).call();
        let _ = server.join();
        assert!(res.is_err(), "closed loopback TLS socket should return Err cleanly");
    }
}
