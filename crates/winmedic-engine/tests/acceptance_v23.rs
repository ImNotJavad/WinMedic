use serde_json::json;
use winmedic_engine::automation::cli::{parse_cli_args, parse_minimized_flag, CliCommand};
use winmedic_engine::automation::settings::WinMedicSettings;
use winmedic_engine::utils::update_check::{
    evaluate_release_payload, REPO_SLUG, RELEASES_PAGE_URL,
};
use winmedic_engine::v2_commands::open_external_url_cmd;

#[test]
fn update_repo_identity_and_release_payload_contract() {
    assert_eq!(REPO_SLUG, "ImNotJavad/WinMedic");
    assert_eq!(
        RELEASES_PAGE_URL,
        "https://github.com/ImNotJavad/WinMedic/releases/latest"
    );

    let cases = [
        (
            "v2.4.0",
            Some("https://github.com/ImNotJavad/WinMedic/releases/tag/v2.4.0"),
            true,
            "https://github.com/ImNotJavad/WinMedic/releases/tag/v2.4.0",
        ),
        (
            "v2.3.0",
            Some("https://github.com/ImNotJavad/WinMedic/releases/tag/v2.3.0"),
            false,
            "https://github.com/ImNotJavad/WinMedic/releases/tag/v2.3.0",
        ),
        (
            "2.2.0",
            Some("https://github.com/ImNotJavad/WinMedic/releases/tag/v2.2.0"),
            false,
            "https://github.com/ImNotJavad/WinMedic/releases/tag/v2.2.0",
        ),
        // Missing or untrusted html_url must fall back to RELEASES_PAGE_URL
        ("v2.4.0", None, true, RELEASES_PAGE_URL),
        (
            "v2.4.0",
            Some("https://evil.example.com/WinMedic/releases/tag/v2.4.0"),
            true,
            RELEASES_PAGE_URL,
        ),
        (
            "v2.4.0",
            Some("http://github.com/ImNotJavad/WinMedic/releases/tag/v2.4.0"),
            true,
            RELEASES_PAGE_URL,
        ),
        (
            "v2.4.0",
            Some("https://github.com/ImNotJavad/WinMedic/releases/tag/v2.4.0\"<script>"),
            true,
            RELEASES_PAGE_URL,
        ),
    ];

    for (tag, html_url, expected_update, expected_url) in cases {
        let mut body = json!({ "tag_name": tag });
        if let Some(u) = html_url {
            body["html_url"] = json!(u);
        }
        let res = evaluate_release_payload(&body, "2.3.0")
            .expect("valid semver tag_name must evaluate");
        assert_eq!(res.current_version, "2.3.0");
        assert_eq!(res.update_available, expected_update, "tag={tag}");
        assert_eq!(res.release_url, expected_url, "tag={tag}, url={html_url:?}");
    }

    assert!(evaluate_release_payload(&json!({}), "2.3.0").is_none());
    assert!(evaluate_release_payload(&json!({ "tag_name": "invalid" }), "2.3.0").is_none());
}

#[test]
fn open_external_url_cmd_rejects_unsafe_urls() {
    for bad in [
        "http://github.com/ImNotJavad/WinMedic",
        "file:///C:/Windows/win.ini",
        "javascript:alert(1)",
        "https://github.com/ImNotJavad/WinMedic\"quote",
        "https://github.com/ImNotJavad/WinMedic'quote",
        "https://github.com/ImNotJavad/WinMedic<angle>",
        "https://github.com/ImNotJavad/WinMedic\nnewline",
    ] {
        assert!(
            open_external_url_cmd(bad.to_string()).is_err(),
            "open_external_url_cmd must reject {bad:?}"
        );
    }
}

#[test]
fn legacy_settings_json_defaults_auto_check_updates_to_true() {
    let legacy_json = r#"{"theme":"dark","language":"en","low_space_threshold_gb":20}"#;
    let parsed: WinMedicSettings =
        serde_json::from_str(legacy_json).expect("legacy settings JSON must deserialize");
    assert!(parsed.auto_check_updates);

    let explicit_false = r#"{"auto_check_updates":false}"#;
    let parsed_false: WinMedicSettings =
        serde_json::from_str(explicit_false).expect("explicit auto_check_updates=false must parse");
    assert!(!parsed_false.auto_check_updates);

    assert!(WinMedicSettings::default().auto_check_updates);
}

#[test]
fn cli_version_and_minimized_flags_contract() {
    let args = |items: &[&str]| items.iter().map(|s| (*s).to_string()).collect::<Vec<_>>();

    assert_eq!(
        parse_cli_args(&args(&["winmedic", "--version"])),
        Some(CliCommand::Version { as_json: false })
    );
    assert_eq!(
        parse_cli_args(&args(&["winmedic", "-V"])),
        Some(CliCommand::Version { as_json: false })
    );
    assert_eq!(
        parse_cli_args(&args(&["winmedic", "--version", "--json"])),
        Some(CliCommand::Version { as_json: true })
    );

    assert_eq!(parse_cli_args(&args(&["winmedic", "--minimized"])), None);
    assert!(parse_minimized_flag(&args(&["winmedic", "--minimized"])));
    assert!(!parse_minimized_flag(&args(&["winmedic"])));
}
