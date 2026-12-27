use winmedic_app::ui::render_ssr_preview_html;
use winmedic_app::ui::state::{Lang, NavTab};

#[test]
fn ssr_bilingual_version_and_design_token_contract() {
    let en_settings = render_ssr_preview_html(Lang::En, true, NavTab::Settings);
    assert!(en_settings.contains("<!doctype html>"));
    assert!(en_settings.contains("dir=\"ltr\""));
    assert!(en_settings.contains("2.3.0"));
    assert!(en_settings.contains("var(--wm-"));
    assert!(en_settings.contains("ImNotJavad/WinMedic"));

    let fa_overview = render_ssr_preview_html(Lang::Fa, true, NavTab::Overview);
    assert!(fa_overview.contains("<!doctype html>"));
    assert!(fa_overview.contains("dir=\"rtl\""));
    assert!(fa_overview.contains("2.3.0"));
    assert!(fa_overview.contains("var(--wm-"));
}
