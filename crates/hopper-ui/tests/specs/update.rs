//! Black-box integration tests validating opt-in manual update checks (`UI-024`).

use hopper_core::{HttpResponse, MockHttpExecutor, RedirectHop, ResponseTimings};
use hopper_ui::state::WorkspaceController;
use hopper_ui::update::{
    GITHUB_LATEST_RELEASE_API_URL, GITHUB_RELEASES_PAGE_URL, UpdateCheckStatus,
    check_latest_release, is_newer_version, open_release_url_in_browser,
    parse_github_latest_release,
};
use hopper_ui::views::UiAction;
use hopper_ui::views::palette::{build_palette_entries, filter_palette_entries};

/// Validates `specs/ui/workspace-ui.md` (UI-024).
#[tokio::test]
async fn ui_024_manual_update_check_compares_semver_enforces_https_and_sanitizes_release_urls() {
    // Arrange
    let controller = WorkspaceController::new();
    let palette_entries = build_palette_entries(&controller, true);
    let update_matches = filter_palette_entries(&palette_entries, "check updates");

    let newer_payload = br#"{
        "tag_name": "v9.9.9",
        "name": "Hopper v9.9.9",
        "html_url": "https://github.com/Icepickle/hopper/releases/tag/v9.9.9"
    }"#;
    let untrusted_payload = br#"{
        "tag_name": "v9.9.9",
        "html_url": "https://github.com/Icepickle/hopper/issues/1"
    }"#;

    let mock_ok = MockHttpExecutor::new();
    mock_ok.push_response(Ok(HttpResponse {
        status: 200,
        headers: vec![("content-type".to_owned(), "application/json".to_owned())],
        body: newer_payload.to_vec(),
        timings: ResponseTimings::default(),
        remote_addr: None,
        protocol: Some("HTTP/2".to_owned()),
        tls_info: None,
        redirect_chain: Vec::new(),
        decoded_content_encoding: None,
        wire_body_len: None,
    }));

    let mock_downgrade = MockHttpExecutor::new();
    mock_downgrade.push_response(Ok(HttpResponse {
        status: 200,
        headers: vec![("content-type".to_owned(), "application/json".to_owned())],
        body: newer_payload.to_vec(),
        timings: ResponseTimings::default(),
        remote_addr: None,
        protocol: Some("HTTP/1.1".to_owned()),
        tls_info: None,
        redirect_chain: vec![RedirectHop {
            status: 302,
            from_url: GITHUB_LATEST_RELEASE_API_URL.to_owned(),
            to_url: "http://downgrade.example.com/latest".to_owned(),
            timings: ResponseTimings::default(),
        }],
        decoded_content_encoding: None,
        wire_body_len: None,
    }));

    // Act
    let live_status = check_latest_release(&mock_ok, None)
        .await
        .expect("valid HTTPS update check succeeds");
    let downgrade_err = check_latest_release(&mock_downgrade, None)
        .await
        .expect_err("HTTPS-to-HTTP redirect must fail");
    let up_to_date = parse_github_latest_release("9.9.9", 200, newer_payload).expect("up to date");
    let no_releases = parse_github_latest_release("0.1.0", 404, b"{}").expect("404 handled");
    let rate_limited = parse_github_latest_release("0.1.0", 403, b"{}");
    let sanitized =
        parse_github_latest_release("0.1.0", 200, untrusted_payload).expect("sanitized url");
    let refused_open = open_release_url_in_browser("https://evil.example.com/releases/v9.9.9");

    // Assert
    assert!(update_matches.iter().any(|&idx| matches!(
        palette_entries[idx].action,
        UiAction::OpenCheckForUpdatesModal
    )));
    assert_eq!(mock_ok.recorded_requests().len(), 1);
    assert_eq!(
        mock_ok.recorded_requests()[0].url(),
        GITHUB_LATEST_RELEASE_API_URL
    );
    assert!(matches!(
        live_status,
        UpdateCheckStatus::UpdateAvailable {
            ref latest_tag,
            ref release_url,
            ..
        } if latest_tag == "v9.9.9"
            && release_url == "https://github.com/Icepickle/hopper/releases/tag/v9.9.9"
    ));
    assert!(downgrade_err.contains("non-HTTPS redirect"));
    assert!(matches!(up_to_date, UpdateCheckStatus::UpToDate { .. }));
    assert!(matches!(
        no_releases,
        UpdateCheckStatus::NoReleasesYet { .. }
    ));
    assert!(rate_limited.is_err());
    assert!(matches!(
        sanitized,
        UpdateCheckStatus::UpdateAvailable { ref release_url, .. }
            if release_url == GITHUB_RELEASES_PAGE_URL
    ));
    assert!(refused_open.is_err());
    assert!(is_newer_version("0.2.0-alpha.2", "v0.2.0-alpha.10").expect("semver prerelease"));
    assert!(!is_newer_version("0.2.0-alpha.10", "v0.2.0-alpha.2").expect("semver prerelease"));
}
