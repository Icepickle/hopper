//! Black-box integration tests validating response preview decoding (`UI-010`).

use hopper_core::ResponseTimings;

use hopper_core::HttpResponse;
use hopper_ui::views::response::{MAX_INLINE_PREVIEW_BYTES, build_response_preview};

fn sample_response(headers: Vec<(&str, &str)>, body: Vec<u8>) -> HttpResponse {
    HttpResponse {
        status: 200,
        protocol: Some("HTTP/1.1".to_owned()),
        headers: headers
            .into_iter()
            .map(|(k, v)| (k.to_owned(), v.to_owned()))
            .collect(),
        body,
        remote_addr: None,
        tls_info: None,
        redirect_chain: Vec::new(),
        timings: ResponseTimings::default(),
        decoded_content_encoding: None,
        wire_body_len: None,
    }
}

/// Validates `specs/ui/workspace-ui.md` (UI-010).
#[test]
fn ui_010_response_preview_handles_utf8_boundaries_latin1_and_json() {
    // Arrange
    // 1) Multi-byte UTF-8 character ('é' = 2 bytes) straddling MAX_INLINE_PREVIEW_BYTES
    let mut utf8_body = vec![b'a'; MAX_INLINE_PREVIEW_BYTES - 1];
    utf8_body.extend_from_slice("é-tail".as_bytes());
    let utf8_resp = sample_response(
        vec![("content-type", "text/plain; charset=utf-8")],
        utf8_body,
    );

    // 2) ISO-8859-1 HTML containing 0xA9 ('©')
    let latin1_resp = sample_response(
        vec![("content-type", "text/html; charset=ISO-8859-1")],
        b"<html>&copy; \xA9 Google</html>".to_vec(),
    );

    // 3) Compact JSON
    let json_resp = sample_response(
        vec![("content-type", "application/json")],
        br#"{"ok":true,"count":3}"#.to_vec(),
    );

    // 4) Already-decompressed gzip JSON (raw server Content-Encoding header preserved)
    let mut decoded_gzip_resp = sample_response(
        vec![
            ("content-type", "application/json"),
            ("content-encoding", "gzip"),
        ],
        br#"{"decoded":true}"#.to_vec(),
    );
    decoded_gzip_resp.decoded_content_encoding = Some("gzip".to_owned());
    decoded_gzip_resp.wire_body_len = Some(36);

    // Act
    let utf8_preview = build_response_preview(&utf8_resp);
    let latin1_preview = build_response_preview(&latin1_resp);
    let json_preview = build_response_preview(&json_resp);
    let decoded_gzip_preview = build_response_preview(&decoded_gzip_resp);

    // Assert
    assert!(!utf8_preview.is_binary);
    assert!(utf8_preview.truncated);
    assert_eq!(utf8_preview.raw_preview.len(), MAX_INLINE_PREVIEW_BYTES - 1);

    assert!(!latin1_preview.is_binary);
    assert!(latin1_preview.raw_preview.contains('©'));

    assert!(!json_preview.is_binary);
    assert!(
        json_preview
            .pretty_preview
            .as_deref()
            .is_some_and(|p| p.contains('\n') && p.contains("\"count\": 3"))
    );

    assert!(!decoded_gzip_preview.is_binary);
    assert!(
        decoded_gzip_preview
            .pretty_preview
            .as_deref()
            .is_some_and(|p| p.contains("\"decoded\": true"))
    );
}
