use std::time::Duration;

use hopper_core::model::Folder;
use hopper_core::secrets::InMemorySecretVault;
use hopper_core::*;

/// Validates `specs/requests/request-execution.md` (REQ-013).
#[tokio::test]
async fn req_013_core_diagnostics_redact_jar_cookies_inspect_variables_and_decode_previews() {
    // Arrange: CookieJar + PreparedHttpRequest
    let vault = InMemorySecretVault::new();
    vault
        .initialize("diag-master-key")
        .await
        .expect("init vault");
    let enc_secret = vault.encrypt("top-secret-token").await.expect("encrypt");

    let mut collection = Collection::new("Diag Service").expect("valid collection");
    collection.upsert_base_environment_entry(
        EnvironmentEntry::plain("host", Some("api.example.com".to_owned())).expect("valid key"),
    );

    let mut qa = Environment::new("QA").expect("valid env");
    qa.upsert_entry(
        EnvironmentEntry::plain("host", Some("qa.example.com".to_owned())).expect("valid key"),
    );
    qa.upsert_entry(EnvironmentEntry::secret("api_token", Some(enc_secret)).expect("valid secret"));
    let qa_id = qa.id();
    collection.add_environment(qa);

    let mut folder = Folder::new("Orders").expect("valid folder");
    folder.upsert_environment_override(
        EnvironmentEntry::plain("version", Some("v2".to_owned())).expect("valid key"),
    );

    let mut request = ApiRequest::new(
        "Get Order",
        HttpMethod::Get,
        "https://{{host}}/{{version}}/orders?opt={{?missing_opt}}",
    )
    .expect("valid request");
    request.add_header(KeyValueEntry::new("Authorization", "Bearer {{api_token}}"));
    let request_id = request.id();
    folder.add_request(request.clone());
    collection.add_folder(folder);

    let jar = CookieJar::new();
    jar.store_from_response(
        collection.id(),
        "https://qa.example.com/v2/orders",
        &[(
            "set-cookie".to_owned(),
            "session=secret-cookie-xyz; Path=/; HttpOnly".to_owned(),
        )],
    );

    let mut env = ResolvedEnvironment::default();
    env.insert(
        "host",
        ResolvedValue::Plain(Some("qa.example.com".to_owned())),
    );
    env.insert("version", ResolvedValue::Plain(Some("v2".to_owned())));
    env.insert(
        "api_token",
        ResolvedValue::Secret(Some(SecretText::new("top-secret-token"))),
    );
    let mut prepared =
        prepare_request(&request, &env, &ResolvedAuth::None).expect("prepare request");
    prepared.set_cookie_jar(Some((collection.id(), jar)));

    // Act
    let attempt = RequestAttemptSummary::from_prepared(&prepared);
    let outcome = ExecutionOutcome::Success {
        response: Box::new(HttpResponse {
            status: 200,
            protocol: Some("HTTP/2".to_owned()),
            headers: vec![("content-type".to_owned(), "application/json".to_owned())],
            body: br#"{"ok":true}"#.to_vec(),
            remote_addr: None,
            tls_info: None,
            redirect_chain: Vec::new(),
            timings: ResponseTimings {
                total: Duration::from_millis(12),
                ..ResponseTimings::default()
            },
            decoded_content_encoding: None,
            wire_body_len: None,
        }),
        attempt: Box::new(attempt.clone()),
    };
    let md_trace = format_outcome_trace(&outcome, TraceExportFormat::Markdown).expect("md trace");
    let json_trace = format_outcome_trace(&outcome, TraceExportFormat::Json).expect("json trace");
    let inspected =
        inspect_request_variables(&collection, EnvironmentSelection::Named(qa_id), request_id);
    let preview = build_response_preview_with_limit(
        &HttpResponse {
            status: 200,
            protocol: None,
            headers: vec![("content-type".to_owned(), "text/plain".to_owned())],
            body: [vec![b'x'; 1023], "é-tail".as_bytes().to_vec()].concat(),
            remote_addr: None,
            tls_info: None,
            redirect_chain: Vec::new(),
            timings: ResponseTimings::default(),
            decoded_content_encoding: None,
            wire_body_len: None,
        },
        1024,
    );

    // Assert
    assert!(
        attempt
            .headers
            .iter()
            .any(|(k, v)| k == "Cookie" && v == "[REDACTED]")
    );
    assert!(!md_trace.contains("secret-cookie-xyz"));
    assert!(!md_trace.contains("top-secret-token"));
    assert!(md_trace.contains("- `Cookie`: `[REDACTED]`"));
    assert!(json_trace.contains("\"Cookie\""));
    assert!(!json_trace.contains("secret-cookie-xyz"));

    assert_eq!(
        inspected
            .iter()
            .find(|v| v.key == "host")
            .map(|v| (&v.source, v.display_value.as_deref())),
        Some((
            &VariableSourceLayer::NamedEnvironment("QA".to_owned()),
            Some("qa.example.com")
        ))
    );
    assert_eq!(
        inspected
            .iter()
            .find(|v| v.key == "version")
            .map(|v| (&v.source, v.display_value.as_deref())),
        Some((
            &VariableSourceLayer::FolderOverride("Orders".to_owned()),
            Some("v2")
        ))
    );
    assert_eq!(
        inspected
            .iter()
            .find(|v| v.key == "api_token")
            .map(|v| (v.is_secret, v.display_value.as_deref())),
        Some((true, Some("[SECRET]")))
    );
    assert!(!format!("{inspected:?}").contains("top-secret-token"));

    assert!(preview.truncated);
    assert_eq!(preview.raw_preview.len(), 1023);
}
