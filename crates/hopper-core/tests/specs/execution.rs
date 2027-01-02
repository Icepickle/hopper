use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use hopper_core::env::{Environment, EnvironmentEntry, resolve_environment_for_collection};
use hopper_core::model::{Collection, Folder, KeyValueEntry};
use hopper_core::secrets::{InMemorySecretVault, SecretText, SecretVault};

use hopper_core::*;

/// Validates `specs/requests/request-execution.md` (REQ-001).
#[tokio::test]
async fn req_001_required_and_optional_placeholders_expand_cleanly() {
    // Arrange
    let vault = InMemorySecretVault::new();
    let mut collection = Collection::new("Cloud").expect("valid collection");
    collection.upsert_base_environment_entry(
        EnvironmentEntry::plain("baseUrl", Some("api".to_owned())).expect("valid key"),
    );

    let mut dev = Environment::new("Dev").expect("valid env");
    dev.upsert_entry(
        EnvironmentEntry::plain("environment", Some("-dev".to_owned())).expect("valid key"),
    );
    let dev_id = dev.id();
    collection.add_environment(dev);

    let prod = Environment::new("Prod").expect("valid env");
    let prod_id = prod.id();
    collection.add_environment(prod);

    let mut request = ApiRequest::new(
        "List Items",
        HttpMethod::Get,
        "https://{{baseUrl}}{{?environment}}.domain.cloud/items",
    )
    .expect("valid request");
    request.add_query_param(KeyValueEntry::new("env", "{{?environment}}"));

    let dev_env = resolve_environment_for_collection(&collection, Some(dev_id), &vault)
        .await
        .expect("resolve dev");
    let prod_env = resolve_environment_for_collection(&collection, Some(prod_id), &vault)
        .await
        .expect("resolve prod");

    // Act
    let dev_prepared =
        prepare_request(&request, &dev_env, &ResolvedAuth::None).expect("dev request valid");
    let prod_prepared =
        prepare_request(&request, &prod_env, &ResolvedAuth::None).expect("prod request valid");

    // Assert
    assert_eq!(
        dev_prepared.url(),
        "https://api-dev.domain.cloud/items?env=-dev"
    );
    assert_eq!(prod_prepared.url(), "https://api.domain.cloud/items?env=");
}

/// Validates `specs/requests/request-execution.md` (REQ-003).
#[test]
fn req_003_validation_collects_all_issues_at_once() {
    // Arrange
    let env = ResolvedEnvironment::default();
    let mut request = ApiRequest::new(
        "Broken Request",
        HttpMethod::Post,
        "https://{{missing_host}}.example.com/items",
    )
    .expect("valid request");
    request.add_header(KeyValueEntry::new("X-Bad\r\nHeader", "value"));
    request.set_body(RequestBody::Text {
        content: "{ broken".to_owned(),
        content_type: Some("application/json".to_owned()),
    });

    // Act
    let issues = prepare_request(&request, &env, &ResolvedAuth::None).unwrap_err();

    // Assert
    assert_eq!(issues.len(), 3);
    assert!(issues.iter().any(|issue| matches!(
        issue,
        ValidationIssue::MissingVariable { field, key }
            if field == "url" && key == "missing_host"
    )));
    assert!(
        issues
            .iter()
            .any(|issue| matches!(issue, ValidationIssue::InvalidHeader { .. }))
    );
    assert!(issues.iter().any(|issue| matches!(
        issue,
        ValidationIssue::InvalidBodyFormat { content_type, .. }
            if content_type == "application/json"
    )));
}

/// Validates `specs/requests/request-execution.md` (REQ-004).
#[test]
fn req_004_invalid_or_non_http_urls_are_rejected() {
    // Arrange
    let env = ResolvedEnvironment::default();
    let bad_syntax =
        ApiRequest::new("Bad", HttpMethod::Get, "not-a-valid-url").expect("valid request");
    let ftp_req =
        ApiRequest::new("Ftp", HttpMethod::Get, "ftp://example.com/file").expect("valid request");

    // Act
    let bad_issues = prepare_request(&bad_syntax, &env, &ResolvedAuth::None).unwrap_err();
    let ftp_issues = prepare_request(&ftp_req, &env, &ResolvedAuth::None).unwrap_err();

    // Assert
    assert!(matches!(
        bad_issues.as_slice(),
        [ValidationIssue::InvalidUrl { .. }]
    ));
    assert!(matches!(
        ftp_issues.as_slice(),
        [ValidationIssue::InvalidUrl { .. }]
    ));
}

/// Validates `specs/requests/request-execution.md` (REQ-005).
#[test]
fn req_005_auth_modes_apply_and_redact_secrets_in_debug() {
    // Arrange
    let env = ResolvedEnvironment::default();
    let request = ApiRequest::new("Auth Test", HttpMethod::Get, "https://api.example.com/me")
        .expect("valid request");

    let bearer = ResolvedAuth::Bearer {
        token: ResolvedAuthValue::Secret(Some(SecretText::new("bearer-secret-token"))),
    };
    let basic = ResolvedAuth::Basic {
        username: "alice".to_owned(),
        password: ResolvedAuthValue::Secret(Some(SecretText::new("basic-secret-pass"))),
    };
    let api_key_query = ResolvedAuth::ApiKey {
        key: "api_key".to_owned(),
        value: ResolvedAuthValue::Secret(Some(SecretText::new("query-secret-key"))),
        location: ApiKeyLocation::Query,
        prefix: None,
    };
    let unset_bearer = ResolvedAuth::Bearer {
        token: ResolvedAuthValue::Secret(None),
    };

    // Act
    let bearer_req = prepare_request(&request, &env, &bearer).expect("bearer valid");
    let basic_req = prepare_request(&request, &env, &basic).expect("basic valid");
    let query_req = prepare_request(&request, &env, &api_key_query).expect("api key valid");
    let unset_issues = prepare_request(&request, &env, &unset_bearer).unwrap_err();

    let debug_all = format!("{bearer_req:?} {basic_req:?} {query_req:?}");

    // Assert
    assert_eq!(bearer_req.headers()[0].name(), "Authorization");
    assert_eq!(
        bearer_req.headers()[0].value(),
        "Bearer bearer-secret-token"
    );

    let expected_basic = format!("Basic {}", BASE64.encode("alice:basic-secret-pass"));
    assert_eq!(basic_req.headers()[0].value(), expected_basic);

    assert_eq!(
        query_req.url(),
        "https://api.example.com/me?api_key=query-secret-key"
    );
    assert_eq!(
        query_req.redacted_url(),
        "https://api.example.com/me?api_key=[REDACTED]"
    );
    assert_eq!(
        unset_issues,
        vec![ValidationIssue::MissingSecretCredential {
            field: "auth:bearer.token".to_owned(),
        }]
    );

    assert!(!debug_all.contains("bearer-secret-token"));
    assert!(!debug_all.contains("basic-secret-pass"));
    assert!(!debug_all.contains(&expected_basic));
    assert!(!debug_all.contains("query-secret-key"));
}

/// Validates `specs/requests/request-execution.md` (REQ-006).
#[tokio::test]
async fn req_006_decrypted_secrets_are_treated_literally_without_leaking() {
    // Arrange
    let vault = InMemorySecretVault::new();
    vault
        .initialize("master-pass")
        .await
        .expect("initialize vault");
    let encrypted = vault
        .encrypt("p@ss{{not_a_var")
        .await
        .expect("encrypt secret");

    let mut collection = Collection::new("Literal Secret").expect("valid collection");
    collection.upsert_base_environment_entry(
        EnvironmentEntry::secret("raw_secret", Some(encrypted)).expect("valid key"),
    );
    let path_secret = vault
        .encrypt("hook-secret-xyz")
        .await
        .expect("encrypt path secret");
    let host_secret = vault
        .encrypt("tenant-secret")
        .await
        .expect("encrypt host secret");
    collection.upsert_base_environment_entry(
        EnvironmentEntry::secret("webhook_secret", Some(path_secret)).expect("valid key"),
    );
    collection.upsert_base_environment_entry(
        EnvironmentEntry::secret("tenant_host", Some(host_secret)).expect("valid key"),
    );

    let mut request = ApiRequest::new(
        "Check",
        HttpMethod::Get,
        "https://{{tenant_host}}.example.com/services/{{webhook_secret}}",
    )
    .expect("valid request");
    request.add_header(KeyValueEntry::new("X-Secret", "{{raw_secret}}"));

    let env = resolve_environment_for_collection(&collection, None, &vault)
        .await
        .expect("resolve env");

    // Act
    let prepared =
        prepare_request(&request, &env, &ResolvedAuth::None).expect("secret treated literally");
    let debug_str = format!("{prepared:?}");

    // Assert
    assert_eq!(
        prepared.url(),
        "https://tenant-secret.example.com/services/hook-secret-xyz"
    );
    assert_eq!(
        prepared.redacted_url(),
        "https://[REDACTED].example.com/services/[REDACTED]"
    );
    assert_eq!(prepared.headers()[0].value(), "p@ss{{not_a_var");
    assert!(prepared.headers()[0].is_sensitive());
    assert!(!debug_str.contains("p@ss{{not_a_var"));
    assert!(!debug_str.contains("hook-secret-xyz"));
    assert!(!debug_str.contains("tenant-secret"));
    assert!(debug_str.contains("[REDACTED]"));
}

/// Validates `specs/requests/request-execution.md` (REQ-008).
#[test]
fn req_008_explicit_headers_override_body_content_type_and_auth() {
    // Arrange
    let env = ResolvedEnvironment::default();
    let mut request = ApiRequest::new("Override", HttpMethod::Post, "https://api.example.com")
        .expect("valid request");
    request.add_header(KeyValueEntry::new("Content-Type", "text/plain"));
    request.add_header(KeyValueEntry::new("Authorization", "Custom explicit-token"));
    request.set_body(RequestBody::Text {
        content: "not json text".to_owned(),
        content_type: Some("application/json".to_owned()),
    });

    let inherited_auth = ResolvedAuth::Bearer {
        token: ResolvedAuthValue::Secret(Some(SecretText::new("inherited-bearer"))),
    };

    // Act
    let prepared =
        prepare_request(&request, &env, &inherited_auth).expect("explicit headers should win");

    // Assert
    let ct_headers: Vec<&PreparedHeader> = prepared
        .headers()
        .iter()
        .filter(|h| h.name().eq_ignore_ascii_case("content-type"))
        .collect();
    let auth_headers: Vec<&PreparedHeader> = prepared
        .headers()
        .iter()
        .filter(|h| h.name().eq_ignore_ascii_case("authorization"))
        .collect();

    assert_eq!(ct_headers.len(), 1);
    assert_eq!(ct_headers[0].value(), "text/plain");
    assert_eq!(
        prepared.body().and_then(PreparedBody::content_type),
        Some("text/plain")
    );
    assert_eq!(auth_headers.len(), 1);
    assert_eq!(auth_headers[0].value(), "Custom explicit-token");
}

/// Validates `specs/requests/request-execution.md` (REQ-009).
#[test]
fn req_009_rfc9110_header_and_custom_method_validation() {
    // Arrange
    let env = ResolvedEnvironment::default();
    let mut invalid = ApiRequest::new(
        "Invalid Custom",
        HttpMethod::Custom("BAD METHOD".to_owned()),
        "https://api.example.com/cache",
    )
    .expect("valid request");
    invalid.add_header(KeyValueEntry::new("Bad Header", "ok"));
    invalid.add_header(KeyValueEntry::new("X-Null", "abc\0def"));

    let empty_method = ApiRequest::new(
        "Empty Custom",
        HttpMethod::Custom(String::new()),
        "https://api.example.com/cache",
    )
    .expect("valid request");

    let valid_purge = ApiRequest::new(
        "Purge Cache",
        HttpMethod::Custom("PURGE".to_owned()),
        "https://cdn.example.com/asset",
    )
    .expect("valid request");

    // Act
    let invalid_issues = prepare_request(&invalid, &env, &ResolvedAuth::None).unwrap_err();
    let empty_issues = prepare_request(&empty_method, &env, &ResolvedAuth::None).unwrap_err();
    let valid_prepared =
        prepare_request(&valid_purge, &env, &ResolvedAuth::None).expect("PURGE is valid");

    // Assert
    assert_eq!(invalid_issues.len(), 3);
    assert!(invalid_issues.iter().any(|i| matches!(
        i,
        ValidationIssue::InvalidMethod { method, .. } if method == "BAD METHOD"
    )));
    assert!(invalid_issues.iter().any(|i| matches!(
        i,
        ValidationIssue::InvalidHeader { name, .. } if name == "Bad Header"
    )));
    assert!(invalid_issues.iter().any(|i| matches!(
        i,
        ValidationIssue::InvalidHeader { name, .. } if name == "X-Null"
    )));
    assert!(matches!(
        empty_issues.as_slice(),
        [ValidationIssue::InvalidMethod { .. }]
    ));
    assert_eq!(
        valid_prepared.method(),
        &HttpMethod::Custom("PURGE".to_owned())
    );
}

/// Validates `specs/requests/request-execution.md` (REQ-010).
#[tokio::test]
async fn req_010_cascading_and_templated_execution_options() {
    // Arrange
    let vault = InMemorySecretVault::new();
    let mut collection = Collection::new("Options API").expect("valid collection");
    collection.set_request_options(RequestOptionsOverrides {
        timeout_ms: Some(OptionValue::Literal(10_000)),
        verify_tls: Some(OptionValue::template("{{?verify_tls}}")),
        ..RequestOptionsOverrides::default()
    });

    let mut dev = Environment::new("Dev").expect("valid env");
    dev.upsert_entry(
        EnvironmentEntry::plain("verify_tls", Some("false".to_owned())).expect("valid key"),
    );
    let dev_id = dev.id();
    collection.add_environment(dev);

    let prod = Environment::new("Prod").expect("valid env");
    let prod_id = prod.id();
    collection.add_environment(prod);

    let mut broken_env = Environment::new("Broken").expect("valid env");
    broken_env.upsert_entry(
        EnvironmentEntry::plain("verify_tls", Some("maybe".to_owned())).expect("valid key"),
    );
    let broken_id = broken_env.id();
    collection.add_environment(broken_env);

    let mut folder = Folder::new("Redirects").expect("valid folder");
    folder.set_request_options(RequestOptionsOverrides {
        follow_redirects: Some(OptionValue::Literal(true)),
        ..RequestOptionsOverrides::default()
    });
    let request = ApiRequest::new("Ping", HttpMethod::Get, "https://localhost:8443/ping")
        .expect("valid request");
    let request_id = request.id();
    folder.add_request(request);
    collection.add_folder(folder);

    let chain = collection
        .request_options_chain(request_id)
        .expect("options chain exists");
    let req_ref = collection.find_request(request_id).expect("request exists");

    let dev_env = resolve_environment_for_collection(&collection, Some(dev_id), &vault)
        .await
        .expect("resolve dev");
    let prod_env = resolve_environment_for_collection(&collection, Some(prod_id), &vault)
        .await
        .expect("resolve prod");
    let broken_resolved = resolve_environment_for_collection(&collection, Some(broken_id), &vault)
        .await
        .expect("resolve broken");

    // Act
    let dev_prepared = prepare_request_with_options(req_ref, &dev_env, &ResolvedAuth::None, &chain)
        .expect("dev options valid");
    let prod_prepared =
        prepare_request_with_options(req_ref, &prod_env, &ResolvedAuth::None, &chain)
            .expect("prod options valid");
    let broken_issues =
        prepare_request_with_options(req_ref, &broken_resolved, &ResolvedAuth::None, &chain)
            .unwrap_err();

    // Assert
    assert_eq!(
        dev_prepared.options(),
        &HttpExecutionOptions {
            timeout: Duration::from_secs(10),
            follow_redirects: true,
            max_redirects: 3,
            verify_tls: false,
        }
    );
    assert_eq!(
        prod_prepared.options(),
        &HttpExecutionOptions {
            timeout: Duration::from_secs(10),
            follow_redirects: true,
            max_redirects: 3,
            verify_tls: true,
        }
    );
    assert!(matches!(
        broken_issues.as_slice(),
        [ValidationIssue::InvalidOption { option, value, .. }]
            if option == "verify_tls" && value == "maybe"
    ));
}

/// Validates `specs/requests/request-execution.md` (REQ-011).
#[test]
fn req_011_form_urlencoded_and_multipart_file_upload_encode_and_validate() {
    // Arrange
    let tmp_file = std::env::temp_dir().join(format!(
        "hopper-multipart-test-{}.txt",
        uuid::Uuid::new_v4()
    ));
    std::fs::write(&tmp_file, b"hello multipart file").expect("write temp file");

    let mut env = ResolvedEnvironment::default();
    env.insert(
        "secret_field".to_owned(),
        hopper_core::env::ResolvedValue::Secret(Some(hopper_core::secrets::SecretText::new(
            "s3cr3t",
        ))),
    );
    env.insert(
        "upload_path".to_owned(),
        hopper_core::env::ResolvedValue::Plain(Some(tmp_file.display().to_string())),
    );

    let mut form_req = ApiRequest::new(
        "Form Post",
        HttpMethod::Post,
        "https://api.example.com/form",
    )
    .expect("valid request");
    form_req.set_body(RequestBody::FormUrlEncoded {
        fields: vec![
            KeyValueEntry::new("user", "alice smith"),
            KeyValueEntry::new("token", "{{secret_field}}"),
        ],
    });

    let mut mp_req = ApiRequest::new("Upload", HttpMethod::Post, "https://api.example.com/upload")
        .expect("valid request");
    mp_req.set_body(RequestBody::MultipartForm {
        fields: vec![
            MultipartField::text("title", "Quarterly Report"),
            MultipartField::file("attachment", "{{upload_path}}", None),
        ],
    });

    let mut bad_mp_req = ApiRequest::new(
        "Missing Upload",
        HttpMethod::Post,
        "https://api.example.com/upload",
    )
    .expect("valid request");
    bad_mp_req.set_body(RequestBody::MultipartForm {
        fields: vec![MultipartField::file(
            "attachment",
            "/nonexistent/hopper-does-not-exist.bin",
            None,
        )],
    });

    // Act
    let prepared_form =
        prepare_request(&form_req, &env, &ResolvedAuth::None).expect("prepare form");
    let prepared_mp =
        prepare_request(&mp_req, &env, &ResolvedAuth::None).expect("prepare multipart");
    let bad_mp_issues = prepare_request(&bad_mp_req, &env, &ResolvedAuth::None).unwrap_err();
    let _ = std::fs::remove_file(&tmp_file);

    // Assert: urlencoded
    let form_body = prepared_form.body().expect("form body");
    assert_eq!(
        form_body.content_type(),
        Some("application/x-www-form-urlencoded")
    );
    assert!(form_body.is_sensitive());
    assert_eq!(
        std::str::from_utf8(form_body.bytes()).unwrap(),
        "user=alice+smith&token=s3cr3t"
    );
    assert!(!format!("{prepared_form:?}").contains("s3cr3t"));

    // Assert: multipart file upload
    let mp_body = prepared_mp.body().expect("multipart body");
    let mp_ct = mp_body.content_type().expect("multipart ct");
    assert!(mp_ct.starts_with("multipart/form-data; boundary=----HopperBoundary"));
    let mp_text = std::str::from_utf8(mp_body.bytes()).expect("utf8 multipart");
    assert!(mp_text.contains("Content-Disposition: form-data; name=\"title\""));
    assert!(mp_text.contains("Quarterly Report"));
    assert!(mp_text.contains("name=\"attachment\"; filename=\"hopper-multipart-test-"));
    assert!(mp_text.contains("Content-Type: text/plain"));
    assert!(mp_text.contains("hello multipart file"));

    // Assert: missing file reports InvalidBodyFormat pre-flight
    assert!(matches!(
        bad_mp_issues.as_slice(),
        [ValidationIssue::InvalidBodyFormat { content_type, reason }]
            if content_type == "multipart/form-data" && reason.contains("failed to read file")
    ));

    // Explicit `Content-Type: multipart/form-data` header receives generated boundary parameter
    let mut explicit_mp = ApiRequest::new(
        "Explicit MP",
        HttpMethod::Post,
        "https://api.example.com/upload",
    )
    .expect("explicit mp");
    explicit_mp.add_header(KeyValueEntry::new("Content-Type", "multipart/form-data"));
    explicit_mp.set_body(RequestBody::MultipartForm {
        fields: vec![MultipartField::text("note", "ok")],
    });
    let prepared_explicit_mp =
        prepare_request(&explicit_mp, &env, &ResolvedAuth::None).expect("prepare explicit mp");
    let ct_hdr = prepared_explicit_mp
        .headers()
        .iter()
        .find(|h| h.name().eq_ignore_ascii_case("content-type"))
        .expect("explicit multipart Content-Type header");
    assert!(
        ct_hdr
            .value()
            .starts_with("multipart/form-data; boundary=----HopperBoundary")
    );

    // CRLF injection in file content_type is rejected pre-flight
    let crlf_tmp = std::env::temp_dir().join("hopper-crlf-ct-test.txt");
    std::fs::write(&crlf_tmp, b"ok").expect("write crlf test file");
    let mut crlf_mp = ApiRequest::new(
        "CRLF MP",
        HttpMethod::Post,
        "https://api.example.com/upload",
    )
    .expect("crlf mp");
    crlf_mp.set_body(RequestBody::MultipartForm {
        fields: vec![MultipartField::file(
            "doc",
            crlf_tmp.to_string_lossy().to_string(),
            Some("text/plain\r\nX-Injected: evil".to_owned()),
        )],
    });
    let crlf_issues = prepare_request(&crlf_mp, &env, &ResolvedAuth::None).unwrap_err();
    let _ = std::fs::remove_file(&crlf_tmp);
    assert!(crlf_issues.iter().any(|i| matches!(
        i,
        ValidationIssue::InvalidBodyFormat { reason, .. } if reason.contains("invalid Content-Type")
    )));
}

/// Validates `specs/requests/request-execution.md` (REQ-015).
#[test]
fn req_015_api_key_header_prefix_expands_templates_ignores_query_and_deserializes_legacy_json() {
    // Arrange
    let mut env = ResolvedEnvironment::default();
    env.insert(
        "scheme",
        hopper_core::ResolvedValue::Plain(Some("CustomKey".to_owned())),
    );

    let request = ApiRequest::new(
        "ApiKey Prefix",
        HttpMethod::Get,
        "https://api.example.com/v1",
    )
    .expect("valid request");

    let static_prefix_auth = ResolvedAuth::ApiKey {
        key: "Authorization".to_owned(),
        value: ResolvedAuthValue::Secret(Some(SecretText::new("secret-xyz-123"))),
        location: ApiKeyLocation::Header,
        prefix: Some("ApiKey".to_owned()),
    };
    let templated_prefix_auth = ResolvedAuth::ApiKey {
        key: "Authorization".to_owned(),
        value: ResolvedAuthValue::Secret(Some(SecretText::new("secret-abc-456"))),
        location: ApiKeyLocation::Header,
        prefix: Some("{{scheme}}".to_owned()),
    };
    let query_with_prefix_auth = ResolvedAuth::ApiKey {
        key: "api_key".to_owned(),
        value: ResolvedAuthValue::Secret(Some(SecretText::new("query-secret-789"))),
        location: ApiKeyLocation::Query,
        prefix: Some("ApiKey".to_owned()),
    };
    let legacy_json = r#"{"kind":"api_key","key":"X-API-Key","value":{"mode":"plain","data":"abc"},"location":"header"}"#;

    // Act
    let static_prepared =
        prepare_request(&request, &env, &static_prefix_auth).expect("static prefix valid");
    let templated_prepared =
        prepare_request(&request, &env, &templated_prefix_auth).expect("templated prefix valid");
    let query_prepared =
        prepare_request(&request, &env, &query_with_prefix_auth).expect("query auth valid");
    let legacy_auth: hopper_core::AuthConfig =
        serde_json::from_str(legacy_json).expect("deserialize legacy ApiKey JSON");
    let debug_all = format!("{static_prepared:?} {templated_prepared:?} {query_prepared:?}");

    // Assert
    assert_eq!(static_prepared.headers().len(), 1);
    assert_eq!(static_prepared.headers()[0].name(), "Authorization");
    assert_eq!(
        static_prepared.headers()[0].value(),
        "ApiKey secret-xyz-123"
    );
    assert!(static_prepared.headers()[0].is_sensitive());

    assert_eq!(templated_prepared.headers().len(), 1);
    assert_eq!(templated_prepared.headers()[0].name(), "Authorization");
    assert_eq!(
        templated_prepared.headers()[0].value(),
        "CustomKey secret-abc-456"
    );

    assert_eq!(
        query_prepared.url(),
        "https://api.example.com/v1?api_key=query-secret-789"
    );
    assert_eq!(
        query_prepared.redacted_url(),
        "https://api.example.com/v1?api_key=[REDACTED]"
    );

    assert!(!debug_all.contains("secret-xyz-123"));
    assert!(!debug_all.contains("secret-abc-456"));
    assert!(!debug_all.contains("query-secret-789"));

    assert_eq!(
        legacy_auth,
        hopper_core::AuthConfig::ApiKey {
            key: "X-API-Key".to_owned(),
            value: hopper_core::AuthValue::Plain("abc".to_owned()),
            location: ApiKeyLocation::Header,
            prefix: None,
        }
    );
}
