use hopper_core::env::{Environment, EnvironmentEntry};
use hopper_core::execution::MockHttpExecutor;
use hopper_core::model::{ApiRequest, Collection, Folder, HttpMethod, KeyValueEntry};
use hopper_core::secrets::InMemorySecretVault;
use hopper_core::*;

/// Validates `specs/testing/declarative-tests.md` (TST-001).
#[test]
fn tst_001_test_suite_ast_round_trips_preserves_backcompat_and_remaps_ids_on_duplicate() {
    // Arrange
    let mut collection = Collection::new("Orders API").expect("valid collection");
    assert!(!collection.has_any_tests());

    // Empty collection JSON must omit `"tests"` cleanly.
    let empty_json = serde_json::to_string(&collection).expect("serialize empty collection");
    assert!(!empty_json.contains("\"tests\""));
    let legacy_loaded: Collection =
        serde_json::from_str(&empty_json).expect("deserialize legacy collection without tests");
    assert!(legacy_loaded.tests().is_empty());

    let mut create_req = ApiRequest::new(
        "Create Order",
        HttpMethod::Post,
        "https://api.example.com/orders",
    )
    .expect("valid request");
    let orig_req_id = create_req.id();

    let mut req_case = TestCase::new("create_order").expect("valid case");
    req_case.steps.push(TestStep::Expect {
        assertions: vec![
            AssertionRule::StatusCode {
                matcher: StatusMatcher::Exact(201),
            },
            AssertionRule::ContentType {
                matcher: StringMatcher::Contains(TestExpr::String("json".to_owned())),
            },
        ],
    });
    req_case.return_value = Some(ReturnExpr::Extract {
        format: ExtractFormat::Json,
        entries: vec![
            ExtractRule {
                key: "order_id".to_owned(),
                path: "$.id".to_owned(),
                secret: false,
            },
            ExtractRule {
                key: "order_token".to_owned(),
                path: "$.token".to_owned(),
                secret: true,
            },
        ],
    });
    let orig_req_case_id = req_case.id;

    create_req.set_tests(TestSuite {
        inline_assertions: vec![AssertionRule::StatusCode {
            matcher: StatusMatcher::Range { min: 200, max: 299 },
        }],
        inline_extractions: Vec::new(),
        cases: vec![req_case],
    });

    let mut folder = Folder::new("Orders").expect("valid folder");
    folder.add_request(create_req);

    let mut flow_case = TestCase::new("order_flow").expect("valid case");
    flow_case.steps.push(TestStep::When {
        target_case_id: orig_req_case_id,
        with: vec![TestVarBinding {
            key: "item".to_owned(),
            value: TestExpr::String("widget".to_owned()),
        }],
        alias: Some("created".to_owned()),
    });
    flow_case.steps.push(TestStep::UseRequest {
        request_id: orig_req_id,
        with: Vec::new(),
    });
    let orig_flow_case_id = flow_case.id;
    folder.set_tests(TestSuite {
        inline_assertions: Vec::new(),
        inline_extractions: Vec::new(),
        cases: vec![flow_case],
    });

    // Act
    let duplicated_folder = folder.duplicate();
    collection.add_folder(folder);
    let json = serde_json::to_string_pretty(&collection).expect("serialize collection");
    let round_tripped: Collection = serde_json::from_str(&json).expect("deserialize collection");

    // Assert
    assert!(collection.has_any_tests());
    assert_eq!(round_tripped, collection);

    let dup_req = &duplicated_folder.requests()[0];
    let dup_req_case = &dup_req.tests().cases[0];
    let dup_flow_case = &duplicated_folder.tests().cases[0];

    assert_ne!(dup_req.id(), orig_req_id);
    assert_ne!(dup_req_case.id, orig_req_case_id);
    assert_ne!(dup_flow_case.id, orig_flow_case_id);
    assert!(matches!(
        &dup_flow_case.steps[0],
        TestStep::When { target_case_id, alias, .. }
            if *target_case_id == dup_req_case.id && alias.as_deref() == Some("created")
    ));
    assert!(matches!(
        &dup_flow_case.steps[1],
        TestStep::UseRequest { request_id, .. } if *request_id == dup_req.id()
    ));
}

/// Validates `specs/testing/declarative-tests.md` (TST-002).
#[tokio::test]
async fn tst_002_ephemeral_runtime_layer_overrides_skips_shadowed_secrets_and_preserves_taint() {
    // Arrange
    let vault = InMemorySecretVault::new();
    vault.initialize("tst-master-key").await.expect("init");
    let enc_base_key = vault.encrypt("persisted-base-secret").await.expect("enc");
    vault.lock().await;

    let mut collection = Collection::new("Runtime Override API").expect("valid collection");
    collection.upsert_base_environment_entry(
        EnvironmentEntry::secret("api_key", Some(enc_base_key)).expect("valid key"),
    );

    let mut dev = Environment::new("Dev").expect("valid env");
    dev.upsert_entry(
        EnvironmentEntry::plain("host", Some("dev.example.com".to_owned())).expect("valid key"),
    );
    let dev_id = dev.id();
    collection.add_environment(dev);

    let mut folder = Folder::new("V1").expect("valid folder");
    folder.upsert_environment_override(
        EnvironmentEntry::plain("version", Some("v1".to_owned())).expect("valid key"),
    );
    let mut request = ApiRequest::new("Ping", HttpMethod::Get, "https://{{host}}/{{version}}/ping")
        .expect("valid request");
    request.add_header(KeyValueEntry::new("X-Api-Key", "{{api_key}}"));
    let request_id = request.id();
    folder.add_request(request);
    collection.add_folder(folder);

    let mut overrides = RuntimeOverrides::new();
    overrides.insert_plain("version", Some("v2".to_owned()));
    overrides.insert_secret("api_key", Some(SecretText::new("ephemeral-tok-999")));

    let mock = MockHttpExecutor::new();
    mock.push_response(Ok(HttpResponse {
        status: 200,
        protocol: Some("HTTP/2".to_owned()),
        headers: Vec::new(),
        body: br#"{"ok":true}"#.to_vec(),
        remote_addr: None,
        tls_info: None,
        redirect_chain: Vec::new(),
        timings: ResponseTimings::default(),
        decoded_content_encoding: None,
        wire_body_len: None,
    }));

    // Act
    let resolved_env = resolve_environment_for_request_with_overrides(
        &collection,
        EnvironmentSelection::Named(dev_id),
        request_id,
        Some(&overrides),
        &vault,
    )
    .await
    .expect("shadowed base secret must not fail when vault is locked");

    let ctx = ExecutionContext::new();
    let outcome = execute_collection_request_with_overrides(
        &collection,
        EnvironmentSelection::Named(dev_id),
        request_id,
        Some(&overrides),
        &vault,
        &ctx,
        &mock,
    )
    .await
    .expect("execute request with runtime overrides");

    // Assert
    assert_eq!(
        resolved_env.get("version").and_then(ResolvedValue::as_str),
        Some("v2")
    );
    let api_key_val = resolved_env.get("api_key").expect("api_key present");
    assert!(api_key_val.is_secret());
    assert_eq!(api_key_val.as_str(), Some("ephemeral-tok-999"));
    assert!(!format!("{overrides:?}").contains("ephemeral-tok-999"));
    assert!(!format!("{resolved_env:?}").contains("ephemeral-tok-999"));

    let ExecutionOutcome::Success { response, attempt } = outcome else {
        panic!("expected ExecutionOutcome::Success, got {outcome:?}");
    };
    assert_eq!(response.status, 200);
    assert_eq!(attempt.sanitized_url, "https://dev.example.com/v2/ping");
    assert!(
        attempt
            .headers
            .iter()
            .any(|(k, v)| k == "X-Api-Key" && v == "[REDACTED]")
    );

    let sent = mock.recorded_requests();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].url(), "https://dev.example.com/v2/ping");
    assert!(!format!("{:?}", sent[0]).contains("ephemeral-tok-999"));
    assert_eq!(
        sent[0]
            .headers()
            .iter()
            .find(|h| h.name() == "X-Api-Key")
            .map(|h| (h.value(), h.is_sensitive())),
        Some(("ephemeral-tok-999", true))
    );
}
