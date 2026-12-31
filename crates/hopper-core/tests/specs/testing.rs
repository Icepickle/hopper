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
        entrypoints: Vec::new(),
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
        entrypoints: vec![TestInvocation {
            target_case_id: orig_flow_case_id,
            with: Vec::new(),
            alias: None,
        }],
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
    assert_eq!(
        duplicated_folder.tests().entrypoints[0].target_case_id,
        dup_flow_case.id
    );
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

/// Validates `specs/testing/declarative-tests.md` (TST-003).
#[test]
fn tst_003_assertion_evaluator_checks_all_rule_kinds_and_reports_all_failures() {
    // Arrange
    let json_resp = HttpResponse {
        status: 201,
        protocol: Some("HTTP/2".to_owned()),
        headers: vec![
            (
                "Content-Type".to_owned(),
                "application/json; charset=utf-8".to_owned(),
            ),
            ("X-Request-Id".to_owned(), "req-98765".to_owned()),
        ],
        body: br#"{"id":"ord-42","status":"created","items":["a","b"],"total":19.5}"#.to_vec(),
        remote_addr: None,
        tls_info: None,
        redirect_chain: Vec::new(),
        timings: ResponseTimings {
            total: std::time::Duration::from_millis(85),
            ..ResponseTimings::default()
        },
        decoded_content_encoding: None,
        wire_body_len: None,
    };
    let xml_resp = HttpResponse {
        status: 200,
        protocol: Some("HTTP/1.1".to_owned()),
        headers: vec![("content-type".to_owned(), "application/xml".to_owned())],
        body: br#"<order id="42"><item sku="A1">Widget</item><item sku="B2">Gadget</item></order>"#
            .to_vec(),
        remote_addr: None,
        tls_info: None,
        redirect_chain: Vec::new(),
        timings: ResponseTimings::default(),
        decoded_content_encoding: None,
        wire_body_len: None,
    };
    let env = ResolvedEnvironment::default();
    let ctx = TestContext::new();

    let json_rules = vec![
        AssertionRule::StatusCode {
            matcher: StatusMatcher::Range { min: 200, max: 299 },
        },
        AssertionRule::ContentType {
            matcher: StringMatcher::Contains(TestExpr::String("json".to_owned())),
        },
        AssertionRule::BodySize {
            matcher: NumericMatcher::Bounds {
                min: Some(10),
                max: Some(1024),
            },
        },
        AssertionRule::DurationMs {
            matcher: DurationMatcher::LessThanMs(200),
        },
        AssertionRule::Header {
            name: "x-request-id".to_owned(),
            matcher: ValueMatcher::Matches("^req-[0-9]+$".to_owned()),
        },
        AssertionRule::JsonPath {
            path: "$.items.length()".to_owned(),
            matcher: ValueMatcher::GreaterOrEqual(TestExpr::Integer(2)),
        },
        AssertionRule::JsonPath {
            path: "$.total".to_owned(),
            matcher: ValueMatcher::Equals(TestExpr::Number("19.5".to_owned())),
        },
        // Intentional failures to verify all-at-once reporting:
        AssertionRule::StatusCode {
            matcher: StatusMatcher::OneOf(vec![200, 204]),
        },
        AssertionRule::JsonPath {
            path: "$.status".to_owned(),
            matcher: ValueMatcher::Equals(TestExpr::String("failed".to_owned())),
        },
    ];
    let xml_rules = vec![
        AssertionRule::XmlPath {
            path: "/order/item[1]/@sku".to_owned(),
            matcher: ValueMatcher::Equals(TestExpr::String("A1".to_owned())),
        },
        AssertionRule::XmlPath {
            path: "/order/item[2]/text()".to_owned(),
            matcher: ValueMatcher::Equals(TestExpr::String("Gadget".to_owned())),
        },
    ];

    // Act
    let json_results = evaluate_assertions(&json_rules, &json_resp, &env, &ctx);
    let xml_results = evaluate_assertions(&xml_rules, &xml_resp, &env, &ctx);

    // Assert
    assert_eq!(json_results.len(), 9);
    assert_eq!(json_results.iter().filter(|r| r.passed).count(), 7);
    assert_eq!(json_results.iter().filter(|r| !r.passed).count(), 2);
    assert!(!json_results[7].passed && json_results[7].actual == "201");
    assert!(!json_results[8].passed && json_results[8].actual == "created");
    assert!(xml_results.iter().all(|r| r.passed));
}

/// Validates `specs/testing/declarative-tests.md` (TST-004).
#[test]
fn tst_004_extractors_support_jsonpath_1based_xpath_and_headers_and_reject_zero_based_xpath() {
    // Arrange
    let json_resp = HttpResponse {
        status: 200,
        protocol: None,
        headers: vec![("Location".to_owned(), "/orders/99".to_owned())],
        body: br#"{"x-meta.ver":"2","items":[{"id":"first"},{"id":"last"}]}"#.to_vec(),
        remote_addr: None,
        tls_info: None,
        redirect_chain: Vec::new(),
        timings: ResponseTimings::default(),
        decoded_content_encoding: None,
        wire_body_len: None,
    };
    let xml_resp = HttpResponse {
        status: 200,
        protocol: None,
        headers: Vec::new(),
        body: br#"<order><item sku="SKU-1">One</item><item sku="SKU-2">Two</item></order>"#
            .to_vec(),
        remote_addr: None,
        tls_info: None,
        redirect_chain: Vec::new(),
        timings: ResponseTimings::default(),
        decoded_content_encoding: None,
        wire_body_len: None,
    };

    let json_rules = vec![
        ExtractRule {
            key: "ver".to_owned(),
            path: "$['x-meta.ver']".to_owned(),
            secret: false,
        },
        ExtractRule {
            key: "last_id".to_owned(),
            path: "$.items[-1].id".to_owned(),
            secret: false,
        },
        ExtractRule {
            key: "count".to_owned(),
            path: "$.items.length()".to_owned(),
            secret: false,
        },
    ];
    let xml_rules = vec![
        ExtractRule {
            key: "first_sku".to_owned(),
            path: "/order/item[1]/@sku".to_owned(),
            secret: false,
        },
        ExtractRule {
            key: "second_name".to_owned(),
            path: "/order/item[2]/text()".to_owned(),
            secret: false,
        },
    ];
    let header_rules = vec![ExtractRule {
        key: "loc".to_owned(),
        path: "location".to_owned(),
        secret: false,
    }];

    // Act
    let json_out =
        evaluate_extractions(ExtractFormat::Json, &json_rules, &json_resp).expect("json extract");
    let xml_out =
        evaluate_extractions(ExtractFormat::Xml, &xml_rules, &xml_resp).expect("xml extract");
    let header_out = evaluate_extractions(ExtractFormat::Header, &header_rules, &json_resp)
        .expect("header extract");
    let invalid_zero = validate_extract_rule(
        ExtractFormat::Xml,
        &ExtractRule {
            key: "bad".to_owned(),
            path: "/order/item[0]".to_owned(),
            secret: false,
        },
    );

    // Assert
    assert_eq!(
        json_out.get("ver").and_then(ResolvedValue::as_str),
        Some("2")
    );
    assert_eq!(
        json_out.get("last_id").and_then(ResolvedValue::as_str),
        Some("last")
    );
    assert_eq!(
        json_out.get("count").and_then(ResolvedValue::as_str),
        Some("2")
    );
    assert_eq!(
        xml_out.get("first_sku").and_then(ResolvedValue::as_str),
        Some("SKU-1")
    );
    assert_eq!(
        xml_out.get("second_name").and_then(ResolvedValue::as_str),
        Some("Two")
    );
    assert_eq!(
        header_out.get("loc").and_then(ResolvedValue::as_str),
        Some("/orders/99")
    );
    assert!(
        invalid_zero
            .expect_err("0-based XPath must fail validation")
            .contains("1-based")
    );
}

/// Validates `specs/testing/declarative-tests.md` (TST-005).
#[test]
fn tst_005_secret_extractions_and_sensitive_headers_stay_tainted_and_redacted_in_reports() {
    // Arrange
    let resp = HttpResponse {
        status: 200,
        protocol: None,
        headers: vec![(
            "Set-Cookie".to_owned(),
            "session=cookie-secret-abc; Path=/; HttpOnly".to_owned(),
        )],
        body: br#"{"apiKey":"json-secret-xyz","echo":"mismatch-secret-val"}"#.to_vec(),
        remote_addr: None,
        tls_info: None,
        redirect_chain: Vec::new(),
        timings: ResponseTimings::default(),
        decoded_content_encoding: None,
        wire_body_len: None,
    };

    // Act: extract secret JSON field and sensitive Set-Cookie header (even with secret=false)
    let json_extracted = evaluate_extractions(
        ExtractFormat::Json,
        &[ExtractRule {
            key: "api_key".to_owned(),
            path: "$.apiKey".to_owned(),
            secret: true,
        }],
        &resp,
    )
    .expect("extract json secret");
    let cookie_extracted = evaluate_extractions(
        ExtractFormat::Header,
        &[
            ExtractRule {
                key: "session_cookie".to_owned(),
                path: "Set-Cookie".to_owned(),
                secret: false,
            },
            ExtractRule {
                key: "padded_cookie".to_owned(),
                path: " Set-Cookie ".to_owned(),
                secret: false,
            },
        ],
        &resp,
    )
    .expect("extract set-cookie");
    assert!(
        cookie_extracted
            .get("padded_cookie")
            .is_some_and(ResolvedValue::is_secret),
        "untrimmed sensitive header path must still be secret-tainted"
    );

    let mut ctx = TestContext::new();
    ctx.merge(&json_extracted);
    ctx.merge(&cookie_extracted);

    let env = ResolvedEnvironment::default();
    let results = evaluate_assertions(
        &[
            AssertionRule::JsonPath {
                path: "$.echo".to_owned(),
                matcher: ValueMatcher::Equals(TestExpr::CtxPath(vec![
                    "ctx".to_owned(),
                    "api_key".to_owned(),
                ])),
            },
            AssertionRule::Header {
                name: "Set-Cookie".to_owned(),
                matcher: ValueMatcher::Contains(TestExpr::String("nonexistent".to_owned())),
            },
        ],
        &resp,
        &env,
        &ctx,
    );
    let all_ok = results.iter().all(|r| r.passed);
    let report = TestRunReport::from_results(
        vec![TestCaseRunResult::with_status(
            None,
            "Secret Hygiene Check",
            "Request: Login",
            if all_ok {
                hopper_core::TestCaseStatus::Passed
            } else {
                hopper_core::TestCaseStatus::Failed
            },
            5,
            results,
            None,
        )],
        5,
    );
    let report_json = serde_json::to_string_pretty(&report).expect("serialize report");
    let ctx_debug = format!("{ctx:?}");

    // Assert
    assert!(
        json_extracted
            .get("api_key")
            .is_some_and(ResolvedValue::is_secret)
    );
    assert!(
        cookie_extracted
            .get("session_cookie")
            .is_some_and(ResolvedValue::is_secret)
    );
    assert!(!ctx_debug.contains("json-secret-xyz"));
    assert!(!ctx_debug.contains("cookie-secret-abc"));

    assert!(!report.all_passed());
    assert!(!report_json.contains("json-secret-xyz"));
    assert!(!report_json.contains("cookie-secret-abc"));
    assert!(!report_json.contains("mismatch-secret-val"));
    assert!(report_json.contains("[REDACTED]"));
}
