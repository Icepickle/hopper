//! Black-box integration tests validating `specs/testing/dsl-scripting.md`.

use hopper_core::{
    ApiRequest, AssertionRule, Collection, DurationMatcher, ExtractFormat, Folder, HttpMethod,
    NumericMatcher, ReturnExpr, StatusMatcher, StringMatcher, TestExpr, TestStep, ValueMatcher,
};
use hopper_scripting::{ScriptScope, compile_script, format_suite, validate_collection_tests};

/// Validates `specs/testing/dsl-scripting.md` (DSL-001).
#[test]
fn dsl_001_lossless_parsing_ast_compilation_formatting_and_id_preservation() {
    // Arrange
    let mut collection = Collection::new("Storefront").expect("collection");
    let create_req = ApiRequest::new(
        "Create Account",
        HttpMethod::Post,
        "https://api.example.com/accounts",
    )
    .expect("create req");
    let get_req = ApiRequest::new(
        "Get Account",
        HttpMethod::Get,
        "https://api.example.com/accounts/{{id}}",
    )
    .expect("get req");
    let create_req_id = create_req.id();
    let get_req_id = get_req.id();

    let mut folder = Folder::new("Accounts").expect("folder");
    let folder_id = folder.id();
    folder.add_request(create_req);
    folder.add_request(get_req);
    collection.add_folder(folder);

    let req_dsl = r#"
        # Request-level inline assertions, extraction, and reusable helper
        expect {
            code: 200..299,
            contentType: == 'application/json',
            size: { min: 2, max: 65536 },
            duration: < 2s,
            headers: ['X-Request-Id', 'X-Env=prod', X-Trace: matches '^tr-[0-9]+$'],
            json: {
                '$.status': 'ok',
                '$.count': >= 1,
                '$.deleted_at': null,
                '$.meta': notNull
            },
            xml: {
                '/order/item[1]/@sku': 'SKU-1'
            }
        }

        extract(header) {
            ver: '$Version'
        } as hdrs

        define create_account(ctx)
            // Apply runtime overrides to this request
            with { email: ctx.email, role: 'member' }
            expect {
                code: [200, 201],
                contentType: 'json',
                duration: 500ms,
                json: { '$.id': exists }
            }
            return extract(json) {
                account_id: '$.id',
                secret api_key: '$.apiKey'
            }
        end
    "#;

    // Act 1: Compile Request DSL, persist onto collection, format back, and recompile.
    let req_suite = compile_script(&collection, ScriptScope::Request(create_req_id), req_dsl)
        .expect("request DSL must compile");
    let orig_case_id = req_suite.cases[0].id;
    collection
        .find_request_mut(create_req_id)
        .expect("req mut")
        .set_tests(req_suite.clone());

    let formatted_req = format_suite(&collection, ScriptScope::Request(create_req_id), &req_suite);
    let recompiled_req = compile_script(
        &collection,
        ScriptScope::Request(create_req_id),
        &formatted_req,
    )
    .expect("formatted request DSL must recompile losslessly");

    // Act 2: Compile Folder DSL calling the Request's `create_account` helper and `Get Account`.
    // Format BEFORE saving onto `collection` to verify unsaved suites format cleanly without UUIDs.
    let folder_dsl = r#"
        define account_lifecycle(ctx)
            when create_account with { email: 'smoke@example.com' } as user_a
            use 'Get Account' with { id: ctx.user_a.account_id, api_key: ctx.user_a.api_key }
            expect {
                code: 200,
                json: { '$.id': ctx.user_a.account_id }
            }
            return { created_id: ctx.user_a.account_id }
        end

        when account_lifecycle
    "#;
    let folder_suite = compile_script(&collection, ScriptScope::Folder(folder_id), folder_dsl)
        .expect("folder DSL must compile");
    let formatted_unsaved_folder =
        format_suite(&collection, ScriptScope::Folder(folder_id), &folder_suite);
    assert!(
        formatted_unsaved_folder.contains("when account_lifecycle"),
        "unsaved suite formatting must resolve own cases by name, got:\n{formatted_unsaved_folder}"
    );
    let recompiled_unsaved = compile_script(
        &collection,
        ScriptScope::Folder(folder_id),
        &formatted_unsaved_folder,
    )
    .expect("unsaved formatted folder DSL must recompile");
    assert_eq!(recompiled_unsaved.entrypoints.len(), 1);

    collection
        .find_folder_mut(folder_id)
        .expect("folder mut")
        .set_tests(folder_suite.clone());

    let formatted_folder = format_suite(&collection, ScriptScope::Folder(folder_id), &folder_suite);
    let recompiled_folder = compile_script(
        &collection,
        ScriptScope::Folder(folder_id),
        &formatted_folder,
    )
    .expect("formatted folder DSL must recompile losslessly");

    // Act 3: Edit the request DSL keeping `create_account` name and verify TestCaseId preservation.
    let edited_req_dsl = r#"
        define create_account(ctx)
            with { email: ctx.email, role: 'admin' }
            expect { code: 201 }
        end
    "#;
    let edited_req_suite = compile_script(
        &collection,
        ScriptScope::Request(create_req_id),
        edited_req_dsl,
    )
    .expect("edited request DSL must compile");

    // Assert
    assert_eq!(recompiled_req, req_suite);
    assert_eq!(req_suite.inline_extractions.len(), 1);
    assert_eq!(
        req_suite.inline_extractions[0].format,
        ExtractFormat::Header
    );
    assert_eq!(
        req_suite.inline_extractions[0].alias.as_deref(),
        Some("hdrs")
    );
    assert_eq!(recompiled_folder, folder_suite);
    assert_eq!(
        edited_req_suite.cases[0].id, orig_case_id,
        "unchanged case name must preserve TestCaseId so parent `when` references survive edits"
    );
    assert!(validate_collection_tests(&collection).is_empty());

    // Spot-check key parsed AST nodes
    assert!(
        req_suite
            .inline_assertions
            .contains(&AssertionRule::StatusCode {
                matcher: StatusMatcher::Range { min: 200, max: 299 },
            })
    );
    assert!(
        req_suite
            .inline_assertions
            .contains(&AssertionRule::ContentType {
                matcher: StringMatcher::Equals(TestExpr::String("application/json".to_owned())),
            })
    );
    assert!(
        req_suite
            .inline_assertions
            .contains(&AssertionRule::BodySize {
                matcher: NumericMatcher::Bounds {
                    min: Some(2),
                    max: Some(65536),
                },
            })
    );
    assert!(
        req_suite
            .inline_assertions
            .contains(&AssertionRule::DurationMs {
                matcher: DurationMatcher::LessThanMs(2000),
            })
    );
    assert!(
        req_suite
            .inline_assertions
            .contains(&AssertionRule::JsonPath {
                path: "$.deleted_at".to_owned(),
                matcher: ValueMatcher::IsNull,
            })
    );
    assert!(matches!(
        &req_suite.cases[0].steps[1],
        TestStep::Expect { assertions }
            if assertions.contains(&AssertionRule::DurationMs {
                matcher: DurationMatcher::LessOrEqualMs(500),
            })
    ));
    assert!(matches!(
        &req_suite.cases[0].return_value,
        Some(ReturnExpr::Extract { format: ExtractFormat::Json, entries })
            if entries.len() == 2 && !entries[0].secret && entries[1].secret
    ));
    assert!(matches!(
        &folder_suite.cases[0].steps[0],
        TestStep::When { target_case_id, alias, .. }
            if *target_case_id == orig_case_id && alias.as_deref() == Some("user_a")
    ));
    assert!(matches!(
        &folder_suite.cases[0].steps[1],
        TestStep::UseRequest { request_id, .. } if *request_id == get_req_id
    ));
    assert_eq!(folder_suite.entrypoints.len(), 1);
    assert_eq!(
        folder_suite.entrypoints[0].target_case_id,
        folder_suite.cases[0].id
    );
}

/// Validates `specs/testing/dsl-scripting.md` (DSL-002).
#[test]
fn dsl_002_downward_only_scoping_ambiguity_and_scope_rule_enforcement() {
    // Arrange
    let mut collection = Collection::new("Shop").expect("collection");

    let mut auth_folder = Folder::new("Auth").expect("auth");
    let auth_folder_id = auth_folder.id();
    let auth_ping =
        ApiRequest::new("Ping", HttpMethod::Get, "https://a.test/auth/ping").expect("r");
    let auth_ping_id = auth_ping.id();
    auth_folder.add_request(auth_ping);

    let mut orders_folder = Folder::new("Orders").expect("orders");
    let orders_folder_id = orders_folder.id();
    let orders_ping =
        ApiRequest::new("Ping", HttpMethod::Get, "https://a.test/orders/ping").expect("r");
    let orders_ping_id = orders_ping.id();
    let slash_req =
        ApiRequest::new("GET /orders", HttpMethod::Get, "https://a.test/orders").expect("slash");
    let slash_req_id = slash_req.id();
    orders_folder.add_request(orders_ping);
    orders_folder.add_request(slash_req);

    let root_ping = ApiRequest::new("Ping", HttpMethod::Get, "https://a.test/ping").expect("root");
    let root_ping_id = root_ping.id();

    collection.add_request(root_ping);
    collection.add_folder(auth_folder);
    collection.add_folder(orders_folder);

    // Add a top-level case on Collection to test upward rejection from Folder.
    let col_suite = compile_script(
        &collection,
        ScriptScope::Collection,
        "define col_helper(ctx)\n  use 'Auth/Ping'\nend",
    )
    .expect("collection script with relative path compiles");
    let col_case_id = col_suite.cases[0].id;
    collection.set_tests(col_suite);

    // Act
    // 1. Ambiguous short name at Collection scope fails with conflicting paths.
    let ambiguous_err = compile_script(
        &collection,
        ScriptScope::Collection,
        "define check(ctx)\n  use 'Ping'\nend",
    )
    .expect_err("ambiguous short name must fail");

    // 2. Relative path, current-scope `./Name`, slash-containing short name, and UUID all resolve.
    let by_path = compile_script(
        &collection,
        ScriptScope::Collection,
        "define check(ctx)\n  use 'Orders/Ping'\n  use './Ping'\n  use 'GET /orders'\nend",
    )
    .expect("relative path, ./Name, and slash-containing name resolve");
    let formatted_disambig = format_suite(&collection, ScriptScope::Collection, &by_path);
    assert!(
        formatted_disambig.contains("'./Ping'"),
        "current-scope colliding item must format as './Ping', got:\n{formatted_disambig}"
    );
    assert!(
        formatted_disambig.contains("'GET /orders'"),
        "unique slash-containing name must format cleanly, got:\n{formatted_disambig}"
    );
    let recompiled_disambig =
        compile_script(&collection, ScriptScope::Collection, &formatted_disambig)
            .expect("formatted disambiguated script must recompile losslessly");
    assert_eq!(recompiled_disambig.cases[0].steps, by_path.cases[0].steps);

    let by_uuid_src = format!("define check(ctx)\n  use {orders_ping_id}\nend");
    let by_uuid =
        compile_script(&collection, ScriptScope::Collection, &by_uuid_src).expect("UUID resolves");

    // 3. Sibling folder request referenced by name or UUID from Orders must fail.
    let sibling_name_err = compile_script(
        &collection,
        ScriptScope::Folder(orders_folder_id),
        "define bad(ctx)\n  use 'Auth/Ping'\nend",
    )
    .expect_err("sibling folder path must fail");
    let sibling_uuid_src = format!("define bad(ctx)\n  use {auth_ping_id}\nend");
    let sibling_uuid_err = compile_script(
        &collection,
        ScriptScope::Folder(orders_folder_id),
        &sibling_uuid_src,
    )
    .expect_err("sibling UUID must fail");

    // 4. Upward case reference from Auth folder to Collection case (by name and by UUID) must fail.
    let upward_name_err = compile_script(
        &collection,
        ScriptScope::Folder(auth_folder_id),
        "define bad(ctx)\n  when col_helper\nend",
    )
    .expect_err("upward case name must fail");
    let upward_uuid_src = format!("define bad(ctx)\n  when {col_case_id}\nend");
    let upward_uuid_err = compile_script(
        &collection,
        ScriptScope::Folder(auth_folder_id),
        &upward_uuid_src,
    )
    .expect_err("upward case UUID must fail");

    // 5. Request-only top-level `expect` and standalone `with` at Folder scope must fail.
    let folder_expect_err = compile_script(
        &collection,
        ScriptScope::Folder(auth_folder_id),
        "expect { code: 200 }",
    )
    .expect_err("top-level expect at folder scope must fail");
    let folder_with_err = compile_script(
        &collection,
        ScriptScope::Folder(auth_folder_id),
        "define bad(ctx)\n  with { a: '1' }\nend",
    )
    .expect_err("standalone with at folder scope must fail");

    // Assert
    assert!(ambiguous_err[0].message.contains("ambiguous"));
    assert!(ambiguous_err[0].message.contains("'./Ping'"));
    assert!(ambiguous_err[0].message.contains("Auth/Ping"));
    assert!(ambiguous_err[0].message.contains("Orders/Ping"));
    assert!(matches!(
        &by_path.cases[0].steps[0],
        TestStep::UseRequest { request_id, .. } if *request_id == orders_ping_id
    ));
    assert!(matches!(
        &by_path.cases[0].steps[1],
        TestStep::UseRequest { request_id, .. } if *request_id == root_ping_id
    ));
    assert!(matches!(
        &by_path.cases[0].steps[2],
        TestStep::UseRequest { request_id, .. } if *request_id == slash_req_id
    ));
    assert!(matches!(
        &by_uuid.cases[0].steps[0],
        TestStep::UseRequest { request_id, .. } if *request_id == orders_ping_id
    ));
    assert!(sibling_name_err[0].message.contains("not found"));
    assert!(
        sibling_uuid_err[0]
            .message
            .contains("outside downward scope")
    );
    assert!(
        upward_name_err[0]
            .message
            .contains("outside downward scope")
    );
    assert!(
        upward_uuid_err[0]
            .message
            .contains("outside downward scope")
    );
    assert!(folder_expect_err[0].span.is_some());
    assert!(folder_with_err[0].span.is_some());
}

/// Validates `specs/testing/dsl-scripting.md` (DSL-003).
#[test]
fn dsl_003_preflight_rule_validation_duplicate_cases_and_cycle_detection() {
    // Arrange
    let mut collection = Collection::new("Validation").expect("collection");
    let req = ApiRequest::new("Check", HttpMethod::Get, "https://a.test/check").expect("req");
    let req_id = req.id();
    collection.add_request(req);

    // Act
    let direct_cycle = compile_script(
        &collection,
        ScriptScope::Request(req_id),
        "define self_loop(ctx)\n  when self_loop\nend",
    )
    .expect_err("direct self recursion must fail");

    let indirect_cycle = compile_script(
        &collection,
        ScriptScope::Request(req_id),
        r#"
        define alpha(ctx)
            when beta
        end
        define beta(ctx)
            when alpha
        end
        "#,
    )
    .expect_err("indirect mutual recursion must fail");

    let duplicate_names = compile_script(
        &collection,
        ScriptScope::Request(req_id),
        r#"
        define dup(ctx)
            expect { code: 200 }
        end
        define dup(ctx)
            expect { code: 201 }
        end
        "#,
    )
    .expect_err("duplicate define names must fail");

    let bad_rules = compile_script(
        &collection,
        ScriptScope::Request(req_id),
        r#"
        expect {
            xml: { '/order/item[0]': exists },
            json: { 'bad_path': matches '[unclosed' }
        }
        "#,
    )
    .expect_err("invalid XPath, JSONPath, and regex must fail");

    let empty_expect = compile_script(
        &collection,
        ScriptScope::Request(req_id),
        "define empty_case(ctx)\n  expect {}\nend",
    )
    .expect_err("empty expect block must fail");

    let dup_singular = compile_script(
        &collection,
        ScriptScope::Request(req_id),
        "expect { code: 200, code: 201 }",
    )
    .expect_err("duplicate singular field in same expect block must fail");

    let bad_ctx_paths = compile_script(
        &collection,
        ScriptScope::Request(req_id),
        r#"
        define bad_ctx(ctx)
            with { a: wrong.key, b: ctx.too.many.segments }
            expect { code: 200 }
        end
        "#,
    )
    .expect_err("invalid ctx paths must fail statically");

    let reserved_name = compile_script(
        &collection,
        ScriptScope::Request(req_id),
        "define end(ctx)\n  expect { code: 200 }\nend",
    )
    .expect_err("reserved keyword as case name must fail");

    let uuid_as_define_name = compile_script(
        &collection,
        ScriptScope::Request(req_id),
        "define 12345678-9abc-4def-8012-34567890abcd(ctx)\n  expect { code: 200 }\nend",
    )
    .expect_err("digit-leading bare UUID must be rejected as define identifier");

    let uuid_as_ctx_param = compile_script(
        &collection,
        ScriptScope::Request(req_id),
        "define ok_case(12345678-9abc-4def-8012-34567890abcd)\n  expect { code: 200 }\nend",
    )
    .expect_err("digit-leading bare UUID must be rejected as ctx parameter");

    let uuid_as_alias = compile_script(
        &collection,
        ScriptScope::Request(req_id),
        "define helper(ctx)\n  expect { code: 200 }\nend\ndefine caller(ctx)\n  when helper as 12345678-9abc-4def-8012-34567890abcd\nend",
    )
    .expect_err("digit-leading bare UUID must be rejected as 'as' alias");

    // Persisted invalid inline_extractions on a Folder and non-EBNF programmatic case name
    // must be flagged by validate_collection_tests.
    let mut bad_col = Collection::new("Persisted Check").expect("col");
    let mut bad_folder = Folder::new("F").expect("folder");
    bad_folder.set_tests(hopper_core::TestSuite {
        inline_extractions: vec![hopper_core::ExtractBlock {
            format: ExtractFormat::Xml,
            entries: vec![hopper_core::ExtractRule {
                key: "x".to_owned(),
                path: "/a/b[0]".to_owned(),
                secret: false,
            }],
            alias: None,
        }],
        cases: vec![hopper_core::TestCase::new("1234-invalid-ident").expect("case")],
        ..hopper_core::TestSuite::default()
    });
    bad_col.add_folder(bad_folder);
    let persisted_diags = validate_collection_tests(&bad_col);

    // Assert
    assert!(direct_cycle.iter().any(|d| d.message.contains("cyclic")));
    assert!(indirect_cycle.iter().any(|d| {
        d.message.contains("cyclic") && d.message.contains("alpha") && d.message.contains("beta")
    }));
    assert!(
        duplicate_names
            .iter()
            .any(|d| d.message.contains("duplicate") && d.span.is_some())
    );
    assert!(
        bad_rules
            .iter()
            .any(|d| d.message.contains("1-based") && d.span.is_some())
    );
    assert!(
        bad_rules
            .iter()
            .any(|d| d.message.contains("JSONPath") && d.span.is_some())
    );
    assert!(empty_expect[0].message.contains("at least one"));
    assert!(dup_singular[0].message.contains("duplicate 'code'"));
    assert!(
        bad_ctx_paths
            .iter()
            .any(|d| d.message.contains("must start with 'ctx.'"))
    );
    assert!(
        bad_ctx_paths
            .iter()
            .any(|d| d.message.contains("invalid context path"))
    );
    assert!(reserved_name[0].message.contains("reserved keyword"));
    assert!(!uuid_as_define_name.is_empty());
    assert!(!uuid_as_ctx_param.is_empty());
    assert!(!uuid_as_alias.is_empty());
    assert!(persisted_diags.iter().any(|d| {
        d.message
            .contains("inline_extractions are only valid on Requests")
    }));
    assert!(
        persisted_diags
            .iter()
            .any(|d| d.message.contains("not a valid test case name"))
    );
    assert!(
        persisted_diags
            .iter()
            .any(|d| d.message.contains("1-based"))
    );
}

/// Validates `specs/testing/dsl-scripting.md` (DSL-004).
#[tokio::test]
async fn dsl_004_multi_step_chaining_short_circuit_and_secret_tainting() {
    use hopper_core::{
        EnvironmentSelection, ExecutionContext, HttpResponse, InMemorySecretVault, KeyValueEntry,
        MockHttpExecutor, RequestBody, ResponseTimings,
    };
    use hopper_scripting::run_test_suite;

    fn json_resp(status: u16, body: &[u8]) -> HttpResponse {
        HttpResponse {
            status,
            protocol: Some("HTTP/1.1".to_owned()),
            headers: vec![("content-type".to_owned(), "application/json".to_owned())],
            body: body.to_vec(),
            remote_addr: None,
            tls_info: None,
            redirect_chain: Vec::new(),
            timings: ResponseTimings::default(),
            decoded_content_encoding: None,
            wire_body_len: None,
        }
    }

    // Arrange: Accounts folder with Create Account (request helper) and Get Account.
    let mut collection = Collection::new("Accounts API").expect("collection");
    let mut create_req = ApiRequest::new(
        "Create Account",
        HttpMethod::Post,
        "https://api.example.com/accounts",
    )
    .expect("create req");
    create_req.set_body(RequestBody::Text {
        content: r#"{"email":"{{email}}","role":"{{role}}"}"#.to_owned(),
        content_type: Some("application/json".to_owned()),
    });
    let create_req_id = create_req.id();

    let mut get_req = ApiRequest::new(
        "Get Account",
        HttpMethod::Get,
        "https://api.example.com/accounts/{{id}}",
    )
    .expect("get req");
    get_req.add_header(KeyValueEntry::new("X-Api-Key", "{{api_key}}"));
    let get_req_id = get_req.id();

    let mut folder = Folder::new("Accounts").expect("folder");
    let folder_id = folder.id();
    folder.add_request(create_req);
    folder.add_request(get_req);
    collection.add_folder(folder);

    let req_dsl = r#"
        define create_account(ctx)
            with { email: ctx.email, role: 'member' }
            expect {
                code: 201,
                contentType: 'json',
                json: { '$.id': exists }
            }
            return extract(json) {
                account_id: '$.id',
                secret api_key: '$.apiKey'
            }
        end
    "#;
    let req_suite = compile_script(&collection, ScriptScope::Request(create_req_id), req_dsl)
        .expect("compile request helper");
    collection
        .find_request_mut(create_req_id)
        .expect("req mut")
        .set_tests(req_suite);

    let folder_dsl = r#"
        define lifecycle_default_merge(ctx)
            when create_account with { email: 'smoke@example.com' }
            use 'Get Account' with { id: ctx.account_id, api_key: ctx.api_key }
            expect {
                code: 200,
                json: { '$.id': ctx.account_id }
            }
        end

        define two_users_aliased(ctx)
            when create_account with { email: 'a@example.com' } as user_a
            when create_account with { email: 'b@example.com' } as user_b
            use 'Get Account' with { id: ctx.user_a.account_id, api_key: ctx.user_b.api_key }
            expect { code: 403 }
        end

        define short_circuit_on_callee_fail(ctx)
            when create_account with { email: 'bad' }
            use 'Get Account' with { id: ctx.account_id, api_key: ctx.api_key }
            expect { code: 200 }
        end

        define secret_diff_redacted(ctx)
            when create_account with { email: 'redacted@example.com' }
            use 'Get Account' with { id: ctx.account_id, api_key: ctx.api_key }
            expect {
                code: 200,
                json: { '$.echo': ctx.api_key }
            }
        end

        when lifecycle_default_merge
        when two_users_aliased
        when short_circuit_on_callee_fail
        when secret_diff_redacted
    "#;
    let folder_suite = compile_script(&collection, ScriptScope::Folder(folder_id), folder_dsl)
        .expect("compile folder flows");
    collection
        .find_folder_mut(folder_id)
        .expect("folder mut")
        .set_tests(folder_suite);

    let mock = MockHttpExecutor::new();
    // Flow 1: lifecycle_default_merge (Create -> Get)
    mock.push_response(Ok(json_resp(
        201,
        br#"{"id":"acc-1","apiKey":"secret-key-alpha"}"#,
    )));
    mock.push_response(Ok(json_resp(200, br#"{"id":"acc-1"}"#)));
    // Flow 2: two_users_aliased (Create A -> Create B -> Get A with B's key -> 403)
    mock.push_response(Ok(json_resp(
        201,
        br#"{"id":"acc-a","apiKey":"secret-key-a"}"#,
    )));
    mock.push_response(Ok(json_resp(
        201,
        br#"{"id":"acc-b","apiKey":"secret-key-b"}"#,
    )));
    mock.push_response(Ok(json_resp(403, br#"{"error":"forbidden"}"#)));
    // Flow 3: short_circuit_on_callee_fail (Create returns 400 -> must NOT send Get Account!)
    mock.push_response(Ok(json_resp(400, br#"{"error":"invalid email"}"#)));
    // Flow 4: secret_diff_redacted (Create -> Get returns mismatching echo -> diff must redact!)
    mock.push_response(Ok(json_resp(
        201,
        br#"{"id":"acc-r","apiKey":"ultra-secret-token-999"}"#,
    )));
    mock.push_response(Ok(json_resp(200, br#"{"echo":"wrong-value"}"#)));

    let vault = InMemorySecretVault::new();
    let exec_ctx = ExecutionContext::new();

    // Act
    let out = run_test_suite(
        &collection,
        ScriptScope::Folder(folder_id),
        EnvironmentSelection::BaseOnly,
        &vault,
        &exec_ctx,
        &mock,
    )
    .await;

    let recorded = mock.recorded_requests();
    let report_json = serde_json::to_string_pretty(&out.report).expect("serialize report");

    // Assert
    // Exactly 8 HTTP requests sent (Flow 3 short-circuited after the failed 400 Create!).
    assert_eq!(recorded.len(), 8);
    assert_eq!(recorded[1].url(), "https://api.example.com/accounts/acc-1");
    assert_eq!(
        recorded[1]
            .headers()
            .iter()
            .find(|h| h.name() == "X-Api-Key")
            .map(|h| h.value()),
        Some("secret-key-alpha")
    );
    assert_eq!(recorded[4].url(), "https://api.example.com/accounts/acc-a");
    assert_eq!(
        recorded[4]
            .headers()
            .iter()
            .find(|h| h.name() == "X-Api-Key")
            .map(|h| h.value()),
        Some("secret-key-b")
    );
    assert_eq!(out.report.total_cases, 4);
    assert_eq!(out.report.passed_cases, 2);
    assert_eq!(out.report.failed_cases, 2);
    assert!(out.report.results[0].passed);
    assert!(out.report.results[1].passed);
    assert!(!out.report.results[2].passed);
    assert!(!out.report.results[3].passed);
    assert!(
        !report_json.contains("ultra-secret-token-999"),
        "secret ctx value must never leak into TestRunReport JSON"
    );
    assert!(
        !report_json.contains("secret-key-alpha"),
        "secret ctx values must never leak into TestRunReport JSON"
    );
    assert!(
        report_json.contains("[REDACTED]"),
        "failed assertion against secret ctx value must emit [REDACTED]"
    );
    assert!(out.per_request.iter().any(|(id, _, _)| *id == get_req_id));
}

/// Validates `specs/testing/dsl-scripting.md` (DSL-005).
#[tokio::test]
async fn dsl_005_bottom_up_suite_execution_order_and_dormant_helper_skipping() {
    use hopper_core::{
        EnvironmentSelection, ExecutionContext, HttpResponse, InMemorySecretVault,
        MockHttpExecutor, ResponseTimings,
    };
    use hopper_scripting::run_test_suite;

    fn ok_resp(tag: &str) -> HttpResponse {
        HttpResponse {
            status: 200,
            protocol: Some("HTTP/1.1".to_owned()),
            headers: vec![("content-type".to_owned(), "application/json".to_owned())],
            body: format!(r#"{{"tag":"{tag}"}}"#).into_bytes(),
            remote_addr: None,
            tls_info: None,
            redirect_chain: Vec::new(),
            timings: ResponseTimings::default(),
            decoded_content_encoding: None,
            wire_body_len: None,
        }
    }

    // Arrange: Collection -> Parent Folder -> Child Subfolder, plus dormant helper on root req.
    let mut collection = Collection::new("Pyramid").expect("col");

    let child_req =
        ApiRequest::new("Child Req", HttpMethod::Get, "https://p.test/child").expect("r");
    let child_req_id = child_req.id();
    let mut child_folder = Folder::new("Child").expect("child");
    let child_folder_id = child_folder.id();
    child_folder.add_request(child_req);

    let parent_req =
        ApiRequest::new("Parent Req", HttpMethod::Get, "https://p.test/parent").expect("r");
    let parent_req_id = parent_req.id();
    let mut parent_folder = Folder::new("Parent").expect("parent");
    let parent_folder_id = parent_folder.id();
    parent_folder.add_folder(child_folder);
    parent_folder.add_request(parent_req);

    let root_req = ApiRequest::new("Root Req", HttpMethod::Get, "https://p.test/root").expect("r");
    let root_req_id = root_req.id();
    let dormant_req =
        ApiRequest::new("Dormant Req", HttpMethod::Get, "https://p.test/dormant").expect("r");
    let dormant_req_id = dormant_req.id();

    collection.add_folder(parent_folder);
    collection.add_request(root_req);
    collection.add_request(dormant_req);

    // Child Req: inline assertion
    let s = compile_script(
        &collection,
        ScriptScope::Request(child_req_id),
        "expect { code: 200 }",
    )
    .expect("child req");
    collection
        .find_request_mut(child_req_id)
        .unwrap()
        .set_tests(s);

    // Child Folder: entrypoint
    let s = compile_script(
        &collection,
        ScriptScope::Folder(child_folder_id),
        "define child_flow(ctx)\n  use 'Child Req'\n  expect { code: 200 }\nend\nwhen child_flow",
    )
    .expect("child folder");
    collection
        .find_folder_mut(child_folder_id)
        .unwrap()
        .set_tests(s);

    // Parent Req: inline assertion
    let s = compile_script(
        &collection,
        ScriptScope::Request(parent_req_id),
        "expect { code: 200 }",
    )
    .expect("parent req");
    collection
        .find_request_mut(parent_req_id)
        .unwrap()
        .set_tests(s);

    // Parent Folder: entrypoint
    let s = compile_script(
        &collection,
        ScriptScope::Folder(parent_folder_id),
        "define parent_flow(ctx)\n  use 'Parent Req'\n  expect { code: 200 }\nend\nwhen parent_flow",
    )
    .expect("parent folder");
    collection
        .find_folder_mut(parent_folder_id)
        .unwrap()
        .set_tests(s);

    // Root Req: inline assertion + request-level entrypoint
    let s = compile_script(
        &collection,
        ScriptScope::Request(root_req_id),
        "expect { code: 200 }\ndefine root_req_case(ctx)\n  expect { code: 200 }\nend\nwhen root_req_case",
    )
    .expect("root req");
    collection
        .find_request_mut(root_req_id)
        .unwrap()
        .set_tests(s);

    // Dormant Req: define helper ONLY (no inline expect, no top-level `when`!) -> MUST NOT RUN.
    let s = compile_script(
        &collection,
        ScriptScope::Request(dormant_req_id),
        "define unused_helper(ctx)\n  with { x: ctx.missing_param }\n  expect { code: 200 }\nend",
    )
    .expect("dormant req");
    collection
        .find_request_mut(dormant_req_id)
        .unwrap()
        .set_tests(s);

    // Collection: top-level entrypoint
    let s = compile_script(
        &collection,
        ScriptScope::Collection,
        "define col_e2e(ctx)\n  use 'Root Req'\n  expect { code: 200 }\nend\nwhen col_e2e",
    )
    .expect("col");
    collection.set_tests(s);

    let mock = MockHttpExecutor::new();
    for tag in ["1", "2", "3", "4", "5", "6", "7"] {
        mock.push_response(Ok(ok_resp(tag)));
    }

    let vault = InMemorySecretVault::new();
    let exec_ctx = ExecutionContext::new();

    // Act
    let out = run_test_suite(
        &collection,
        ScriptScope::Collection,
        EnvironmentSelection::BaseOnly,
        &vault,
        &exec_ctx,
        &mock,
    )
    .await;

    // Assert: strict bottom-up order & dormant helper skipped!
    let executed_names: Vec<&str> = out.report.results.iter().map(|r| r.name.as_str()).collect();
    assert_eq!(
        executed_names,
        vec![
            "Child Req",
            "child_flow",
            "Parent Req",
            "parent_flow",
            "Root Req",
            "root_req_case",
            "col_e2e",
        ]
    );
    assert!(out.report.all_passed());
    assert_eq!(out.report.total_cases, 7);
    assert_eq!(out.report.passed_cases, 7);
    assert_eq!(out.report.total_assertions, 7);
    assert_eq!(out.report.passed_assertions, 7);
    assert!(
        mock.recorded_requests()
            .iter()
            .all(|r| r.url() != "https://p.test/dormant"),
        "dormant define helper must never execute standalone"
    );
}

/// Validates `specs/testing/dsl-scripting.md` (DSL-006).
#[tokio::test]
async fn dsl_006_broken_references_mark_cases_inconclusive_with_zero_http_side_effects_while_healthy_tests_run()
 {
    use hopper_core::{
        AssertionRule, EnvironmentSelection, ExecutionContext, HttpResponse, InMemorySecretVault,
        MockHttpExecutor, RequestId, ResponseTimings, StatusMatcher, TestCase, TestCaseRunResult,
        TestCaseStatus, TestInvocation, TestStep, TestSuite,
    };
    use hopper_scripting::run_test_suite;

    fn ok_resp() -> HttpResponse {
        HttpResponse {
            status: 200,
            protocol: Some("HTTP/1.1".to_owned()),
            headers: vec![("content-type".to_owned(), "application/json".to_owned())],
            body: br#"{"ok":true}"#.to_vec(),
            remote_addr: None,
            tls_info: None,
            redirect_chain: Vec::new(),
            timings: ResponseTimings::default(),
            decoded_content_encoding: None,
            wire_body_len: None,
        }
    }

    // Arrange: Collection with:
    // 1. Healthy request `Health` with inline `code == 200` assertion.
    // 2. Side-effecting request `Create Charge` (`POST /charges`) used as step 1 of a broken
    //    multi-step Folder workflow whose step 2 references a deleted `RequestId`.
    // 3. Transitive Collection entrypoint calling a broken Folder helper.
    let mut collection = Collection::new("Inconclusive Suite").expect("collection");

    let mut health =
        ApiRequest::new("Health", HttpMethod::Get, "https://api.test/health").expect("h");
    health.set_tests(TestSuite {
        inline_assertions: vec![AssertionRule::StatusCode {
            matcher: StatusMatcher::Exact(200),
        }],
        ..TestSuite::default()
    });
    let mut charge = ApiRequest::new(
        "Create Charge",
        HttpMethod::Post,
        "https://api.test/charges",
    )
    .expect("c");
    let charge_id = charge.id();
    charge.set_tests(TestSuite::default());

    let mut folder = Folder::new("Payments").expect("folder");
    folder.add_request(health);
    folder.add_request(charge);

    let deleted_req_id = RequestId::new();
    let mut broken_flow = TestCase::new("charge_then_missing").expect("broken flow");
    broken_flow.steps.push(TestStep::UseRequest {
        request_id: charge_id,
        with: Vec::new(),
    });
    broken_flow.steps.push(TestStep::UseRequest {
        request_id: deleted_req_id,
        with: Vec::new(),
    });
    let broken_flow_id = broken_flow.id;
    folder.set_tests(TestSuite {
        cases: vec![broken_flow],
        entrypoints: vec![TestInvocation {
            target_case_id: broken_flow_id,
            with: Vec::new(),
            alias: None,
        }],
        ..TestSuite::default()
    });
    collection.add_folder(folder);

    // Transitive Collection caller invoking the broken Folder case.
    let mut col_caller = TestCase::new("e2e_wrapper").expect("col caller");
    col_caller.steps.push(TestStep::When {
        target_case_id: broken_flow_id,
        with: Vec::new(),
        alias: None,
    });
    let col_caller_id = col_caller.id;
    collection.set_tests(TestSuite {
        cases: vec![col_caller],
        entrypoints: vec![TestInvocation {
            target_case_id: col_caller_id,
            with: Vec::new(),
            alias: None,
        }],
        ..TestSuite::default()
    });

    // Only 1 response queued — for `Health`. If `POST /charges` ever fired, the mock would record it.
    let mock = MockHttpExecutor::new();
    mock.push_response(Ok(ok_resp()));

    let vault = InMemorySecretVault::new();
    let exec_ctx = ExecutionContext::new();

    // Act 1: Run entire Collection suite.
    let out = run_test_suite(
        &collection,
        ScriptScope::Collection,
        EnvironmentSelection::BaseOnly,
        &vault,
        &exec_ctx,
        &mock,
    )
    .await;

    // Act 2: Deserialize legacy v1 JSON omitting `"status"` for both passed=true and passed=false.
    let legacy_pass: TestCaseRunResult = serde_json::from_str(
        r#"{"name":"Legacy Ok","scope_label":"Request: Ok","passed":true,"duration_ms":4}"#,
    )
    .expect("deserialize legacy pass");
    let legacy_fail: TestCaseRunResult = serde_json::from_str(
        r#"{"name":"Legacy Fail","scope_label":"Request: Fail","passed":false,"duration_ms":9}"#,
    )
    .expect("deserialize legacy fail");

    // Assert 1: Healthy `Health` test passed; BOTH broken folder case and transitive collection
    // wrapper were caught pre-execution as `Inconclusive` with ZERO `POST /charges` calls sent!
    assert_eq!(out.report.total_cases, 3);
    assert_eq!(out.report.passed_cases, 1);
    assert_eq!(out.report.failed_cases, 0);
    assert_eq!(out.report.inconclusive_cases, 2);
    assert!(
        !out.report.all_passed(),
        "inconclusive cases must keep all_passed() == false for CI safety"
    );

    assert_eq!(out.report.results[0].name, "Health");
    assert_eq!(
        out.report.results[0].effective_status(),
        TestCaseStatus::Passed
    );
    assert_eq!(out.report.results[1].name, "charge_then_missing");
    assert_eq!(
        out.report.results[1].effective_status(),
        TestCaseStatus::Inconclusive
    );
    assert!(!out.report.results[1].passed);
    assert_eq!(out.report.results[2].name, "e2e_wrapper");
    assert_eq!(
        out.report.results[2].effective_status(),
        TestCaseStatus::Inconclusive
    );

    let recorded = mock.recorded_requests();
    assert_eq!(recorded.len(), 1);
    assert_eq!(recorded[0].url(), "https://api.test/health");

    // Assert 2: Legacy v1 serde backwards compatibility derives status accurately from `passed`.
    assert_eq!(legacy_pass.status, None);
    assert_eq!(legacy_pass.effective_status(), TestCaseStatus::Passed);
    assert_eq!(legacy_fail.status, None);
    assert_eq!(legacy_fail.effective_status(), TestCaseStatus::Failed);
}

/// Validates `specs/testing/dsl-scripting.md` (DSL-007).
#[tokio::test]
async fn dsl_007_locked_vault_inconclusive_with_zero_side_effects_and_shadowed_overrides() {
    use hopper_core::{
        AuthConfig, AuthValue, EnvironmentEntry, EnvironmentSelection, ExecutionContext,
        HttpResponse, InMemorySecretVault, KeyValueEntry, MockHttpExecutor, ResponseTimings,
        SecretVault, TestCaseStatus,
    };
    use hopper_scripting::run_test_suite;

    fn ok_resp() -> HttpResponse {
        HttpResponse {
            status: 200,
            protocol: Some("HTTP/1.1".to_owned()),
            headers: vec![("content-type".to_owned(), "application/json".to_owned())],
            body: br#"{"ok":true}"#.to_vec(),
            remote_addr: None,
            tls_info: None,
            redirect_chain: Vec::new(),
            timings: ResponseTimings::default(),
            decoded_content_encoding: None,
            wire_body_len: None,
        }
    }

    // Arrange: Initialize vault, encrypt secrets, then LOCK the vault.
    let vault = InMemorySecretVault::new();
    let _header = vault.initialize("master-pass").await.expect("init vault");
    let enc_api_key = vault.encrypt("live-secret-api-key").await.expect("enc key");
    let enc_bearer = vault
        .encrypt("live-bearer-token")
        .await
        .expect("enc bearer");
    vault.lock().await;

    let mut collection = Collection::new("Locked Suite").expect("col");
    collection.upsert_base_environment_entry(
        EnvironmentEntry::plain("base_url", Some("https://api.test".to_owned())).expect("key"),
    );
    collection.upsert_base_environment_entry(
        EnvironmentEntry::secret("api_key", Some(enc_api_key)).expect("key"),
    );

    // (a) Public request with inline assertion (no secret referenced).
    let public_req =
        ApiRequest::new("Public Health", HttpMethod::Get, "{{base_url}}/health").expect("req");
    let public_req_id = public_req.id();

    // (b) Request with encrypted AuthConfig::Bearer and inline assertion.
    let mut bearer_req =
        ApiRequest::new("Secret Bearer", HttpMethod::Get, "{{base_url}}/me").expect("req");
    bearer_req.set_auth(AuthConfig::Bearer {
        token: AuthValue::Secret(Some(enc_bearer)),
    });
    let bearer_req_id = bearer_req.id();

    // (c1) Side-effectful public request used as step 1 before an unshadowed secret step 2.
    let charge_req =
        ApiRequest::new("Create Charge", HttpMethod::Post, "{{base_url}}/charges").expect("req");

    // (c2/d) Request referencing `{{api_key}}` in a header.
    let mut keyed_req =
        ApiRequest::new("Keyed Endpoint", HttpMethod::Get, "{{base_url}}/keyed").expect("req");
    keyed_req.set_headers(vec![KeyValueEntry::new("X-Api-Key", "{{api_key}}")]);
    let keyed_req_id = keyed_req.id();

    let mut folder = Folder::new("Workflows").expect("folder");
    let folder_id = folder.id();
    folder.add_request(public_req);
    folder.add_request(bearer_req);
    folder.add_request(charge_req);
    folder.add_request(keyed_req);
    collection.add_folder(folder);

    // Attach inline assertions to Public Health and Secret Bearer.
    let pub_suite = compile_script(
        &collection,
        ScriptScope::Request(public_req_id),
        "expect { code: 200 }",
    )
    .expect("public suite");
    collection
        .find_request_mut(public_req_id)
        .unwrap()
        .set_tests(pub_suite);

    let bearer_suite = compile_script(
        &collection,
        ScriptScope::Request(bearer_req_id),
        "expect { code: 200 }",
    )
    .expect("bearer suite");
    collection
        .find_request_mut(bearer_req_id)
        .unwrap()
        .set_tests(bearer_suite);

    // Dormant helper on Keyed Endpoint that requires unshadowed `{{api_key}}`.
    let keyed_suite = compile_script(
        &collection,
        ScriptScope::Request(keyed_req_id),
        "define call_keyed(ctx)\n  expect { code: 200 }\nend",
    )
    .expect("keyed suite");
    collection
        .find_request_mut(keyed_req_id)
        .unwrap()
        .set_tests(keyed_suite);

    // Folder workflows:
    // 1. `charge_then_secret`: step 1 sends POST /charges, step 2 calls `when call_keyed` (needs
    //    locked `api_key`) -> MUST be caught pre-execution as Inconclusive with ZERO /charges calls.
    // 2. `shadowed_secret_flow`: shadows `api_key` via `with { api_key: 'public-mock' }` -> MUST run and pass!
    let folder_dsl = r#"
define charge_then_secret(ctx)
  use 'Create Charge'
  expect { code: 200 }
  when call_keyed
end

define shadowed_secret_flow(ctx)
  use 'Keyed Endpoint' with { api_key: 'public-mock' }
  expect { code: 200 }
end

when charge_then_secret
when shadowed_secret_flow
"#;
    let folder_suite =
        compile_script(&collection, ScriptScope::Folder(folder_id), folder_dsl).expect("folder");
    collection
        .find_folder_mut(folder_id)
        .unwrap()
        .set_tests(folder_suite);

    // Queue responses for the 2 requests that SHOULD execute: Public Health + shadowed Keyed Endpoint.
    let mock = MockHttpExecutor::new();
    mock.push_response(Ok(ok_resp()));
    mock.push_response(Ok(ok_resp()));
    let exec_ctx = ExecutionContext::new();

    // Act
    let out = run_test_suite(
        &collection,
        ScriptScope::Collection,
        EnvironmentSelection::BaseOnly,
        &vault,
        &exec_ctx,
        &mock,
    )
    .await;

    // Assert
    assert_eq!(out.report.total_cases, 4);
    assert_eq!(out.report.passed_cases, 2);
    assert_eq!(out.report.failed_cases, 0);
    assert_eq!(out.report.inconclusive_cases, 2);
    assert!(!out.report.all_passed());

    let by_name = |name: &str| {
        out.report
            .results
            .iter()
            .find(|r| r.name == name)
            .unwrap_or_else(|| panic!("missing result for {name}"))
    };
    assert_eq!(
        by_name("Public Health").effective_status(),
        TestCaseStatus::Passed
    );
    assert_eq!(
        by_name("shadowed_secret_flow").effective_status(),
        TestCaseStatus::Passed
    );
    assert_eq!(
        by_name("Secret Bearer").effective_status(),
        TestCaseStatus::Inconclusive
    );
    assert!(
        by_name("Secret Bearer")
            .error
            .as_deref()
            .unwrap_or("")
            .contains("vault is locked")
    );
    assert_eq!(
        by_name("charge_then_secret").effective_status(),
        TestCaseStatus::Inconclusive
    );
    assert!(
        by_name("charge_then_secret")
            .error
            .as_deref()
            .unwrap_or("")
            .contains("vault is locked")
    );

    // Verify ZERO HTTP calls were sent to `/charges` or `/me`!
    let recorded = mock.recorded_requests();
    assert_eq!(recorded.len(), 2);
    assert_eq!(recorded[0].url(), "https://api.test/health");
    assert_eq!(recorded[1].url(), "https://api.test/keyed");
    assert_eq!(
        recorded[1]
            .headers()
            .iter()
            .find(|h| h.name() == "X-Api-Key")
            .map(|h| h.value()),
        Some("public-mock")
    );

    // Regression 1: A Request with a public URL and a secret-referencing inline assertion must
    // still run cleanly when invoked via `use 'Req'` in a Folder case (because `use` does not
    // evaluate `Req`'s inline assertions), while `Req`'s own inline test is Inconclusive.
    // Regression 2: Malformed template syntax in `with` (`{{unclosed`) must fail rather than
    // silently passing as a literal string.
    let pub_secret_assert_req = ApiRequest::new(
        "Public With Secret Inline Assert",
        HttpMethod::Get,
        "{{base_url}}/pub-assert",
    )
    .expect("req");
    let pub_secret_assert_id = pub_secret_assert_req.id();
    let mut reg_folder = Folder::new("Regressions").expect("folder");
    let reg_folder_id = reg_folder.id();
    reg_folder.add_request(pub_secret_assert_req);
    collection.add_folder(reg_folder);

    let inline_secret_suite = compile_script(
        &collection,
        ScriptScope::Request(pub_secret_assert_id),
        "expect { headers: [X-Check: '{{api_key}}'] }",
    )
    .expect("inline secret assert");
    collection
        .find_request_mut(pub_secret_assert_id)
        .unwrap()
        .set_tests(inline_secret_suite);

    let reg_folder_suite = compile_script(
        &collection,
        ScriptScope::Folder(reg_folder_id),
        r#"
define reuse_public_endpoint(ctx)
  use 'Public With Secret Inline Assert'
  expect { code: 200 }
end

define bad_template_with(ctx)
  use 'Public With Secret Inline Assert' with { msg: '{{unclosed' }
  expect { code: 200 }
end

when reuse_public_endpoint
when bad_template_with
"#,
    )
    .expect("reg folder suite");
    collection
        .find_folder_mut(reg_folder_id)
        .unwrap()
        .set_tests(reg_folder_suite);

    let reg_mock = MockHttpExecutor::new();
    reg_mock.push_response(Ok(ok_resp()));
    let reg_out = run_test_suite(
        &collection,
        ScriptScope::Folder(reg_folder_id),
        EnvironmentSelection::BaseOnly,
        &vault,
        &exec_ctx,
        &reg_mock,
    )
    .await;

    let reg_by_name = |name: &str| {
        reg_out
            .report
            .results
            .iter()
            .find(|r| r.name == name)
            .unwrap_or_else(|| panic!("missing result for {name}"))
    };
    assert_eq!(
        reg_by_name("Public With Secret Inline Assert").effective_status(),
        TestCaseStatus::Inconclusive
    );
    assert_eq!(
        reg_by_name("reuse_public_endpoint").effective_status(),
        TestCaseStatus::Passed
    );
    assert_eq!(
        reg_by_name("bad_template_with").effective_status(),
        TestCaseStatus::Failed
    );
    assert!(
        reg_by_name("bad_template_with")
            .error
            .as_deref()
            .unwrap_or("")
            .contains("unclosed placeholder"),
        "malformed template in `with` must report MalformedTemplate, got {:?}",
        reg_by_name("bad_template_with").error
    );
    assert_eq!(reg_mock.recorded_requests().len(), 1);
}
