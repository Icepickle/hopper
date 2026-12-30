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
        # Request-level inline assertions and reusable helper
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
    orders_folder.add_request(orders_ping);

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

    // 2. Relative path and UUID both disambiguate cleanly at Collection scope.
    let by_path = compile_script(
        &collection,
        ScriptScope::Collection,
        "define check(ctx)\n  use 'Orders/Ping'\nend",
    )
    .expect("relative path resolves");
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
    assert!(ambiguous_err[0].message.contains("Auth/Ping"));
    assert!(ambiguous_err[0].message.contains("Orders/Ping"));
    assert!(matches!(
        &by_path.cases[0].steps[0],
        TestStep::UseRequest { request_id, .. } if *request_id == orders_ping_id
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
}
