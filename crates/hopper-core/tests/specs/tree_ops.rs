//! Black-box integration tests validating `specs/collections/tree-mutations.md`
//! (`TREE-001` through `TREE-003`).

use hopper_core::{
    ApiRequest, AssertionRule, AuthConfig, AuthValue, BrokenRefKind, Collection, CollidingIdKind,
    Environment, EnvironmentEntry, EnvironmentSelection, Folder, HttpMethod, InMemorySecretVault,
    KeyValueEntry, MoveDestination, OptionValue, ProxyConfig, RequestOptionsOverrides, SecretVault,
    TestCase, TestExpr, TestInvocation, TestStep, TestSuite, TestVarBinding, TreeNodeRef,
    TreeOpError, ValueMatcher, analyze_delete_impact, analyze_move_impact,
    find_broken_test_references, find_cross_collection_id_collisions, move_between_collections,
    move_within_collection, prune_broken_test_references,
};

/// Validates `specs/collections/tree-mutations.md` (TREE-001).
#[tokio::test]
async fn tree_001_move_within_and_between_collections_enforces_containment_ordering_and_collision_guards()
 {
    // Arrange: source collection with root requests, nested Parent -> Child folders, and an
    // encrypted-auth request; plus a destination collection.
    let vault = InMemorySecretVault::new();
    vault.initialize("tree-001-key").await.expect("init vault");
    let enc_token = vault.encrypt("secret-bearer").await.expect("encrypt token");
    vault.lock().await;

    let mut src = Collection::new("Source").expect("src");
    let r1 = ApiRequest::new("R1", HttpMethod::Get, "https://a.test/1").expect("r1");
    let r2 = ApiRequest::new("R2", HttpMethod::Get, "https://a.test/2").expect("r2");
    let mut r3 = ApiRequest::new("R3", HttpMethod::Get, "https://a.test/3").expect("r3");
    r3.set_auth(AuthConfig::Bearer {
        token: AuthValue::Secret(Some(enc_token.clone())),
    });
    let (r1_id, r2_id, r3_id) = (r1.id(), r2.id(), r3.id());
    src.add_request(r1);
    src.add_request(r2);
    src.add_request(r3);

    let mut parent = Folder::new("Parent").expect("parent");
    let child = Folder::new("Child").expect("child");
    let (parent_id, child_id) = (parent.id(), child.id());
    parent.add_folder(child);
    src.add_folder(parent);

    let mut dst = Collection::new("Destination").expect("dst");

    // Act 1: Same-slot no-op returns Ok(false).
    let noop =
        move_within_collection(&mut src, TreeNodeRef::Request(r1_id), None, Some(0)).expect("noop");
    assert!(!noop, "moving R1 to its existing slot 0 must be a no-op");

    // Act 2: Reorder R1 to post-removal index 1 (between R2 and R3) and clamp out-of-bounds index.
    let moved_mid = move_within_collection(&mut src, TreeNodeRef::Request(r1_id), None, Some(1))
        .expect("move mid");
    assert!(moved_mid);
    let root_order: Vec<&str> = src.requests().iter().map(ApiRequest::name).collect();
    assert_eq!(root_order, vec!["R2", "R1", "R3"]);

    let moved_clamped =
        move_within_collection(&mut src, TreeNodeRef::Request(r2_id), None, Some(999))
            .expect("clamped move");
    assert!(moved_clamped);
    let root_order_after: Vec<&str> = src.requests().iter().map(ApiRequest::name).collect();
    assert_eq!(root_order_after, vec!["R1", "R3", "R2"]);

    // Act 3: Folder containment cycle rejected (self and descendant).
    let self_err = move_within_collection(
        &mut src,
        TreeNodeRef::Folder(parent_id),
        Some(parent_id),
        None,
    )
    .expect_err("move folder into self must fail");
    assert_eq!(
        self_err,
        TreeOpError::CannotMoveIntoSelfOrDescendant(parent_id)
    );

    let desc_err = move_within_collection(
        &mut src,
        TreeNodeRef::Folder(parent_id),
        Some(child_id),
        None,
    )
    .expect_err("move folder into descendant must fail");
    assert_eq!(
        desc_err,
        TreeOpError::CannotMoveIntoSelfOrDescendant(parent_id)
    );

    // Act 4: Cross-collection move preserves UUID and encrypted auth while vault stays locked.
    let r3_clone_for_collision = src.find_request(r3_id).expect("r3").clone();
    move_between_collections(&mut src, &mut dst, TreeNodeRef::Request(r3_id), None, None)
        .expect("cross-collection move");

    assert!(src.find_request(r3_id).is_none());
    let moved_r3 = dst.find_request(r3_id).expect("r3 in dst");
    assert_eq!(moved_r3.auth().encrypted_secret(), Some(&enc_token));

    // Act 5: Retrying move when destination already holds that ID fails with DuplicateIdInDestination.
    src.add_request(r3_clone_for_collision);
    let dup_err =
        move_between_collections(&mut src, &mut dst, TreeNodeRef::Request(r3_id), None, None)
            .expect_err("duplicate ID in destination must fail");
    assert_eq!(
        dup_err,
        TreeOpError::DuplicateIdInDestination {
            kind: CollidingIdKind::Request,
            id: r3_id.as_uuid(),
        }
    );
    // Source remains untouched on error.
    assert!(src.find_request(r3_id).is_some());
}

/// Validates `specs/collections/tree-mutations.md` (TREE-002).
#[tokio::test]
async fn tree_002_impact_analysis_detects_downward_scope_breakage_delta_env_gaps_and_inheritance_drift_while_locked()
 {
    // Arrange: locked vault holding an encrypted base secret `secret_key`.
    let vault = InMemorySecretVault::new();
    vault.initialize("tree-002-key").await.expect("init vault");
    let enc_secret = vault.encrypt("top-secret").await.expect("encrypt");
    vault.lock().await;

    let mut src = Collection::new("Accounts API").expect("src");
    src.set_base_environment(vec![
        EnvironmentEntry::plain("base_url", Some("https://{{host}}".to_owned())).expect("base_url"),
        EnvironmentEntry::plain("host", Some("api.internal".to_owned())).expect("host"),
        EnvironmentEntry::secret("secret_key", Some(enc_secret)).expect("secret_key"),
        EnvironmentEntry::plain("dsl_tag", Some("smoke".to_owned())).expect("dsl_tag"),
        EnvironmentEntry::plain("opt_region", Some("eu-west".to_owned())).expect("opt_region"),
    ]);
    let mut qa_env = Environment::new("QA").expect("qa");
    qa_env.upsert_entry(EnvironmentEntry::plain("qa_only", Some("1".to_owned())).expect("qa_only"));
    let qa_env_id = qa_env.id();
    src.add_environment(qa_env);
    src.set_auth(AuthConfig::Bearer {
        token: AuthValue::Plain("col-token".to_owned()),
    });
    src.set_cookie_jar_enabled(true);
    src.set_proxy(ProxyConfig::Direct);

    // Folder A with Folder Override `folder_var` (carried if Folder A moves; lost if only Request moves)
    // and a Folder test referencing child request `Get Account` + child helper `get_helper`.
    let mut folder_a = Folder::new("Folder A").expect("folder a");
    folder_a.set_environment_overrides(vec![
        EnvironmentEntry::plain("folder_var", Some("from-a".to_owned())).expect("folder_var"),
    ]);
    let mut req = ApiRequest::new(
        "Get Account",
        HttpMethod::Get,
        "{{base_url}}/accounts/{{runtime_id}}?f={{folder_var}}&r={{?opt_region}}",
    )
    .expect("req");
    req.add_header(KeyValueEntry::new("X-Secret", "{{secret_key}}"));
    req.set_auth(AuthConfig::Inherit);
    let mut req_helper = TestCase::new("get_helper").expect("helper");
    req_helper.steps.push(TestStep::WithOverrides {
        entries: vec![TestVarBinding {
            key: "tag".to_owned(),
            value: TestExpr::String("{{dsl_tag}}".to_owned()),
        }],
    });
    let req_helper_id = req_helper.id;
    req.set_tests(TestSuite {
        inline_assertions: vec![AssertionRule::JsonPath {
            path: "$.qa".to_owned(),
            matcher: ValueMatcher::Equals(TestExpr::String("{{qa_only}}".to_owned())),
        }],
        cases: vec![req_helper],
        ..TestSuite::default()
    });
    let req_id = req.id();
    folder_a.add_request(req);

    let mut folder_case = TestCase::new("account_flow").expect("flow");
    folder_case.steps.push(TestStep::When {
        target_case_id: req_helper_id,
        with: Vec::new(),
        alias: None,
    });
    folder_case.steps.push(TestStep::UseRequest {
        request_id: req_id,
        with: Vec::new(),
    });
    let folder_case_id = folder_case.id;
    folder_a.set_tests(TestSuite {
        cases: vec![folder_case],
        entrypoints: vec![TestInvocation {
            target_case_id: folder_case_id,
            with: Vec::new(),
            alias: None,
        }],
        ..TestSuite::default()
    });
    let folder_a_id = folder_a.id();

    let sibling_b = Folder::new("Folder B").expect("folder b");
    let sibling_b_id = sibling_b.id();
    src.add_folder(folder_a);
    src.add_folder(sibling_b);

    // Destination collection with different env, auth, options, proxy, and cookie jar.
    let mut dst = Collection::new("Other API").expect("dst");
    dst.set_base_environment(vec![
        EnvironmentEntry::plain("base_url", Some("https://other.test".to_owned())).expect("b"),
    ]);
    dst.set_auth(AuthConfig::None);
    dst.set_request_options(RequestOptionsOverrides {
        timeout_ms: Some(OptionValue::Literal(5000)),
        ..RequestOptionsOverrides::default()
    });
    dst.set_proxy(ProxyConfig::Inherit);
    dst.set_cookie_jar_enabled(false);

    // Act 1: In-collection move of `Get Account` from Folder A to sibling Folder B.
    let in_col_impact = analyze_move_impact(
        &src,
        &src,
        EnvironmentSelection::Named(qa_env_id),
        EnvironmentSelection::Named(qa_env_id),
        TreeNodeRef::Request(req_id),
        MoveDestination {
            collection_id: src.id(),
            folder_id: Some(sibling_b_id),
            index: None,
        },
    )
    .expect("in-collection move impact");

    // Act 2: Cross-collection move of `Get Account` from `src` to `dst`.
    let cross_col_impact = analyze_move_impact(
        &src,
        &dst,
        EnvironmentSelection::Named(qa_env_id),
        EnvironmentSelection::BaseOnly,
        TreeNodeRef::Request(req_id),
        MoveDestination {
            collection_id: dst.id(),
            folder_id: None,
            index: None,
        },
    )
    .expect("cross-collection move impact");

    // Act 3: Cross-collection move of whole `Folder A` to `dst` — `folder_var` travels WITH Folder A!
    let folder_move_impact = analyze_move_impact(
        &src,
        &dst,
        EnvironmentSelection::Named(qa_env_id),
        EnvironmentSelection::BaseOnly,
        TreeNodeRef::Folder(folder_a_id),
        MoveDestination {
            collection_id: dst.id(),
            folder_id: None,
            index: None,
        },
    )
    .expect("folder cross-collection impact");

    // Act 4: Delete impact on `Get Account`.
    let delete_impact =
        analyze_delete_impact(&src, TreeNodeRef::Request(req_id)).expect("delete impact");

    // Assert 1: In-collection move-out breaks Folder A's `when` and `use` even though UUID stays in `src`,
    // and loses ONLY `folder_var` (never reporting already-unset `runtime_id`).
    assert_eq!(in_col_impact.broken_test_refs.len(), 2);
    assert!(
        in_col_impact
            .broken_test_refs
            .iter()
            .any(|b| b.kind == BrokenRefKind::UseRequest && b.reason.contains("outside"))
    );
    assert!(
        in_col_impact
            .broken_test_refs
            .iter()
            .any(|b| b.kind == BrokenRefKind::WhenStep && b.reason.contains("outside"))
    );
    assert_eq!(in_col_impact.env_gaps.len(), 1);
    assert_eq!(in_col_impact.env_gaps[0].lost_required, vec!["folder_var"]);
    assert!(in_col_impact.env_gaps[0].lost_optional.is_empty());

    // Assert 2: Cross-collection move of Request detects lost vars from request fields, nested plain
    // template (`host`), locked secret (`secret_key`), AND TestSuite templates (`dsl_tag`, `qa_only`),
    // plus optional `opt_region`, while ignoring already-unset `runtime_id`.
    assert_eq!(cross_col_impact.broken_test_refs.len(), 2);
    let gap = &cross_col_impact.env_gaps[0];
    assert_eq!(
        gap.lost_required,
        vec!["dsl_tag", "folder_var", "host", "qa_only", "secret_key"]
    );
    assert_eq!(gap.lost_optional, vec!["opt_region"]);
    assert!(!gap.lost_required.iter().any(|v| v == "runtime_id"));

    let inh = &cross_col_impact.inheritance_changes[0];
    assert!(inh.auth_changed);
    assert!(inh.options_changed);
    assert!(inh.proxy_changed);
    assert!(inh.cookie_jar_changed);

    // Assert 3: Moving Folder A brings its own `folder_var` override along (so `folder_var` is NOT lost!).
    assert!(folder_move_impact.broken_test_refs.is_empty());
    let folder_req_gap = &folder_move_impact.env_gaps[0];
    assert!(
        !folder_req_gap
            .lost_required
            .iter()
            .any(|v| v == "folder_var")
    );
    assert!(
        folder_req_gap
            .lost_required
            .iter()
            .any(|v| v == "secret_key")
    );

    // Assert 4: Delete impact flags both upward `when` and `use` in Folder A AND populates
    // `prune_preview` with the exact case + top-level entrypoint that `PruneBroken` will remove.
    assert_eq!(delete_impact.broken_test_refs.len(), 2);
    assert_eq!(delete_impact.prune_preview.removed_cases.len(), 1);
    assert_eq!(delete_impact.prune_preview.removed_entrypoints.len(), 1);

    // Act 5 (Issue #3 regression): Moving a Request away from an inherited source `Bearer {{src_tok}}`
    // into a destination with `AuthConfig::None` must NOT falsely flag `{{src_tok}}` as lost.
    let mut auth_src = Collection::new("Auth Src").expect("auth src");
    auth_src.set_base_environment(vec![
        EnvironmentEntry::plain("src_tok", Some("tok-123".to_owned())).expect("src_tok"),
    ]);
    auth_src.set_auth(AuthConfig::Bearer {
        token: AuthValue::Plain("{{src_tok}}".to_owned()),
    });
    let mut inherited_req =
        ApiRequest::new("Simple", HttpMethod::Get, "https://example.com/ping").expect("simple");
    inherited_req.set_auth(AuthConfig::Inherit);
    let inherited_req_id = inherited_req.id();
    auth_src.add_request(inherited_req);

    let mut auth_dst = Collection::new("Auth Dst").expect("auth dst");
    auth_dst.set_auth(AuthConfig::None);

    let auth_move_impact = analyze_move_impact(
        &auth_src,
        &auth_dst,
        EnvironmentSelection::BaseOnly,
        EnvironmentSelection::BaseOnly,
        TreeNodeRef::Request(inherited_req_id),
        MoveDestination {
            collection_id: auth_dst.id(),
            folder_id: None,
            index: None,
        },
    )
    .expect("auth move impact");
    assert!(
        auth_move_impact.env_gaps.is_empty(),
        "must not warn about source-inherited {{{{src_tok}}}} when destination auth is None: {:?}",
        auth_move_impact.env_gaps
    );
    assert!(auth_move_impact.inheritance_changes[0].auth_changed);
}

/// Validates `specs/collections/tree-mutations.md` (TREE-003).
#[test]
fn tree_003_broken_reference_detection_fixed_point_pruning_and_cross_collection_id_collisions() {
    // Arrange: build a collection containing:
    // - healthy request `Health` & healthy case `ok_case` + entrypoint `when ok_case`
    // - orphaned `UseRequest` inside case `bad_leaf`
    // - transitive caller `bad_caller` calling `when bad_leaf` + entrypoint `when bad_caller`
    // - out-of-scope `UseRequest` inside Folder A pointing to a request in sibling Folder B
    // - unrelated cycle `c1 <-> c2` (must NOT be pruned by `prune_broken_test_references`)
    let mut col = Collection::new("Corrupted Suite").expect("col");
    let health = ApiRequest::new("Health", HttpMethod::Get, "https://ok.test/health").expect("h");
    let health_id = health.id();
    col.add_request(health);

    let mut folder_a = Folder::new("Folder A").expect("fa");
    let mut folder_b = Folder::new("Folder B").expect("fb");
    let sibling_req =
        ApiRequest::new("Sibling", HttpMethod::Get, "https://ok.test/sib").expect("sib");
    let sibling_req_id = sibling_req.id();
    folder_b.add_request(sibling_req);

    // Out-of-scope case inside Folder A referencing `sibling_req_id` in Folder B.
    let mut out_of_scope = TestCase::new("out_of_scope_case").expect("oos");
    out_of_scope.steps.push(TestStep::UseRequest {
        request_id: sibling_req_id,
        with: Vec::new(),
    });
    folder_a.set_tests(TestSuite {
        cases: vec![out_of_scope],
        ..TestSuite::default()
    });
    let folder_a_id = folder_a.id();
    col.add_folder(folder_a);
    col.add_folder(folder_b);

    // Collection-level cases: healthy, broken leaf -> transitive caller -> entrypoint, and cycle.
    let mut ok_case = TestCase::new("ok_case").expect("ok");
    ok_case.steps.push(TestStep::UseRequest {
        request_id: health_id,
        with: Vec::new(),
    });
    let ok_case_id = ok_case.id;

    let deleted_req_id = hopper_core::RequestId::new();
    let mut bad_leaf = TestCase::new("bad_leaf").expect("bad_leaf");
    bad_leaf.steps.push(TestStep::UseRequest {
        request_id: health_id,
        with: Vec::new(),
    });
    bad_leaf.steps.push(TestStep::UseRequest {
        request_id: deleted_req_id,
        with: Vec::new(),
    });
    let bad_leaf_id = bad_leaf.id;

    let mut bad_caller = TestCase::new("bad_caller").expect("bad_caller");
    bad_caller.steps.push(TestStep::When {
        target_case_id: bad_leaf_id,
        with: Vec::new(),
        alias: None,
    });
    let bad_caller_id = bad_caller.id;

    let mut c1 = TestCase::new("cycle_1").expect("c1");
    let mut c2 = TestCase::new("cycle_2").expect("c2");
    let (c1_id, c2_id) = (c1.id, c2.id);
    c1.steps.push(TestStep::When {
        target_case_id: c2_id,
        with: Vec::new(),
        alias: None,
    });
    c2.steps.push(TestStep::When {
        target_case_id: c1_id,
        with: Vec::new(),
        alias: None,
    });

    col.set_tests(TestSuite {
        cases: vec![ok_case, bad_leaf, bad_caller, c1, c2],
        entrypoints: vec![
            TestInvocation {
                target_case_id: ok_case_id,
                with: Vec::new(),
                alias: None,
            },
            TestInvocation {
                target_case_id: bad_caller_id,
                with: Vec::new(),
                alias: None,
            },
        ],
        ..TestSuite::default()
    });

    // Second collection sharing a duplicate RequestId (`health_id`) and FolderId (`folder_a_id`).
    let mut col2 = Collection::new("Crash Copy").expect("col2");
    col2.add_request(col.find_request(health_id).unwrap().clone());
    col2.add_folder(col.find_folder(folder_a_id).unwrap().clone());

    // Act 1: Detect broken references & cross-collection ID collisions.
    let broken_before = find_broken_test_references(&col);
    let collisions = find_cross_collection_id_collisions(&[col.clone(), col2]);

    // Act 2: Scoped `prune_newly_broken_test_references` seeded ONLY from `bad_leaf`'s broken ref
    // must prune `bad_leaf`, transitive `bad_caller`, and `when bad_caller` while leaving
    // unrelated `out_of_scope_case` in Folder A completely untouched!
    let mut col_scoped = col.clone();
    let bad_leaf_seed: Vec<_> = broken_before
        .iter()
        .filter(|b| b.case_name.as_deref() == Some("bad_leaf"))
        .cloned()
        .collect();
    let scoped_summary =
        hopper_core::prune_newly_broken_test_references(&mut col_scoped, &bad_leaf_seed);
    assert_eq!(scoped_summary.removed_cases.len(), 2);
    assert_eq!(scoped_summary.removed_entrypoints.len(), 1);
    assert_eq!(
        col_scoped
            .find_folder(folder_a_id)
            .unwrap()
            .tests()
            .cases
            .len(),
        1,
        "unrelated pre-existing broken test in Folder A must survive scoped prune"
    );

    // Act 3: Full `prune_broken_test_references` prunes everything broken to a fixed point.
    let summary = prune_broken_test_references(&mut col);
    let broken_after = find_broken_test_references(&col);

    // Assert 1: Initial detection catches both orphaned and out-of-scope references.
    assert_eq!(broken_before.len(), 2);
    assert!(
        broken_before
            .iter()
            .any(|b| b.case_name.as_deref() == Some("bad_leaf")
                && b.kind == BrokenRefKind::UseRequest)
    );
    assert!(broken_before.iter().any(
        |b| b.case_name.as_deref() == Some("out_of_scope_case") && b.reason.contains("outside")
    ));

    // Assert 2: Fixed-point pruning removed whole cases (`out_of_scope_case`, `bad_leaf`,
    // transitive `bad_caller`) and orphaned entrypoint `when bad_caller`, leaving zero broken
    // references while preserving `ok_case` and the unrelated `cycle_1`/`cycle_2` cases.
    assert!(broken_after.is_empty());
    assert_eq!(summary.removed_cases.len(), 3);
    assert_eq!(summary.removed_entrypoints.len(), 1);
    let remaining_names: Vec<&str> = col.tests().cases.iter().map(|c| c.name.as_str()).collect();
    assert_eq!(remaining_names, vec!["ok_case", "cycle_1", "cycle_2"]);
    assert_eq!(col.tests().entrypoints.len(), 1);
    assert_eq!(col.tests().entrypoints[0].target_case_id, ok_case_id);
    assert!(
        col.find_folder(folder_a_id)
            .unwrap()
            .tests()
            .cases
            .is_empty()
    );

    // Assert 3: Cross-collection collision detector reports duplicate RequestId, FolderId, and TestCaseId.
    assert!(collisions.iter().any(|c| {
        c.kind == CollidingIdKind::Request
            && c.id == health_id.as_uuid()
            && c.collections.len() == 2
    }));
    assert!(collisions.iter().any(|c| {
        c.kind == CollidingIdKind::Folder
            && c.id == folder_a_id.as_uuid()
            && c.collections.len() == 2
    }));
    assert!(
        collisions
            .iter()
            .any(|c| c.kind == CollidingIdKind::TestCase && c.collections.len() == 2)
    );
}
