//! Black-box integration tests validating `specs/auth/jwt-hmac.md`.

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD as BASE64_STD, URL_SAFE_NO_PAD as BASE64_URL};
use hmac::{Hmac, KeyInit, Mac};
use hopper_core::{
    ApiRequest, AuthConfig, AuthInput, AuthValue, AuthValueInput, Collection, CollectionStore,
    EnvironmentSelection, ExecutionContext, ExecutionOutcome, HttpMethod, HttpResponse,
    InMemoryCollectionStore, InMemorySecretVault, JwtClaimValueType, JwtCustomClaim,
    JwtHmacAlgorithm, JwtSecretEncoding, JwtTokenCache, KeyValueEntry, MAX_JWT_TTL_SECONDS,
    MockHttpExecutor, ResolvedAuth, ResolvedAuthValue, ResolvedEnvironment, ResolvedJwtClaim,
    ResolvedJwtHmacConfig, ResolvedValue, ResponseTimings, SecretText, SecretVault,
    TraceExportFormat, ValidationIssue, WorkspaceService, acquire_jwt_hmac_token_at,
    expand_jwt_hmac_config, format_outcome_trace, prepare_request, sign_jwt_hmac_at,
};
use serde_json::Value;
use sha2::{Sha256, Sha384, Sha512};

fn decode_jwt_parts(compact: &str) -> (Value, Value, Vec<u8>, String) {
    let parts: Vec<&str> = compact.split('.').collect();
    assert_eq!(
        parts.len(),
        3,
        "compact JWT must have 3 dot-separated parts"
    );
    let header_bytes = BASE64_URL.decode(parts[0]).expect("valid base64url header");
    let payload_bytes = BASE64_URL
        .decode(parts[1])
        .expect("valid base64url payload");
    let sig_bytes = BASE64_URL
        .decode(parts[2])
        .expect("valid base64url signature");
    let header: Value = serde_json::from_slice(&header_bytes).expect("valid header json");
    let payload: Value = serde_json::from_slice(&payload_bytes).expect("valid payload json");
    let signing_input = format!("{}.{}", parts[0], parts[1]);
    (header, payload, sig_bytes, signing_input)
}

fn verify_hmac_signature(alg: JwtHmacAlgorithm, key: &[u8], signing_input: &str, sig: &[u8]) {
    match alg {
        JwtHmacAlgorithm::Hs256 => {
            let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("hmac256");
            mac.update(signing_input.as_bytes());
            mac.verify_slice(sig).expect("valid HS256 signature");
        }
        JwtHmacAlgorithm::Hs384 => {
            let mut mac = Hmac::<Sha384>::new_from_slice(key).expect("hmac384");
            mac.update(signing_input.as_bytes());
            mac.verify_slice(sig).expect("valid HS384 signature");
        }
        JwtHmacAlgorithm::Hs512 => {
            let mut mac = Hmac::<Sha512>::new_from_slice(key).expect("hmac512");
            mac.update(signing_input.as_bytes());
            mac.verify_slice(sig).expect("valid HS512 signature");
        }
    }
}

/// Validates `specs/auth/jwt-hmac.md` (JWT-001).
#[test]
fn jwt_001_signs_hs256_hs384_hs512_for_utf8_and_base64_and_redacts_debug() {
    // Arrange
    let raw_key = "your-256-bit-secret-key-for-local-dev";
    let b64_key = BASE64_STD.encode(raw_key.as_bytes());
    let now = 1_700_000_000u64;

    let mut hs256_utf8 = ResolvedJwtHmacConfig::new(
        JwtHmacAlgorithm::Hs256,
        SecretText::new(raw_key),
        JwtSecretEncoding::Utf8,
        300,
    );
    hs256_utf8.issuer = Some("hopper-local".to_owned());
    hs256_utf8.subject = Some("dev-user-42".to_owned());
    hs256_utf8.audience = vec!["dotnet-api".to_owned()];
    hs256_utf8.include_nbf = true;
    hs256_utf8.include_jti = true;

    let mut hs256_b64 = hs256_utf8.clone();
    hs256_b64.secret = SecretText::new(b64_key.as_str());
    hs256_b64.secret_encoding = JwtSecretEncoding::Base64;
    hs256_b64.include_jti = false;

    let mut hs256_utf8_no_jti = hs256_utf8.clone();
    hs256_utf8_no_jti.include_jti = false;

    let hs384 = ResolvedJwtHmacConfig::new(
        JwtHmacAlgorithm::Hs384,
        SecretText::new(raw_key),
        JwtSecretEncoding::Utf8,
        600,
    );
    let hs512 = ResolvedJwtHmacConfig::new(
        JwtHmacAlgorithm::Hs512,
        SecretText::new(b64_key.as_str()),
        JwtSecretEncoding::Base64,
        900,
    );

    // Act
    let tok_256 = sign_jwt_hmac_at(&hs256_utf8, now).expect("sign hs256 utf8");
    let tok_256_no_jti = sign_jwt_hmac_at(&hs256_utf8_no_jti, now).expect("sign hs256 no jti");
    let tok_256_b64 = sign_jwt_hmac_at(&hs256_b64, now).expect("sign hs256 base64");
    let tok_384 = sign_jwt_hmac_at(&hs384, now).expect("sign hs384");
    let tok_512 = sign_jwt_hmac_at(&hs512, now).expect("sign hs512");

    // Assert
    let (h256, p256, s256, input256) = decode_jwt_parts(tok_256.token());
    assert_eq!(h256, serde_json::json!({"alg": "HS256", "typ": "JWT"}));
    assert!(
        tok_256
            .token()
            .starts_with("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.")
    );
    assert_eq!(p256["iss"], "hopper-local");
    assert_eq!(p256["sub"], "dev-user-42");
    assert_eq!(p256["aud"], "dotnet-api");
    assert_eq!(p256["iat"], now);
    assert_eq!(p256["nbf"], now);
    assert_eq!(p256["exp"], now + 300);
    let jti_str = p256["jti"].as_str().expect("jti string");
    assert!(uuid::Uuid::parse_str(jti_str).is_ok());
    verify_hmac_signature(
        JwtHmacAlgorithm::Hs256,
        raw_key.as_bytes(),
        &input256,
        &s256,
    );

    // Equivalent UTF-8 and Base64 key material produce identical compact JWTs
    assert_eq!(tok_256_no_jti.token(), tok_256_b64.token());

    let (h384, p384, s384, input384) = decode_jwt_parts(tok_384.token());
    assert_eq!(h384, serde_json::json!({"alg": "HS384", "typ": "JWT"}));
    assert_eq!(p384["exp"], now + 600);
    assert!(p384.get("nbf").is_none());
    assert!(p384.get("jti").is_none());
    verify_hmac_signature(
        JwtHmacAlgorithm::Hs384,
        raw_key.as_bytes(),
        &input384,
        &s384,
    );

    let (h512, p512, s512, input512) = decode_jwt_parts(tok_512.token());
    assert_eq!(h512, serde_json::json!({"alg": "HS512", "typ": "JWT"}));
    assert_eq!(p512["exp"], now + 900);
    verify_hmac_signature(
        JwtHmacAlgorithm::Hs512,
        raw_key.as_bytes(),
        &input512,
        &s512,
    );

    // Debug redaction
    let debug_dump = format!("{hs256_utf8:?} {hs256_b64:?} {tok_256:?}");
    assert!(!debug_dump.contains(raw_key));
    assert!(!debug_dump.contains(&b64_key));
    assert!(!debug_dump.contains(tok_256.token()));
}

/// Validates `specs/auth/jwt-hmac.md` (JWT-002).
#[test]
fn jwt_002_audience_modes_typed_custom_claims_templates_and_validation() {
    // Arrange
    let mut env = ResolvedEnvironment::default();
    env.insert("tenant", ResolvedValue::Plain(Some("contoso".to_owned())));
    env.insert(
        "roles_json",
        ResolvedValue::Plain(Some(r#"["Admin","Reader"]"#.to_owned())),
    );
    env.insert(
        "secret_claim",
        ResolvedValue::Secret(Some(SecretText::new("not-json-secret-999"))),
    );

    let single_aud_as_array = ResolvedAuth::JwtHmac {
        algorithm: JwtHmacAlgorithm::Hs256,
        secret: ResolvedAuthValue::Secret(Some(SecretText::new("signing-key"))),
        secret_encoding: JwtSecretEncoding::Utf8,
        issuer: Some("https://{{tenant}}.local".to_owned()),
        subject: Some("user-1".to_owned()),
        audience: Some("api-one".to_owned()),
        audience_as_array: true,
        ttl_seconds: 300,
        include_nbf: false,
        include_jti: false,
        fresh_token_per_request: false,
        custom_claims: vec![
            JwtCustomClaim::text("numeric_id", "0042"),
            JwtCustomClaim::json("roles", "{{roles_json}}"),
            JwtCustomClaim::json("level", "7"),
            JwtCustomClaim::json("verified", "true"),
            JwtCustomClaim {
                name: "ignored".to_owned(),
                value: "should-not-appear".to_owned(),
                value_type: JwtClaimValueType::Text,
                enabled: false,
            },
        ],
    };

    let multi_aud = ResolvedAuth::JwtHmac {
        algorithm: JwtHmacAlgorithm::Hs256,
        secret: ResolvedAuthValue::Secret(Some(SecretText::new("signing-key"))),
        secret_encoding: JwtSecretEncoding::Utf8,
        issuer: None,
        subject: None,
        audience: Some(" api-one , api-two ".to_owned()),
        audience_as_array: false,
        ttl_seconds: 300,
        include_nbf: false,
        include_jti: false,
        fresh_token_per_request: false,
        custom_claims: Vec::new(),
    };

    let invalid_auth = ResolvedAuth::JwtHmac {
        algorithm: JwtHmacAlgorithm::Hs256,
        secret: ResolvedAuthValue::Secret(Some(SecretText::new("!!!not-valid-base64-secret!!!"))),
        secret_encoding: JwtSecretEncoding::Base64,
        issuer: None,
        subject: None,
        audience: None,
        audience_as_array: false,
        ttl_seconds: MAX_JWT_TTL_SECONDS + 1,
        include_nbf: false,
        include_jti: false,
        fresh_token_per_request: false,
        custom_claims: vec![JwtCustomClaim::json("broken", "{{secret_claim}}")],
    };

    let zero_ttl_auth = ResolvedAuth::JwtHmac {
        algorithm: JwtHmacAlgorithm::Hs256,
        secret: ResolvedAuthValue::Plain("ok-key".to_owned()),
        secret_encoding: JwtSecretEncoding::Utf8,
        issuer: None,
        subject: None,
        audience: None,
        audience_as_array: false,
        ttl_seconds: 0,
        include_nbf: false,
        include_jti: false,
        fresh_token_per_request: false,
        custom_claims: Vec::new(),
    };

    // Act
    let resolved_single_arr = expand_jwt_hmac_config(&single_aud_as_array, &env)
        .expect("single aud as array valid")
        .expect("is jwt");
    let tok_single_arr = sign_jwt_hmac_at(&resolved_single_arr, 1_700_000_000).expect("sign");
    let (_, payload_single_arr, _, _) = decode_jwt_parts(tok_single_arr.token());

    let resolved_multi = expand_jwt_hmac_config(&multi_aud, &env)
        .expect("multi aud valid")
        .expect("is jwt");
    let tok_multi = sign_jwt_hmac_at(&resolved_multi, 1_700_000_000).expect("sign multi");
    let (_, payload_multi, _, _) = decode_jwt_parts(tok_multi.token());

    let invalid_issues = expand_jwt_hmac_config(&invalid_auth, &env).unwrap_err();
    let zero_ttl_issues = expand_jwt_hmac_config(&zero_ttl_auth, &env).unwrap_err();

    // Assert
    assert_eq!(payload_single_arr["iss"], "https://contoso.local");
    assert_eq!(payload_single_arr["aud"], serde_json::json!(["api-one"]));
    assert_eq!(payload_single_arr["numeric_id"], serde_json::json!("0042"));
    assert_eq!(
        payload_single_arr["roles"],
        serde_json::json!(["Admin", "Reader"])
    );
    assert_eq!(payload_single_arr["level"], serde_json::json!(7));
    assert_eq!(payload_single_arr["verified"], serde_json::json!(true));
    assert!(payload_single_arr.get("ignored").is_none());

    assert_eq!(
        payload_multi["aud"],
        serde_json::json!(["api-one", "api-two"])
    );

    assert!(invalid_issues.iter().any(|i| matches!(
        i,
        ValidationIssue::InvalidOption { option, .. } if option == "auth:jwt_hmac.secret"
    )));
    assert!(invalid_issues.iter().any(|i| matches!(
        i,
        ValidationIssue::InvalidOption { option, .. } if option == "auth:jwt_hmac.ttl_seconds"
    )));
    assert!(invalid_issues.iter().any(|i| matches!(
        i,
        ValidationIssue::InvalidOption { option, value, .. }
            if option == "auth:jwt_hmac.custom_claims[0].value" && value == "[REDACTED]"
    )));
    let issues_debug = format!("{invalid_issues:?}");
    assert!(!issues_debug.contains("not-valid-base64-secret"));
    assert!(!issues_debug.contains("not-json-secret-999"));

    assert!(zero_ttl_issues.iter().any(|i| matches!(
        i,
        ValidationIssue::InvalidOption { option, .. } if option == "auth:jwt_hmac.ttl_seconds"
    )));
}

/// Validates `specs/auth/jwt-hmac.md` (JWT-003).
#[test]
fn jwt_003_cache_reuses_refreshes_honors_fresh_per_request_and_wipes_on_clear() {
    // Arrange
    let cache = JwtTokenCache::new();
    let mut cfg = ResolvedJwtHmacConfig::new(
        JwtHmacAlgorithm::Hs256,
        SecretText::new("cache-signing-key"),
        JwtSecretEncoding::Utf8,
        300,
    );
    cfg.include_jti = true;
    let t0 = 1_700_000_000u64;

    // Act
    let first = acquire_jwt_hmac_token_at(&cfg, &cache, false, t0).expect("first sign");
    let reused = acquire_jwt_hmac_token_at(&cfg, &cache, false, t0 + 100).expect("cached reuse");
    let forced = acquire_jwt_hmac_token_at(&cfg, &cache, true, t0 + 101).expect("forced refresh");
    // Within 30s skew margin of forced's expiry (t0 + 101 + 300 = t0 + 401 -> skew window starts at t0 + 371)
    let auto_refreshed =
        acquire_jwt_hmac_token_at(&cfg, &cache, false, t0 + 380).expect("skew auto-refresh");

    let mut mutated_claim = cfg.clone();
    mutated_claim
        .custom_claims
        .push(ResolvedJwtClaim::new("scope", serde_json::json!("write")));
    let after_claim_change =
        acquire_jwt_hmac_token_at(&mutated_claim, &cache, false, t0 + 381).expect("claim change");

    let mut fresh_cfg = cfg.clone();
    fresh_cfg.fresh_token_per_request = true;
    let fresh_a = acquire_jwt_hmac_token_at(&fresh_cfg, &cache, false, t0 + 382).expect("fresh a");
    let fresh_b = acquire_jwt_hmac_token_at(&fresh_cfg, &cache, false, t0 + 382).expect("fresh b");

    let count_before_clear = cache.len();
    cache.clear_all();
    let count_after_clear = cache.len();
    let after_clear =
        acquire_jwt_hmac_token_at(&cfg, &cache, false, t0 + 383).expect("after clear");

    // Assert
    assert_eq!(first.token(), reused.token());
    assert_ne!(forced.token(), reused.token());
    assert_ne!(auto_refreshed.token(), forced.token());
    assert_ne!(after_claim_change.token(), auto_refreshed.token());
    assert_ne!(fresh_a.token(), fresh_b.token());
    assert!(count_before_clear >= 1);
    assert_eq!(count_after_clear, 0);
    assert_ne!(after_clear.token(), auto_refreshed.token());
}

/// Validates `specs/auth/jwt-hmac.md` (JWT-004).
#[tokio::test]
async fn jwt_004_service_encrypts_secret_cascades_auth_and_honors_explicit_header_override() {
    // Arrange
    let store = InMemoryCollectionStore::new();
    let vault = InMemorySecretVault::new();
    vault
        .initialize("runtime-master-key")
        .await
        .expect("init vault");
    let service = WorkspaceService::new(store.clone(), vault);

    let mut collection = Collection::new("JWT API").expect("collection");
    let inherited_req =
        ApiRequest::new("Inherited", HttpMethod::Get, "https://api.example.com/data")
            .expect("inherited req");
    let mut override_req = ApiRequest::new(
        "Override",
        HttpMethod::Get,
        "https://api.example.com/public",
    )
    .expect("override req");
    override_req.add_header(KeyValueEntry::new("Authorization", "Custom override-token"));

    let col_id = collection.id();
    let inherited_id = inherited_req.id();
    let override_id = override_req.id();
    collection.add_request(inherited_req);
    collection.add_request(override_req);
    store.save(&collection).await.expect("save collection");

    let secret_plaintext = "super-secret-jwt-hmac-key-2027";
    let auth_input = AuthInput::JwtHmac {
        algorithm: JwtHmacAlgorithm::Hs256,
        secret: AuthValueInput::secret(secret_plaintext),
        secret_encoding: JwtSecretEncoding::Utf8,
        issuer: Some("hopper".to_owned()),
        subject: Some("alice".to_owned()),
        audience: Some("backend".to_owned()),
        audience_as_array: false,
        ttl_seconds: 300,
        include_nbf: true,
        include_jti: false,
        fresh_token_per_request: false,
        custom_claims: Vec::new(),
    };

    // Act
    service
        .set_collection_auth(col_id, auth_input)
        .await
        .expect("set collection jwt auth");
    let persisted = store.load(col_id).await.expect("load collection");
    let persisted_json = serde_json::to_string(&persisted).expect("serialize");

    let resolved_inherited = service
        .resolve_request_auth(col_id, inherited_id)
        .await
        .expect("resolve inherited");
    let resolved_override = service
        .resolve_request_auth(col_id, override_id)
        .await
        .expect("resolve override");

    let env = ResolvedEnvironment::default();
    let prep_inherited = prepare_request(
        persisted.find_request(inherited_id).expect("req"),
        &env,
        &resolved_inherited,
    )
    .expect("prepare inherited");
    let prep_override = prepare_request(
        persisted.find_request(override_id).expect("req"),
        &env,
        &resolved_override,
    )
    .expect("prepare override");

    // Assert
    assert!(!persisted_json.contains(secret_plaintext));
    assert!(!persisted_json.contains("eyJhbGci"));
    assert!(matches!(
        persisted.auth(),
        AuthConfig::JwtHmac(cfg) if matches!(cfg.secret, AuthValue::Secret(Some(_)))
    ));
    assert!(matches!(
        resolved_inherited,
        ResolvedAuth::JwtHmac {
            secret: ResolvedAuthValue::Secret(Some(ref s)),
            ..
        } if s.expose() == secret_plaintext
    ));
    assert!(!prep_inherited.has_header("Authorization"));
    let override_auth_headers: Vec<&str> = prep_override
        .headers()
        .iter()
        .filter(|h| h.name().eq_ignore_ascii_case("Authorization"))
        .map(|h| h.value())
        .collect();
    assert_eq!(override_auth_headers, vec!["Custom override-token"]);
}

/// Validates `specs/auth/jwt-hmac.md` (JWT-005).
#[tokio::test]
async fn jwt_005_unified_runner_signs_caches_redacts_and_clears_session_jwts() {
    // Arrange
    let store = InMemoryCollectionStore::new();
    let vault = InMemorySecretVault::new();
    vault
        .initialize("runtime-master-key")
        .await
        .expect("init vault");
    let service = WorkspaceService::new(store.clone(), vault);

    let mut collection = Collection::new("Runner JWT").expect("collection");
    let req = ApiRequest::new("Me", HttpMethod::Get, "https://api.example.com/me").expect("req");
    let col_id = collection.id();
    let req_id = req.id();
    collection.add_request(req);
    store.save(&collection).await.expect("save collection");

    let key = "runner-hmac-signing-secret";
    service
        .set_collection_auth(
            col_id,
            AuthInput::JwtHmac {
                algorithm: JwtHmacAlgorithm::Hs256,
                secret: AuthValueInput::secret(key),
                secret_encoding: JwtSecretEncoding::Utf8,
                issuer: Some("hopper-runner".to_owned()),
                subject: Some("svc".to_owned()),
                audience: Some("api".to_owned()),
                audience_as_array: false,
                ttl_seconds: 300,
                include_nbf: false,
                include_jti: true,
                fresh_token_per_request: false,
                custom_claims: Vec::new(),
            },
        )
        .await
        .expect("set jwt auth");

    let ok_response = || HttpResponse {
        status: 200,
        protocol: Some("HTTP/1.1".to_owned()),
        headers: Vec::new(),
        body: b"ok".to_vec(),
        remote_addr: None,
        tls_info: None,
        redirect_chain: Vec::new(),
        timings: ResponseTimings::default(),
        decoded_content_encoding: None,
        wire_body_len: None,
    };
    let executor = MockHttpExecutor::new();
    executor.push_response(Ok(ok_response()));
    executor.push_response(Ok(ok_response()));
    executor.push_response(Ok(ok_response()));
    let ctx = ExecutionContext::new();

    // Act
    let out1 = service
        .execute_request_in_context(
            col_id,
            EnvironmentSelection::BaseOnly,
            req_id,
            &ctx,
            &executor,
        )
        .await
        .expect("run 1");
    let out2 = service
        .execute_request_in_context(
            col_id,
            EnvironmentSelection::BaseOnly,
            req_id,
            &ctx,
            &executor,
        )
        .await
        .expect("run 2");
    ctx.clear_session_secrets();
    let out3 = service
        .execute_request_in_context(
            col_id,
            EnvironmentSelection::BaseOnly,
            req_id,
            &ctx,
            &executor,
        )
        .await
        .expect("run 3");

    // Assert
    let sent = executor.recorded_requests();
    assert_eq!(sent.len(), 3);
    let auth_hdr = |idx: usize| -> String {
        sent[idx]
            .headers()
            .iter()
            .find(|h| h.name().eq_ignore_ascii_case("Authorization"))
            .expect("Authorization header")
            .value()
            .to_owned()
    };
    let h1 = auth_hdr(0);
    let h2 = auth_hdr(1);
    let h3 = auth_hdr(2);

    let tok1 = h1.strip_prefix("Bearer ").expect("Bearer prefix");
    let (_, payload1, sig1, input1) = decode_jwt_parts(tok1);
    assert_eq!(payload1["iss"], "hopper-runner");
    verify_hmac_signature(JwtHmacAlgorithm::Hs256, key.as_bytes(), &input1, &sig1);

    // Run 2 reused cached JWT; clearing session secrets caused Run 3 to sign a fresh JWT (new jti)
    assert_eq!(h1, h2);
    assert_ne!(h1, h3);

    // Trace & attempt summary redact the Authorization header
    let trace_md =
        format_outcome_trace(&out1, TraceExportFormat::Markdown).expect("markdown trace");
    assert!(trace_md.contains("[REDACTED]"));
    assert!(!trace_md.contains(tok1));
    assert!(!trace_md.contains(key));
    assert!(matches!(out1, ExecutionOutcome::Success { .. }));
    assert!(matches!(out2, ExecutionOutcome::Success { .. }));
    assert!(matches!(out3, ExecutionOutcome::Success { .. }));

    // Direct `WorkspaceService::execute_request` also signs and attaches JWT HMAC auth
    executor.push_response(Ok(ok_response()));
    let direct_resp = service
        .execute_request(col_id, None, req_id, &executor)
        .await
        .expect("direct execute_request with jwt");
    assert_eq!(direct_resp.status, 200);
    let sent_after_direct = executor.recorded_requests();
    let direct_auth = sent_after_direct[3]
        .headers()
        .iter()
        .find(|h| h.name().eq_ignore_ascii_case("Authorization"))
        .expect("direct Authorization header")
        .value();
    let direct_tok = direct_auth.strip_prefix("Bearer ").expect("Bearer prefix");
    let (_, _, direct_sig, direct_input) = decode_jwt_parts(direct_tok);
    verify_hmac_signature(
        JwtHmacAlgorithm::Hs256,
        key.as_bytes(),
        &direct_input,
        &direct_sig,
    );
}
