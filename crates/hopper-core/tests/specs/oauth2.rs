use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use hopper_core::execution::{HttpResponse, MockHttpExecutor, ResponseTimings};
use hopper_core::*;

fn json_response(status: u16, json: &str) -> HttpResponse {
    HttpResponse {
        status,
        protocol: Some("HTTP/1.1".to_owned()),
        headers: vec![("content-type".to_owned(), "application/json".to_owned())],
        body: json.as_bytes().to_vec(),
        remote_addr: None,
        tls_info: None,
        redirect_chain: Vec::new(),
        timings: ResponseTimings::default(),
        decoded_content_encoding: None,
        wire_body_len: None,
    }
}

/// Validates `specs/auth/oauth2-client-credentials.md` (OAUTH-001).
#[tokio::test]
async fn oauth_001_fetches_client_credentials_with_basic_header_and_request_body_and_redacts_debug()
{
    // Arrange
    let executor = MockHttpExecutor::new();
    executor.push_response(Ok(json_response(
        200,
        r#"{"access_token":"eyJ-super-secret-jwt-1","token_type":"bearer","expires_in":3600,"scope":"api.read"}"#,
    )));
    executor.push_response(Ok(json_response(
        200,
        r#"{"access_token":"eyJ-super-secret-jwt-2","token_type":"Bearer","expires_in":120}"#,
    )));

    let basic_creds = ResolvedOAuth2ClientCredentials {
        token_url: "https://idp.example.com/oauth2/token".to_owned(),
        client_id: "hopper-app".to_owned(),
        client_secret: SecretText::new("s3cr3t+val"),
        scope: Some("api.read".to_owned()),
        client_auth: OAuth2ClientAuthMethod::BasicHeader,
        options: HttpExecutionOptions {
            verify_tls: false,
            ..HttpExecutionOptions::default()
        },
        proxy: Some(
            hopper_core::proxy::ResolvedProxy::parse("http://proxy.corp:8080", None, None, "")
                .expect("proxy"),
        ),
        redacted_token_url: None,
        token_url_sensitive: false,
        client_id_sensitive: false,
    };
    let mut body_creds = basic_creds.clone();
    body_creds.client_auth = OAuth2ClientAuthMethod::RequestBody;

    // Act
    let basic_token = fetch_client_credentials_token(&basic_creds, &executor)
        .await
        .expect("basic token fetch");
    let body_token = fetch_client_credentials_token(&body_creds, &executor)
        .await
        .expect("body token fetch");
    let recorded = executor.recorded_requests();

    // Assert
    assert_eq!(basic_token.token_type(), "Bearer");
    assert_eq!(
        basic_token.access_token().expose(),
        "eyJ-super-secret-jwt-1"
    );
    assert_eq!(basic_token.scope(), Some("api.read"));
    assert!(!format!("{basic_token:?}").contains("eyJ-super-secret-jwt-1"));
    assert!(!format!("{basic_creds:?}").contains("s3cr3t+val"));

    assert_eq!(recorded.len(), 2);
    // BasicHeader request: RFC 6749 §2.3.1 url-encodes '+' to '%2B' inside Basic header
    let basic_req = &recorded[0];
    assert_eq!(basic_req.method(), &HttpMethod::Post);
    assert!(!basic_req.options().verify_tls);
    assert!(!basic_req.options().follow_redirects);
    assert_eq!(
        basic_req.proxy().map(|p| p.host.as_str()),
        Some("proxy.corp")
    );
    let auth_header = basic_req
        .headers()
        .iter()
        .find(|h| h.name() == "Authorization")
        .expect("basic auth header");
    assert!(auth_header.is_sensitive());
    let expected_basic = BASE64.encode("hopper-app:s3cr3t%2Bval");
    assert_eq!(auth_header.value(), format!("Basic {expected_basic}"));
    let basic_body = std::str::from_utf8(basic_req.body().expect("body").bytes()).unwrap();
    assert_eq!(basic_body, "grant_type=client_credentials&scope=api.read");

    // RequestBody request: credentials sent in sensitive form body
    let body_req = &recorded[1];
    assert!(
        body_req
            .headers()
            .iter()
            .all(|h| h.name() != "Authorization")
    );
    let req_body = body_req.body().expect("form body");
    assert!(req_body.is_sensitive());
    let body_text = std::str::from_utf8(req_body.bytes()).unwrap();
    assert!(body_text.contains("grant_type=client_credentials"));
    assert!(body_text.contains("client_id=hopper-app"));
    assert!(body_text.contains("client_secret=s3cr3t%2Bval"));
    assert!(!format!("{body_req:?}").contains("s3cr3t"));
    assert_eq!(body_token.access_token().expose(), "eyJ-super-secret-jwt-2");

    // Verify secret variables inside token_url host/path and client_id stay redacted across
    // Debug, cache key Debug, PreparedHttpRequest, and InvalidEndpoint errors.
    let mut secret_env = ResolvedEnvironment::default();
    secret_env.insert(
        "tenant_secret",
        ResolvedValue::Secret(Some(SecretText::new("hidden-tenant-99"))),
    );
    secret_env.insert(
        "id_secret",
        ResolvedValue::Secret(Some(SecretText::new("hidden-client-id-77"))),
    );
    let secret_auth = ResolvedAuth::OAuth2ClientCredentials {
        token_url: "https://idp.example.com/{{tenant_secret}}/token".to_owned(),
        client_id: "{{id_secret}}".to_owned(),
        client_secret: ResolvedAuthValue::Secret(Some(SecretText::new("client-pw-88"))),
        scope: None,
        client_auth: OAuth2ClientAuthMethod::BasicHeader,
    };
    let secret_creds = expand_oauth2_client_credentials(
        &secret_auth,
        &secret_env,
        HttpExecutionOptions::default(),
    )
    .expect("expand secret oauth2")
    .expect("some creds");
    let creds_debug = format!("{secret_creds:?}");
    let key_debug = format!("{:?}", secret_creds.cache_key());
    assert!(secret_creds.token_url_sensitive);
    assert!(secret_creds.client_id_sensitive);
    assert!(!creds_debug.contains("hidden-tenant-99"));
    assert!(!creds_debug.contains("hidden-client-id-77"));
    assert!(!key_debug.contains("hidden-tenant-99"));
    assert!(!key_debug.contains("hidden-client-id-77"));

    executor.push_response(Ok(json_response(
        200,
        r#"{"access_token":"tok-tainted","token_type":"Bearer","expires_in":3600}"#,
    )));
    let _ = fetch_client_credentials_token(&secret_creds, &executor)
        .await
        .expect("fetch with secret url");
    let tainted_req = executor.recorded_requests().pop().expect("tainted req");
    assert!(tainted_req.is_url_sensitive());
    assert!(!tainted_req.redacted_url().contains("hidden-tenant-99"));
    assert!(!format!("{tainted_req:?}").contains("hidden-tenant-99"));

    let mut invalid_secret_creds = secret_creds.clone();
    invalid_secret_creds.token_url = "ftp://idp.example.com/hidden-tenant-99/token".to_owned();
    let invalid_err = fetch_client_credentials_token(&invalid_secret_creds, &executor)
        .await
        .expect_err("invalid scheme must fail");
    assert!(!invalid_err.to_string().contains("hidden-tenant-99"));
}

/// Validates `specs/auth/oauth2-client-credentials.md` (OAUTH-002).
#[tokio::test]
async fn oauth_002_token_cache_reuses_valid_refreshes_expired_and_wipes_on_clear() {
    // Arrange
    let executor = MockHttpExecutor::new();
    executor.push_response(Ok(json_response(
        200,
        r#"{"access_token":"tok-1","token_type":"Bearer","expires_in":3600}"#,
    )));
    executor.push_response(Ok(json_response(
        200,
        r#"{"access_token":"tok-2","token_type":"Bearer","expires_in":10}"#,
    )));
    executor.push_response(Ok(json_response(
        200,
        r#"{"access_token":"tok-3","token_type":"Bearer","expires_in":3600}"#,
    )));

    let creds = ResolvedOAuth2ClientCredentials {
        token_url: "https://idp.example.com/token".to_owned(),
        client_id: "svc-a".to_owned(),
        client_secret: SecretText::new("secret-a"),
        scope: None,
        client_auth: OAuth2ClientAuthMethod::BasicHeader,
        options: HttpExecutionOptions::default(),
        proxy: None,
        redacted_token_url: None,
        token_url_sensitive: false,
        client_id_sensitive: false,
    };
    let cache = OAuth2TokenCache::new();

    // Act
    let first = acquire_client_credentials_token(&creds, &cache, &executor, false)
        .await
        .expect("first fetch");
    let cached = acquire_client_credentials_token(&creds, &cache, &executor, false)
        .await
        .expect("cached reuse");
    let forced = acquire_client_credentials_token(&creds, &cache, &executor, true)
        .await
        .expect("forced refresh");
    // `forced` has expires_in=10s which is within the 30s skew -> next call auto-refreshes!
    let auto_refreshed = acquire_client_credentials_token(&creds, &cache, &executor, false)
        .await
        .expect("auto refresh within skew");
    cache.clear_all();

    // Assert
    assert_eq!(first.access_token().expose(), "tok-1");
    assert_eq!(cached.access_token().expose(), "tok-1");
    assert_eq!(forced.access_token().expose(), "tok-2");
    assert_eq!(auto_refreshed.access_token().expose(), "tok-3");
    assert_eq!(executor.recorded_requests().len(), 3);
    assert!(cache.is_empty());

    // Hostile u64::MAX expires_in must never overflow/panic
    let overflow_tok =
        OAuth2Token::new(SecretText::new("huge-ttl"), "Bearer", None, Some(u64::MAX));
    assert!(!overflow_tok.is_expired_with_skew(std::time::Duration::from_secs(30)));

    // Rotating client_secret must invalidate the cached token (distinct cache_key fingerprint),
    // while metadata lookup/removal still locates cached tokens without needing plaintext secret.
    let mut rotated_creds = creds.clone();
    rotated_creds.client_secret = SecretText::new("secret-b-rotated");
    assert_ne!(creds.cache_key(), rotated_creds.cache_key());
    cache.insert(creds.cache_key(), overflow_tok);
    assert!(cache.get_valid(&rotated_creds.cache_key()).is_none());
    assert!(
        cache
            .get_valid_by_metadata(
                &creds.token_url,
                &creds.client_id,
                creds.scope.as_deref(),
                creds.client_auth,
            )
            .is_some()
    );
    assert_eq!(
        cache.remove_by_metadata(
            &creds.token_url,
            &creds.client_id,
            creds.scope.as_deref(),
            creds.client_auth,
        ),
        1
    );
    assert!(cache.is_empty());

    // Epoch guard rejects stale in-flight inserts if clear_all() occurred mid-flight.
    let stale_epoch = cache.epoch();
    cache.clear_all();
    let stale_tok = OAuth2Token::new(SecretText::new("stale-tok"), "Bearer", None, Some(3600));
    assert!(!cache.insert_if_epoch(stale_epoch, creds.cache_key(), stale_tok));
    assert!(cache.is_empty());
}

/// Validates `specs/auth/oauth2-client-credentials.md` (OAUTH-003).
#[tokio::test]
async fn oauth_003_oidc_discovery_normalizes_issuer_and_parses_endpoints() {
    // Arrange
    let executor = MockHttpExecutor::new();
    executor.push_response(Ok(json_response(
        200,
        r#"{
            "issuer": "https://login.microsoftonline.com/tenant-123/v2.0",
            "token_endpoint": "https://login.microsoftonline.com/tenant-123/oauth2/v2.0/token",
            "authorization_endpoint": "https://login.microsoftonline.com/tenant-123/oauth2/v2.0/authorize",
            "token_endpoint_auth_methods_supported": ["client_secret_post"]
        }"#,
    )));

    // Act
    let proxy =
        hopper_core::proxy::ResolvedProxy::parse("http://oidc-proxy.corp:8080", None, None, "")
            .expect("proxy");
    let doc = discover_oidc_configuration_with_proxy(
        "https://login.microsoftonline.com/tenant-123/v2.0/",
        HttpExecutionOptions::default(),
        Some(proxy),
        &executor,
    )
    .await
    .expect("discover oidc");
    let recorded = executor.recorded_requests();

    // Assert
    assert_eq!(
        recorded[0].proxy().map(|p| p.host.as_str()),
        Some("oidc-proxy.corp")
    );
    assert_eq!(
        recorded[0].url(),
        "https://login.microsoftonline.com/tenant-123/v2.0/.well-known/openid-configuration"
    );
    assert_eq!(
        doc.token_endpoint,
        "https://login.microsoftonline.com/tenant-123/oauth2/v2.0/token"
    );
    assert_eq!(
        doc.preferred_client_auth_method(),
        OAuth2ClientAuthMethod::RequestBody
    );
}

/// Validates `specs/auth/oauth2-client-credentials.md` (OAUTH-004).
#[tokio::test]
async fn oauth_004_token_endpoint_errors_report_rfc6749_detail_without_secret_leaks() {
    // Arrange
    let executor = MockHttpExecutor::new();
    executor.push_response(Ok(json_response(
        401,
        r#"{"error":"invalid_client","error_description":"Client authentication failed"}"#,
    )));

    let creds = ResolvedOAuth2ClientCredentials {
        token_url: "https://idp.example.com/token".to_owned(),
        client_id: "bad-client".to_owned(),
        client_secret: SecretText::new("do-not-leak-me"),
        scope: None,
        client_auth: OAuth2ClientAuthMethod::RequestBody,
        options: HttpExecutionOptions::default(),
        proxy: None,
        redacted_token_url: None,
        token_url_sensitive: false,
        client_id_sensitive: false,
    };

    // Act
    let err = fetch_client_credentials_token(&creds, &executor)
        .await
        .expect_err("expected 401 error");

    // Assert
    assert_eq!(
        err,
        OAuth2Error::TokenEndpointRejected {
            status: 401,
            detail: "invalid_client: Client authentication failed".to_owned(),
        }
    );
    assert!(!err.to_string().contains("do-not-leak-me"));
}
