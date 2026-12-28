use hopper_core::env::{Environment, EnvironmentEntry};
use hopper_core::execution::MockHttpExecutor;
use hopper_core::model::{ApiRequest, Collection, HttpMethod};
use hopper_core::ports::InMemoryCollectionStore;
use hopper_core::secrets::InMemorySecretVault;
use hopper_core::*;

/// Validates `specs/requests/request-execution.md` (REQ-014).
#[tokio::test]
async fn req_014_unified_core_runner_executes_with_base_only_cookie_jar_proxy_and_oauth2() {
    // Arrange
    let store = InMemoryCollectionStore::new();
    let vault = InMemorySecretVault::new();
    vault
        .initialize("runner-master-key")
        .await
        .expect("init vault");

    let mut collection = Collection::new("Runner API").expect("valid collection");
    collection.set_cookie_jar_enabled(true);
    collection.upsert_base_environment_entry(
        EnvironmentEntry::plain("host", Some("base.example.com".to_owned())).expect("valid key"),
    );

    let mut dev = Environment::new("Dev").expect("valid env");
    dev.upsert_entry(
        EnvironmentEntry::plain("host", Some("dev.example.com".to_owned())).expect("valid key"),
    );
    let dev_id = dev.id();
    collection.add_environment(dev);
    collection
        .set_default_environment(Some(dev_id))
        .expect("set default");

    let request = ApiRequest::new("Orders", HttpMethod::Get, "https://{{host}}/orders")
        .expect("valid request");
    let request_id = request.id();
    collection.add_request(request);
    let col_id = collection.id();
    store.save(&collection).await.expect("save collection");

    let service = WorkspaceService::new(store, vault);
    service
        .set_collection_auth(
            col_id,
            AuthInput::OAuth2ClientCredentials {
                token_url: "https://auth.example.com/token".to_owned(),
                client_id: "runner-client".to_owned(),
                client_secret: AuthValueInput::secret("runner-client-secret"),
                scope: None,
                client_auth: OAuth2ClientAuthMethod::BasicHeader,
            },
        )
        .await
        .expect("set oauth2 auth");

    let ctx = ExecutionContext::with_global_proxy(GlobalProxyConfig {
        mode: GlobalProxyMode::Manual,
        manual_url: "http://proxy.internal:8888".to_owned(),
        no_proxy: String::new(),
    });
    ctx.cookie_jar.store_from_response(
        col_id,
        "https://base.example.com/orders",
        &[(
            "set-cookie".to_owned(),
            "sid=secret-runner-cookie; Path=/; Secure".to_owned(),
        )],
    );

    let mock = MockHttpExecutor::new();
    mock.push_response(Ok(HttpResponse {
        status: 200,
        protocol: Some("HTTP/1.1".to_owned()),
        headers: vec![("content-type".to_owned(), "application/json".to_owned())],
        body: br#"{"access_token":"tok-123","token_type":"Bearer","expires_in":300}"#.to_vec(),
        remote_addr: None,
        tls_info: None,
        redirect_chain: Vec::new(),
        timings: ResponseTimings::default(),
        decoded_content_encoding: None,
        wire_body_len: None,
    }));
    mock.push_response(Ok(HttpResponse {
        status: 200,
        protocol: Some("HTTP/2".to_owned()),
        headers: vec![("content-type".to_owned(), "application/json".to_owned())],
        body: br#"{"orders":[]}"#.to_vec(),
        remote_addr: None,
        tls_info: None,
        redirect_chain: Vec::new(),
        timings: ResponseTimings::default(),
        decoded_content_encoding: None,
        wire_body_len: None,
    }));

    // Act
    let outcome = service
        .execute_request_in_context(
            col_id,
            EnvironmentSelection::BaseOnly,
            request_id,
            &ctx,
            &mock,
        )
        .await
        .expect("execute request in context");

    // Assert
    let ExecutionOutcome::Success { response, attempt } = outcome else {
        panic!("expected ExecutionOutcome::Success, got {outcome:?}");
    };
    assert_eq!(response.status, 200);
    assert_eq!(attempt.sanitized_url, "https://base.example.com/orders");
    assert!(
        attempt
            .headers
            .iter()
            .any(|(k, v)| k == "Authorization" && v == "[REDACTED]")
    );
    assert!(
        attempt
            .headers
            .iter()
            .any(|(k, v)| k == "Cookie" && v == "[REDACTED]")
    );

    let recorded = mock.recorded_requests();
    assert_eq!(recorded.len(), 2);
    assert_eq!(recorded[0].url(), "https://auth.example.com/token");
    assert_eq!(recorded[0].proxy().map(|p| p.port), Some(8888));
    assert_eq!(recorded[1].url(), "https://base.example.com/orders");
    assert_eq!(recorded[1].proxy().map(|p| p.port), Some(8888));
    assert!(recorded[1].cookie_jar().is_some());
}
