use std::time::Duration;

use hopper_core::env::{Environment, EnvironmentValue};
use hopper_core::execution::MockHttpExecutor;
use hopper_core::model::{ApiRequest, Collection, Folder, HttpMethod};
use hopper_core::ports::InMemoryCollectionStore;
use hopper_core::secrets::InMemorySecretVault;

use hopper_core::*;

/// Store wrapper that yields between load and save to expose lost-update races if unlocked.
#[derive(Clone)]
struct YieldingStore(InMemoryCollectionStore);

impl CollectionStore for YieldingStore {
    async fn save(&self, collection: &Collection) -> Result<(), StoreError> {
        tokio::task::yield_now().await;
        self.0.save(collection).await
    }

    async fn load(&self, id: CollectionId) -> Result<Collection, StoreError> {
        let col = self.0.load(id).await?;
        tokio::task::yield_now().await;
        Ok(col)
    }

    async fn list(&self) -> Result<Vec<Collection>, StoreError> {
        self.0.list().await
    }

    async fn delete(&self, id: CollectionId) -> Result<(), StoreError> {
        self.0.delete(id).await
    }
}

/// Validates `specs/environments/cascading-environments.md` (ENV-005).
#[tokio::test]
async fn env_005_workspace_service_encrypts_secrets_before_saving() {
    // Arrange
    let store = InMemoryCollectionStore::new();
    let vault = InMemorySecretVault::new();
    vault
        .initialize("runtime-master-key")
        .await
        .expect("initialize vault");

    let mut collection = Collection::new("Billing").expect("valid collection");
    let env = Environment::new("Prod").expect("valid env");
    let env_id = env.id();
    collection.add_environment(env);
    let collection_id = collection.id();
    store.save(&collection).await.expect("save initial");

    let service = WorkspaceService::new(store.clone(), vault);

    // Act
    service
        .set_collection_secret_var(
            collection_id,
            env_id,
            "db_password",
            Some("ultra-secret-db-pass"),
        )
        .await
        .expect("set secret var");

    let persisted = store.load(collection_id).await.expect("load persisted");
    let serialized = serde_json::to_string(&persisted).expect("serialize persisted");

    // Assert
    assert!(!serialized.contains("ultra-secret-db-pass"));
    let entry = persisted
        .find_environment(env_id)
        .and_then(|e| e.get_entry("db_password"))
        .expect("db_password entry exists");
    assert!(matches!(
        entry.value(),
        EnvironmentValue::Secret { value: Some(_) }
    ));
}

/// Validates `specs/environments/cascading-environments.md` (ENV-007).
#[tokio::test]
async fn env_007_concurrent_workspace_mutations_preserve_all_updates() {
    // Arrange
    let inner = InMemoryCollectionStore::new();
    let store = YieldingStore(inner.clone());
    let vault = InMemorySecretVault::new();

    let collection = Collection::new("Concurrent").expect("valid collection");
    let collection_id = collection.id();
    store.save(&collection).await.expect("save initial");

    let service = WorkspaceService::new(store, vault);

    // Act
    let (res_a, res_b) = tokio::join!(
        service.set_collection_base_plain_var(collection_id, "var_a", Some("alpha".to_owned())),
        service.set_collection_base_plain_var(collection_id, "var_b", Some("beta".to_owned())),
    );
    let persisted = inner.load(collection_id).await.expect("load persisted");

    // Assert
    res_a.expect("var_a write succeeded");
    res_b.expect("var_b write succeeded");
    assert_eq!(persisted.revision(), 2);
    assert!(
        persisted
            .base_environment()
            .iter()
            .any(|e| e.key() == "var_a")
    );
    assert!(
        persisted
            .base_environment()
            .iter()
            .any(|e| e.key() == "var_b")
    );
}

/// Validates `specs/secrets/auth-secrets.md` (AUTH-001).
#[tokio::test]
async fn auth_001_setting_secret_auth_encrypts_before_saving_and_redacts_debug() {
    // Arrange
    let store = InMemoryCollectionStore::new();
    let vault = InMemorySecretVault::new();
    vault
        .initialize("runtime-master-key")
        .await
        .expect("initialize vault");

    let mut collection = Collection::new("Payments").expect("valid collection");
    let mut folder = Folder::new("Admin").expect("valid folder");
    let folder_id = folder.id();
    let request = ApiRequest::new("Charge", HttpMethod::Post, "https://api.example.com/charge")
        .expect("valid request");
    let request_id = request.id();
    folder.add_request(request);
    collection.add_folder(folder);
    let collection_id = collection.id();
    store.save(&collection).await.expect("save initial");

    let service = WorkspaceService::new(store.clone(), vault);
    let bearer_input = AuthInput::Bearer {
        token: AuthValueInput::secret("bearer-secret-999"),
    };
    let basic_input = AuthInput::Basic {
        username: "svc-account".to_owned(),
        password: AuthValueInput::secret("basic-pass-888"),
    };
    let apikey_input = AuthInput::ApiKey {
        key: "X-Api-Key".to_owned(),
        value: AuthValueInput::secret("apikey-secret-777"),
        location: ApiKeyLocation::Header,
        prefix: None,
    };
    let debug_inputs = format!("{bearer_input:?} {basic_input:?} {apikey_input:?}");

    // Act
    service
        .set_collection_auth(collection_id, bearer_input)
        .await
        .expect("set collection auth");
    service
        .set_folder_auth(collection_id, folder_id, basic_input)
        .await
        .expect("set folder auth");
    service
        .set_request_auth(collection_id, request_id, apikey_input)
        .await
        .expect("set request auth");

    let persisted = store.load(collection_id).await.expect("load persisted");
    let serialized = serde_json::to_string(&persisted).expect("serialize persisted");

    // Assert
    for raw_secret in ["bearer-secret-999", "basic-pass-888", "apikey-secret-777"] {
        assert!(!serialized.contains(raw_secret));
        assert!(!debug_inputs.contains(raw_secret));
    }
    assert!(matches!(
        persisted.auth(),
        AuthConfig::Bearer {
            token: AuthValue::Secret(_)
        }
    ));
    assert!(matches!(
        persisted.find_folder(folder_id).map(Folder::auth),
        Some(AuthConfig::Basic {
            password: AuthValue::Secret(_),
            ..
        })
    ));
    assert!(matches!(
        persisted.find_request(request_id).map(ApiRequest::auth),
        Some(AuthConfig::ApiKey {
            value: AuthValue::Secret(_),
            ..
        })
    ));
}

/// Validates `specs/secrets/auth-secrets.md` (AUTH-002).
#[tokio::test]
async fn auth_002_resolve_request_auth_cascades_and_decrypts_secrets() {
    // Arrange
    let store = InMemoryCollectionStore::new();
    let vault = InMemorySecretVault::new();
    vault
        .initialize("runtime-master-key")
        .await
        .expect("initialize vault");

    let mut collection = Collection::new("Protected").expect("valid collection");
    let mut folder = Folder::new("V1").expect("valid folder");
    let request = ApiRequest::new("Get Profile", HttpMethod::Get, "https://api.example.com/me")
        .expect("valid request");
    let request_id = request.id();
    folder.add_request(request);
    collection.add_folder(folder);
    let collection_id = collection.id();
    store.save(&collection).await.expect("save initial");

    let service = WorkspaceService::new(store, vault);
    service
        .set_collection_auth(
            collection_id,
            AuthInput::Bearer {
                token: AuthValueInput::secret("inherited-jwt-secret"),
            },
        )
        .await
        .expect("set collection auth");

    // Act
    let resolved = service
        .resolve_request_auth(collection_id, request_id)
        .await
        .expect("resolve request auth");
    let debug_output = format!("{resolved:?}");

    // Assert
    assert!(!debug_output.contains("inherited-jwt-secret"));
    assert!(debug_output.contains("[REDACTED]"));
    match resolved {
        ResolvedAuth::Bearer { token } => {
            assert!(token.is_secret());
            assert_eq!(token.as_str(), "inherited-jwt-secret");
        }
        other => panic!("expected Bearer auth, got {other:?}"),
    }
}

/// Validates `specs/secrets/auth-secrets.md` (AUTH-003).
#[tokio::test]
async fn auth_003_locked_vault_rejects_secret_auth_write_and_resolve() {
    // Arrange
    let store = InMemoryCollectionStore::new();
    let vault = InMemorySecretVault::new();
    vault
        .initialize("runtime-master-key")
        .await
        .expect("initialize vault");

    let mut collection = Collection::new("Locked Auth").expect("valid collection");
    let request = ApiRequest::new("Ping", HttpMethod::Get, "https://api.example.com/ping")
        .expect("valid request");
    let request_id = request.id();
    collection.add_request(request);
    let collection_id = collection.id();
    store.save(&collection).await.expect("save initial");

    let service = WorkspaceService::new(store.clone(), vault.clone());
    service
        .set_collection_auth(
            collection_id,
            AuthInput::Bearer {
                token: AuthValueInput::secret("stored-secret"),
            },
        )
        .await
        .expect("set initial secret auth");

    vault.lock().await;

    // Act
    let write_err = service
        .set_request_auth(
            collection_id,
            request_id,
            AuthInput::Bearer {
                token: AuthValueInput::secret("new-secret"),
            },
        )
        .await
        .unwrap_err();
    let resolve_err = service
        .resolve_request_auth(collection_id, request_id)
        .await
        .unwrap_err();
    let persisted = store.load(collection_id).await.expect("load persisted");

    // Assert
    assert_eq!(write_err, ServiceError::Vault(VaultError::Locked));
    assert_eq!(resolve_err, ServiceError::Vault(VaultError::Locked));
    assert_eq!(
        persisted.find_request(request_id).map(ApiRequest::auth),
        Some(&AuthConfig::Inherit)
    );
}

/// Validates `specs/requests/request-execution.md` (REQ-007).
#[tokio::test]
async fn req_007_workspace_service_executes_valid_and_blocks_invalid_requests() {
    // Arrange
    let store = InMemoryCollectionStore::new();
    let vault = InMemorySecretVault::new();
    vault
        .initialize("runtime-master-key")
        .await
        .expect("initialize vault");

    let mut collection = Collection::new("Orders").expect("valid collection");
    let dev = Environment::new("Dev").expect("valid env");
    let dev_id = dev.id();
    collection.add_environment(dev);

    let valid_req = ApiRequest::new(
        "Get Orders",
        HttpMethod::Get,
        "https://{{baseUrl}}{{?environment}}.domain.cloud/orders",
    )
    .expect("valid request");
    let valid_req_id = valid_req.id();

    let invalid_req = ApiRequest::new(
        "Missing Var",
        HttpMethod::Get,
        "https://{{undefined_host}}.domain.cloud/orders",
    )
    .expect("valid request");
    let invalid_req_id = invalid_req.id();

    collection.add_request(valid_req);
    collection.add_request(invalid_req);
    let collection_id = collection.id();
    store.save(&collection).await.expect("save collection");

    let service = WorkspaceService::new(store, vault);
    service
        .set_collection_base_plain_var(collection_id, "baseUrl", Some("api".to_owned()))
        .await
        .expect("set baseUrl");
    service
        .set_collection_plain_var(
            collection_id,
            dev_id,
            "environment",
            Some("-dev".to_owned()),
        )
        .await
        .expect("set dev env");
    service
        .set_collection_auth(
            collection_id,
            AuthInput::Bearer {
                token: AuthValueInput::secret("orders-token"),
            },
        )
        .await
        .expect("set collection auth");

    let mock = MockHttpExecutor::new();
    mock.push_response(Ok(HttpResponse {
        status: 200,
        protocol: Some("HTTP/1.1".to_owned()),
        headers: vec![("content-type".to_owned(), "application/json".to_owned())],
        body: br#"{"ok":true}"#.to_vec(),
        remote_addr: Some("127.0.0.1:443".to_owned()),
        tls_info: None,
        redirect_chain: Vec::new(),
        timings: hopper_core::execution::ResponseTimings {
            total: Duration::from_millis(42),
            ..Default::default()
        },
        decoded_content_encoding: None,
        wire_body_len: None,
    }));

    // Act
    let response = service
        .execute_request(collection_id, Some(dev_id), valid_req_id, &mock)
        .await
        .expect("execute valid request");
    let validation_err = service
        .execute_request(collection_id, Some(dev_id), invalid_req_id, &mock)
        .await
        .unwrap_err();

    // Assert
    assert_eq!(response.status, 200);
    assert_eq!(response.text().expect("utf8 body"), r#"{"ok":true}"#);

    let sent = mock.recorded_requests();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].url(), "https://api-dev.domain.cloud/orders");
    assert_eq!(sent[0].headers()[0].value(), "Bearer orders-token");

    assert!(matches!(
        validation_err,
        ServiceError::Validation(ref issues)
            if matches!(
                issues.as_slice(),
                [ValidationIssue::MissingVariable { key, .. }] if key == "undefined_host"
            )
    ));
}

/// Validates `specs/auth/oauth2-client-credentials.md` (OAUTH-005).
#[tokio::test]
async fn oauth_005_workspace_service_encrypts_inherits_and_caches_oauth2_client_credentials() {
    // Arrange
    let store = InMemoryCollectionStore::new();
    let vault = InMemorySecretVault::new();
    vault
        .initialize("oauth2-master-key")
        .await
        .expect("init vault");

    let mut collection = Collection::new("Enterprise API").expect("valid collection");
    let dev = Environment::new("Dev").expect("valid env");
    let dev_id = dev.id();
    collection.add_environment(dev);

    let inherited_req = ApiRequest::new(
        "List Widgets",
        HttpMethod::Get,
        "https://api.corp.example/widgets",
    )
    .expect("valid request");
    let inherited_req_id = inherited_req.id();

    let mut override_req = ApiRequest::new(
        "Override Auth",
        HttpMethod::Get,
        "https://api.corp.example/override",
    )
    .expect("valid request");
    override_req.add_header(hopper_core::model::KeyValueEntry::new(
        "Authorization",
        "Bearer manual-override",
    ));
    let override_req_id = override_req.id();

    collection.add_request(inherited_req);
    collection.add_request(override_req);
    let col_id = collection.id();
    store.save(&collection).await.expect("save collection");

    let service = WorkspaceService::new(store.clone(), vault);
    service
        .set_collection_plain_var(col_id, dev_id, "tenant", Some("contoso".to_owned()))
        .await
        .expect("set tenant var");
    service
        .set_collection_auth(
            col_id,
            AuthInput::OAuth2ClientCredentials {
                token_url: "https://login.example.com/{{tenant}}/oauth2/token".to_owned(),
                client_id: "hopper-client".to_owned(),
                client_secret: AuthValueInput::secret("ultra-secret-client-pw"),
                scope: Some("api://widgets/.default".to_owned()),
                client_auth: OAuth2ClientAuthMethod::BasicHeader,
            },
        )
        .await
        .expect("set oauth2 auth");

    let persisted = store.load(col_id).await.expect("load persisted");
    let persisted_json = serde_json::to_string(&persisted).expect("serialize collection");

    let mock = MockHttpExecutor::new();
    // 1st call: token endpoint
    mock.push_response(Ok(HttpResponse {
        status: 200,
        protocol: Some("HTTP/1.1".to_owned()),
        headers: vec![("content-type".to_owned(), "application/json".to_owned())],
        body: br#"{"access_token":"live-oauth2-token","token_type":"Bearer","expires_in":3600}"#
            .to_vec(),
        remote_addr: None,
        tls_info: None,
        redirect_chain: Vec::new(),
        timings: hopper_core::execution::ResponseTimings::default(),
        decoded_content_encoding: None,
        wire_body_len: None,
    }));
    // 2nd call: first API request
    mock.push_response(Ok(HttpResponse {
        status: 200,
        protocol: Some("HTTP/1.1".to_owned()),
        headers: Vec::new(),
        body: br#"{"items":1}"#.to_vec(),
        remote_addr: None,
        tls_info: None,
        redirect_chain: Vec::new(),
        timings: hopper_core::execution::ResponseTimings::default(),
        decoded_content_encoding: None,
        wire_body_len: None,
    }));
    // 3rd call: second API request (reuses cached token -> no extra token call!)
    mock.push_response(Ok(HttpResponse {
        status: 200,
        protocol: Some("HTTP/1.1".to_owned()),
        headers: Vec::new(),
        body: br#"{"items":2}"#.to_vec(),
        remote_addr: None,
        tls_info: None,
        redirect_chain: Vec::new(),
        timings: hopper_core::execution::ResponseTimings::default(),
        decoded_content_encoding: None,
        wire_body_len: None,
    }));
    // 4th call: request with explicit Authorization header (skips OAuth2 even on empty cache)
    mock.push_response(Ok(HttpResponse {
        status: 200,
        protocol: Some("HTTP/1.1".to_owned()),
        headers: Vec::new(),
        body: br#"{"override":true}"#.to_vec(),
        remote_addr: None,
        tls_info: None,
        redirect_chain: Vec::new(),
        timings: hopper_core::execution::ResponseTimings::default(),
        decoded_content_encoding: None,
        wire_body_len: None,
    }));

    let cache = OAuth2TokenCache::new();

    // Act
    let first_resp = service
        .execute_request_with_oauth2(col_id, Some(dev_id), inherited_req_id, &mock, &cache)
        .await
        .expect("first oauth2 request");
    let second_resp = service
        .execute_request_with_oauth2(col_id, Some(dev_id), inherited_req_id, &mock, &cache)
        .await
        .expect("second cached oauth2 request");
    cache.clear_all();
    let override_resp = service
        .execute_request_with_oauth2(col_id, Some(dev_id), override_req_id, &mock, &cache)
        .await
        .expect("explicit Authorization override skips oauth2");

    // Assert
    assert!(!persisted_json.contains("ultra-secret-client-pw"));
    assert!(!persisted_json.contains("live-oauth2-token"));
    assert_eq!(first_resp.status, 200);
    assert_eq!(second_resp.status, 200);
    assert_eq!(override_resp.status, 200);

    let sent = mock.recorded_requests();
    assert_eq!(sent.len(), 4);
    assert_eq!(
        sent[0].url(),
        "https://login.example.com/contoso/oauth2/token"
    );
    assert_eq!(sent[1].url(), "https://api.corp.example/widgets");
    assert_eq!(
        sent[1]
            .headers()
            .iter()
            .find(|h| h.name() == "Authorization")
            .map(|h| (h.value(), h.is_sensitive())),
        Some(("Bearer live-oauth2-token", true))
    );
    assert_eq!(sent[2].url(), "https://api.corp.example/widgets");
    assert_eq!(sent[3].url(), "https://api.corp.example/override");
    assert_eq!(
        sent[3]
            .headers()
            .iter()
            .find(|h| h.name() == "Authorization")
            .map(|h| h.value()),
        Some("Bearer manual-override")
    );
}
