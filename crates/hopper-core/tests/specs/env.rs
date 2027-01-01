use hopper_core::model::Folder;
use hopper_core::secrets::InMemorySecretVault;

use hopper_core::*;

/// Validates `specs/environments/cascading-environments.md` (ENV-001).
#[tokio::test]
async fn env_001_folder_overrides_cascade_over_collection_environment() {
    // Arrange
    let vault = InMemorySecretVault::new();
    let mut collection = Collection::new("Gateway").expect("valid collection");

    let mut dev = Environment::new("Dev").expect("valid env");
    dev.upsert_entry(
        EnvironmentEntry::plain("base_url", Some("https://dev.example.com".to_owned()))
            .expect("valid key"),
    );
    dev.upsert_entry(EnvironmentEntry::plain("timeout", Some("30".to_owned())).expect("valid key"));
    let dev_id = dev.id();
    collection.add_environment(dev);

    let mut payments = Folder::new("Payments").expect("valid folder");
    payments.upsert_environment_override(
        EnvironmentEntry::plain(
            "base_url",
            Some("https://payments.dev.example.com".to_owned()),
        )
        .expect("valid key"),
    );

    let mut v1 = Folder::new("V1").expect("valid folder");
    v1.upsert_environment_override(
        EnvironmentEntry::plain("version", Some("v1".to_owned())).expect("valid key"),
    );
    let v1_id = v1.id();

    payments.add_folder(v1);
    collection.add_folder(payments);

    // Act
    let resolved = resolve_environment_for_folder(&collection, Some(dev_id), v1_id, &vault)
        .await
        .expect("resolve folder environment");

    // Assert
    assert_eq!(
        resolved.get("base_url").and_then(ResolvedValue::as_str),
        Some("https://payments.dev.example.com")
    );
    assert_eq!(
        resolved.get("timeout").and_then(ResolvedValue::as_str),
        Some("30")
    );
    assert_eq!(
        resolved.get("version").and_then(ResolvedValue::as_str),
        Some("v1")
    );
}

/// Validates `specs/environments/cascading-environments.md` (ENV-002).
#[tokio::test]
async fn env_002_disabled_entries_do_not_override_parent_values() {
    // Arrange
    let vault = InMemorySecretVault::new();
    let mut collection = Collection::new("API").expect("valid collection");
    let mut dev = Environment::new("Dev").expect("valid env");
    dev.upsert_entry(
        EnvironmentEntry::plain("api_host", Some("https://api.example.com".to_owned()))
            .expect("valid key"),
    );
    let dev_id = dev.id();
    collection.add_environment(dev);

    let mut folder = Folder::new("Users").expect("valid folder");
    let mut disabled_override =
        EnvironmentEntry::plain("api_host", Some("https://override.example.com".to_owned()))
            .expect("valid key");
    disabled_override.set_enabled(false);
    folder.upsert_environment_override(disabled_override);
    let folder_id = folder.id();
    collection.add_folder(folder);

    // Act
    let resolved = resolve_environment_for_folder(&collection, Some(dev_id), folder_id, &vault)
        .await
        .expect("resolve folder environment");

    // Assert
    assert_eq!(
        resolved.get("api_host").and_then(ResolvedValue::as_str),
        Some("https://api.example.com")
    );
}

/// Validates `specs/environments/cascading-environments.md` (ENV-003).
#[tokio::test]
async fn env_003_secret_entries_decrypt_and_redact_debug_output() {
    // Arrange
    let vault = InMemorySecretVault::new();
    vault
        .initialize("master-pass")
        .await
        .expect("initialize vault");
    let encrypted = vault
        .encrypt("super-secret-value-123")
        .await
        .expect("encrypt secret");

    let mut collection = Collection::new("Secrets API").expect("valid collection");
    let mut prod = Environment::new("Prod").expect("valid env");
    prod.upsert_entry(EnvironmentEntry::secret("api_key", Some(encrypted)).expect("valid key"));
    let prod_id = prod.id();
    collection.add_environment(prod);

    // Act
    let resolved = resolve_environment_for_collection(&collection, Some(prod_id), &vault)
        .await
        .expect("resolve collection environment");
    let debug_output = format!("{resolved:?}");

    // Assert
    let entry = resolved.get("api_key").expect("api_key present");
    assert!(entry.is_secret());
    assert_eq!(entry.as_str(), Some("super-secret-value-123"));
    assert!(!debug_output.contains("super-secret-value-123"));
    assert!(debug_output.contains("[REDACTED]"));
}

/// Validates `specs/environments/cascading-environments.md` (ENV-004).
#[tokio::test]
async fn env_004_resolving_secrets_while_locked_returns_vault_locked() {
    // Arrange
    let vault = InMemorySecretVault::new();
    vault
        .initialize("master-pass")
        .await
        .expect("initialize vault");
    let encrypted = vault.encrypt("classified").await.expect("encrypt secret");
    vault.lock().await;

    let mut collection = Collection::new("Locked API").expect("valid collection");
    let mut env = Environment::new("Prod").expect("valid env");
    env.upsert_entry(EnvironmentEntry::secret("token", Some(encrypted)).expect("valid key"));
    let env_id = env.id();
    collection.add_environment(env);

    // Act
    let err = resolve_environment_for_collection(&collection, Some(env_id), &vault)
        .await
        .unwrap_err();

    // Assert
    assert_eq!(err, EnvironmentError::Vault(VaultError::Locked));
}

/// Validates `specs/environments/cascading-environments.md` (ENV-006).
#[tokio::test]
async fn env_006_base_environment_cascades_under_named_and_folder_overrides() {
    // Arrange
    let vault = InMemorySecretVault::new();
    let mut collection = Collection::new("Cloud API").expect("valid collection");
    collection.upsert_base_environment_entry(
        EnvironmentEntry::plain("baseUrl", Some("api".to_owned())).expect("valid key"),
    );
    collection.upsert_base_environment_entry(
        EnvironmentEntry::plain("timeout", Some("30".to_owned())).expect("valid key"),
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

    let mut payments = Folder::new("Payments").expect("valid folder");
    payments.upsert_environment_override(
        EnvironmentEntry::plain("baseUrl", Some("payments".to_owned())).expect("valid key"),
    );
    let payments_id = payments.id();
    collection.add_folder(payments);

    // Act
    let dev_resolved =
        resolve_environment_for_folder(&collection, Some(dev_id), payments_id, &vault)
            .await
            .expect("resolve dev");
    let prod_resolved =
        resolve_environment_for_folder(&collection, Some(prod_id), payments_id, &vault)
            .await
            .expect("resolve prod");

    // Assert
    assert_eq!(
        dev_resolved.get("baseUrl").and_then(ResolvedValue::as_str),
        Some("payments")
    );
    assert_eq!(
        dev_resolved
            .get("environment")
            .and_then(ResolvedValue::as_str),
        Some("-dev")
    );
    assert_eq!(
        dev_resolved.get("timeout").and_then(ResolvedValue::as_str),
        Some("30")
    );

    assert_eq!(
        prod_resolved.get("baseUrl").and_then(ResolvedValue::as_str),
        Some("payments")
    );
    assert_eq!(
        prod_resolved.get("timeout").and_then(ResolvedValue::as_str),
        Some("30")
    );
    assert!(prod_resolved.get("environment").is_none());
}

/// Validates `specs/environments/cascading-environments.md` (ENV-008).
#[tokio::test]
async fn env_008_explicit_base_only_selection_bypasses_default_named_environment() {
    // Arrange
    let vault = InMemorySecretVault::new();
    let mut collection = Collection::new("BaseOnly API").expect("valid collection");
    collection.upsert_base_environment_entry(
        EnvironmentEntry::plain("host", Some("base.example.com".to_owned())).expect("valid key"),
    );

    let mut dev = Environment::new("Dev").expect("valid env");
    dev.upsert_entry(
        EnvironmentEntry::plain("host", Some("dev.example.com".to_owned())).expect("valid key"),
    );
    dev.upsert_entry(
        EnvironmentEntry::plain("env_tag", Some("dev".to_owned())).expect("valid key"),
    );
    let dev_id = dev.id();
    collection.add_environment(dev);
    collection
        .set_default_environment(Some(dev_id))
        .expect("set default environment");

    let mut folder = Folder::new("Users").expect("valid folder");
    folder.upsert_environment_override(
        EnvironmentEntry::plain("route", Some("/v1".to_owned())).expect("valid key"),
    );
    let folder_id = folder.id();
    collection.add_folder(folder);

    // Act
    let base_only = resolve_environment_for_folder_with_selection(
        &collection,
        EnvironmentSelection::BaseOnly,
        folder_id,
        &vault,
    )
    .await
    .expect("resolve base only");
    let default_env = resolve_environment_for_folder_with_selection(
        &collection,
        EnvironmentSelection::Default,
        folder_id,
        &vault,
    )
    .await
    .expect("resolve default");

    // Assert
    assert_eq!(
        base_only.get("host").and_then(ResolvedValue::as_str),
        Some("base.example.com")
    );
    assert_eq!(
        base_only.get("route").and_then(ResolvedValue::as_str),
        Some("/v1")
    );
    assert!(base_only.get("env_tag").is_none());

    assert_eq!(
        default_env.get("host").and_then(ResolvedValue::as_str),
        Some("dev.example.com")
    );
    assert_eq!(
        default_env.get("env_tag").and_then(ResolvedValue::as_str),
        Some("dev")
    );
    assert_eq!(
        default_env.get("route").and_then(ResolvedValue::as_str),
        Some("/v1")
    );
}

/// Validates `specs/environments/cascading-environments.md` (ENV-009).
#[tokio::test]
async fn env_009_selective_request_plan_secret_decryption() {
    // Arrange
    let vault = InMemorySecretVault::new();
    let header = vault.initialize("master-secret").await.expect("init vault");
    let unused_enc = vault
        .encrypt("unused-secret-val")
        .await
        .expect("encrypt unused");
    let nested_enc = vault
        .encrypt("nested-secret-val")
        .await
        .expect("encrypt nested");

    let mut collection = Collection::new("Selective API").expect("valid collection");
    collection.upsert_base_environment_entry(
        EnvironmentEntry::secret("unused_secret", Some(unused_enc)).expect("valid key"),
    );
    collection.upsert_base_environment_entry(
        EnvironmentEntry::secret("nested_secret", Some(nested_enc)).expect("valid key"),
    );
    collection.upsert_base_environment_entry(
        EnvironmentEntry::plain("public_base", Some("https://public.example.com".to_owned()))
            .expect("valid key"),
    );
    collection.upsert_base_environment_entry(
        EnvironmentEntry::plain("indirected", Some("Bearer {{nested_secret}}".to_owned()))
            .expect("valid key"),
    );

    let public_req = ApiRequest::new("Public Health", HttpMethod::Get, "{{public_base}}/health")
        .expect("valid request");
    let public_req_id = public_req.id();
    collection.add_request(public_req);

    let mut secret_req =
        ApiRequest::new("Indirect Secret", HttpMethod::Get, "{{public_base}}/secure")
            .expect("valid request");
    secret_req.set_headers(vec![KeyValueEntry::new("Authorization", "{{indirected}}")]);
    let secret_req_id = secret_req.id();
    collection.add_request(secret_req);

    // Lock the vault before resolving.
    vault.lock().await;
    let global_proxy = GlobalProxyConfig::default();

    // Act — while locked
    let public_plan = resolve_request_plan_with_overrides(
        &collection,
        EnvironmentSelection::Default,
        public_req_id,
        None,
        &vault,
        &global_proxy,
    )
    .await
    .expect("public request should succeed while vault is locked");

    let locked_err = resolve_request_plan_with_overrides(
        &collection,
        EnvironmentSelection::Default,
        secret_req_id,
        None,
        &vault,
        &global_proxy,
    )
    .await
    .expect_err("indirectly referencing a secret should fail while vault is locked");

    // Unlock and resolve the secret-referencing request.
    vault
        .unlock(&header, "master-secret")
        .await
        .expect("unlock vault");
    let unlocked_plan = resolve_request_plan_with_overrides(
        &collection,
        EnvironmentSelection::Default,
        secret_req_id,
        None,
        &vault,
        &global_proxy,
    )
    .await
    .expect("secret request should succeed after unlocking");

    // Assert
    assert!(public_plan.env.get("unused_secret").is_none());
    assert!(public_plan.env.get("nested_secret").is_none());
    assert_eq!(
        public_plan
            .env
            .get("public_base")
            .and_then(ResolvedValue::as_str),
        Some("https://public.example.com")
    );
    assert!(matches!(
        locked_err,
        ServiceError::Environment(EnvironmentError::Vault(VaultError::Locked))
    ));
    assert!(unlocked_plan.env.get("unused_secret").is_none());
    assert_eq!(
        unlocked_plan
            .env
            .get("nested_secret")
            .and_then(ResolvedValue::as_str),
        Some("nested-secret-val")
    );

    // Regression: `follow_redirects` template option is scanned during selective decryption, and
    // `WorkspaceService::prepare_request` uses selective decryption so public requests succeed
    // while locked even when unrelated Base secrets exist.
    let mut follow_req = ApiRequest::new(
        "Templated Redirect Option",
        HttpMethod::Get,
        "{{public_base}}/redirect",
    )
    .expect("valid request");
    follow_req.set_request_options(RequestOptionsOverrides {
        follow_redirects: Some(OptionValue::template("{{nested_secret}}")),
        ..RequestOptionsOverrides::default()
    });
    let follow_req_id = follow_req.id();
    collection.add_request(follow_req);

    let store = InMemoryCollectionStore::new();
    store.save(&collection).await.expect("save collection");
    let col_id = collection.id();
    vault.lock().await;

    let follow_locked_err = resolve_request_plan_with_overrides(
        &collection,
        EnvironmentSelection::Default,
        follow_req_id,
        None,
        &vault,
        &global_proxy,
    )
    .await
    .expect_err("follow_redirects secret template must require unlock");
    assert!(matches!(
        follow_locked_err,
        ServiceError::Environment(EnvironmentError::Vault(VaultError::Locked))
    ));

    let service = WorkspaceService::new(store, vault);
    let prepared_public = service
        .prepare_request(col_id, None, public_req_id)
        .await
        .expect("WorkspaceService::prepare_request must succeed on public request while locked");
    assert_eq!(prepared_public.url(), "https://public.example.com/health");
}
