use std::collections::HashSet;

use hopper_core::*;
use uuid::Uuid;

/// Validates `specs/collections/collection-model.md` (COL-001).
#[test]
fn col_001_collection_preserves_nested_structure_and_unique_ids() {
    // Arrange
    let mut collection = Collection::new("Payments API").expect("valid collection");
    let health_check = ApiRequest::new(
        "Health Check",
        HttpMethod::Get,
        "https://api.example.com/health",
    )
    .expect("valid request");
    let mut v1_folder = Folder::new("V1").expect("valid folder");
    let create_charge = ApiRequest::new(
        "Create Charge",
        HttpMethod::Post,
        "https://api.example.com/v1/charges",
    )
    .expect("valid request");

    // Act
    v1_folder.add_request(create_charge);
    collection.add_request(health_check);
    collection.add_folder(v1_folder);

    // Assert
    assert_eq!(collection.name(), "Payments API");
    assert_eq!(collection.requests().len(), 1);
    assert_eq!(collection.requests()[0].name(), "Health Check");
    assert_eq!(collection.folders().len(), 1);
    assert_eq!(collection.folders()[0].name(), "V1");
    assert_eq!(collection.folders()[0].requests().len(), 1);
    assert_eq!(
        collection.folders()[0].requests()[0].name(),
        "Create Charge"
    );

    let raw_ids = [
        collection.id().as_uuid(),
        collection.requests()[0].id().as_uuid(),
        collection.folders()[0].id().as_uuid(),
        collection.folders()[0].requests()[0].id().as_uuid(),
    ];
    assert!(raw_ids.iter().all(|id| !id.is_nil()));
    let unique_ids: HashSet<Uuid> = raw_ids.into_iter().collect();
    assert_eq!(unique_ids.len(), 4);
}

/// Validates `specs/collections/collection-model.md` (COL-002).
#[test]
fn col_002_collection_json_round_trip_preserves_fields() {
    // Arrange
    let mut collection = Collection::new("Orders API").expect("valid collection");
    collection.set_description(Some("Order lifecycle endpoints".to_owned()));

    let mut request = ApiRequest::new(
        "Create Order",
        HttpMethod::Post,
        "https://api.example.com/orders",
    )
    .expect("valid request");
    request.add_query_param(KeyValueEntry::new("dry_run", "true"));
    request.add_header(KeyValueEntry::new("Accept", "application/json"));
    request.set_body(RequestBody::Text {
        content: r#"{"item":"widget","qty":2}"#.to_owned(),
        content_type: Some("application/json".to_owned()),
    });
    collection.add_request(request);

    // Act
    let json = serde_json::to_string_pretty(&collection).expect("serialize collection");
    let restored: Collection = serde_json::from_str(&json).expect("deserialize collection");

    // Assert
    assert_eq!(restored.schema_version(), COLLECTION_SCHEMA_VERSION);
    assert_eq!(restored, collection);
}

/// Validates `specs/collections/collection-model.md` (COL-003).
#[test]
fn col_003_blank_names_are_rejected_on_create_and_rename() {
    // Arrange
    let mut collection = Collection::new("Valid Collection").expect("valid collection");
    let mut folder = Folder::new("Valid Folder").expect("valid folder");
    let mut request = ApiRequest::new("Valid Request", HttpMethod::Get, "https://example.com")
        .expect("valid request");

    // Act & Assert
    assert_eq!(
        Collection::new("   ").unwrap_err(),
        DomainError::EmptyName {
            entity: "collection"
        }
    );
    assert_eq!(
        Folder::new("").unwrap_err(),
        DomainError::EmptyName { entity: "folder" }
    );
    assert_eq!(
        ApiRequest::new("\t\n", HttpMethod::Get, "https://example.com").unwrap_err(),
        DomainError::EmptyName { entity: "request" }
    );

    assert_eq!(
        collection.rename(" ").unwrap_err(),
        DomainError::EmptyName {
            entity: "collection"
        }
    );
    assert_eq!(
        folder.rename("").unwrap_err(),
        DomainError::EmptyName { entity: "folder" }
    );
    assert_eq!(
        request.rename("  ").unwrap_err(),
        DomainError::EmptyName { entity: "request" }
    );

    assert_eq!(collection.name(), "Valid Collection");
    assert_eq!(folder.name(), "Valid Folder");
    assert_eq!(request.name(), "Valid Request");
}

/// Validates `specs/collections/collection-model.md` (COL-004).
#[test]
fn col_004_remove_request_and_folder_work_recursively() {
    // Arrange
    let mut collection = Collection::new("Nested API").expect("valid collection");
    let root_req =
        ApiRequest::new("Root", HttpMethod::Get, "https://example.com").expect("valid request");
    let root_req_id = root_req.id();

    let mut parent = Folder::new("Parent").expect("valid folder");
    let mut child = Folder::new("Child").expect("valid folder");
    let child_id = child.id();

    let nested_req = ApiRequest::new("Nested", HttpMethod::Post, "https://example.com/nested")
        .expect("valid request");
    let nested_req_id = nested_req.id();

    child.add_request(nested_req);
    parent.add_folder(child);
    collection.add_request(root_req);
    collection.add_folder(parent);

    // Act
    let removed_nested_req = collection.remove_request(nested_req_id);
    let removed_child_folder = collection.remove_folder(child_id);
    let missing_req = collection.remove_request(RequestId::new());
    let missing_folder = collection.remove_folder(FolderId::new());

    // Assert
    assert_eq!(
        removed_nested_req.as_ref().map(ApiRequest::id),
        Some(nested_req_id)
    );
    assert_eq!(
        removed_child_folder.as_ref().map(Folder::id),
        Some(child_id)
    );
    assert!(missing_req.is_none());
    assert!(missing_folder.is_none());
    assert!(collection.find_request(nested_req_id).is_none());
    assert!(collection.find_folder(child_id).is_none());
    assert!(collection.find_request(root_req_id).is_some());
}

/// Validates `specs/collections/collection-model.md` (COL-005).
#[test]
fn col_005_request_description_and_cascading_auth_round_trip() {
    // Arrange
    let mut collection = Collection::new("Protected API").expect("valid collection");
    collection.set_auth(AuthConfig::Bearer {
        token: AuthValue::Plain("{{collection_token}}".to_owned()),
    });

    let mut folder = Folder::new("Admin").expect("valid folder");
    let inherited_req = ApiRequest::new(
        "List Users",
        HttpMethod::Get,
        "https://api.example.com/users",
    )
    .expect("valid request");
    let inherited_id = inherited_req.id();

    let mut override_req = ApiRequest::new(
        "Webhook Ping",
        HttpMethod::Post,
        "https://api.example.com/webhook",
    )
    .expect("valid request");
    override_req.set_description(Some("Uses explicit API key header".to_owned()));
    override_req.set_auth(AuthConfig::ApiKey {
        key: "X-Api-Key".to_owned(),
        value: AuthValue::Plain("{{webhook_key}}".to_owned()),
        location: ApiKeyLocation::Header,
        prefix: None,
    });
    let override_id = override_req.id();

    folder.add_request(inherited_req);
    folder.add_request(override_req);
    collection.add_folder(folder);

    // Act
    let json = serde_json::to_string_pretty(&collection).expect("serialize collection");
    let restored: Collection = serde_json::from_str(&json).expect("deserialize collection");
    let resolved_inherited = restored.resolve_auth_for_request(inherited_id);
    let resolved_override = restored.resolve_auth_for_request(override_id);

    // Assert
    assert_eq!(restored, collection);
    assert_eq!(
        restored
            .find_request(override_id)
            .and_then(ApiRequest::description),
        Some("Uses explicit API key header")
    );
    assert_eq!(
        resolved_inherited,
        Some(AuthConfig::Bearer {
            token: AuthValue::Plain("{{collection_token}}".to_owned()),
        })
    );
    assert_eq!(
        resolved_override,
        Some(AuthConfig::ApiKey {
            key: "X-Api-Key".to_owned(),
            value: AuthValue::Plain("{{webhook_key}}".to_owned()),
            location: ApiKeyLocation::Header,
            prefix: None,
        })
    );
}

/// Validates `specs/collections/collection-model.md` (COL-006).
#[test]
fn col_006_set_default_environment_rejects_unknown_id() {
    // Arrange
    let mut collection = Collection::new("Env Guard").expect("valid collection");
    let dev = Environment::new("Dev").expect("valid env");
    let dev_id = dev.id();
    collection.add_environment(dev);
    let unknown_id = EnvironmentId::new();

    // Act
    let set_valid = collection.set_default_environment(Some(dev_id));
    let set_unknown = collection.set_default_environment(Some(unknown_id));
    let current_after_err = collection.default_environment_id();
    let clear_res = collection.set_default_environment(None);

    // Assert
    assert!(set_valid.is_ok());
    assert_eq!(
        set_unknown.unwrap_err(),
        DomainError::EnvironmentNotFound(unknown_id)
    );
    assert_eq!(current_after_err, Some(dev_id));
    assert!(clear_res.is_ok());
    assert_eq!(collection.default_environment_id(), None);
}
