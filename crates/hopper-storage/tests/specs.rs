//! Black-box integration tests validating `specs/storage/*.md`.

mod local_collection_store {
    use hopper_core::{ApiRequest, HttpMethod};
    use tempfile::tempdir;

    use hopper_core::{
        COLLECTION_SCHEMA_VERSION, Collection, CollectionId, CollectionStore, StoreError,
    };
    use hopper_storage::LocalCollectionStore;

    /// Validates `specs/storage/local-collection-store.md` (STO-001).
    #[tokio::test]
    async fn sto_001_save_writes_pretty_json_and_loads_identically() {
        // Arrange
        let dir = tempdir().expect("create temp dir");
        let store = LocalCollectionStore::new(dir.path());
        let mut collection = Collection::new("Auth API").expect("valid collection");
        collection.add_request(
            ApiRequest::new("Login", HttpMethod::Post, "https://auth.example.com/login")
                .expect("valid request"),
        );

        // Act
        store.save(&collection).await.expect("save collection");
        let file_path = dir.path().join(format!("{}.json", collection.id()));
        let raw_json = std::fs::read_to_string(&file_path).expect("read saved file");
        let loaded = store.load(collection.id()).await.expect("load collection");

        // Assert
        assert!(file_path.exists());
        assert!(raw_json.contains("\n  \"schema_version\": 1,"));
        assert_eq!(loaded, collection);
    }

    /// Validates `specs/storage/local-collection-store.md` (STO-002).
    #[tokio::test]
    async fn sto_002_list_returns_sorted_collections_and_ignores_non_collection_files() {
        // Arrange
        let dir = tempdir().expect("create temp dir");
        let store = LocalCollectionStore::new(dir.path());
        let beta = Collection::new("Beta").expect("valid collection");
        let alpha = Collection::new("Alpha").expect("valid collection");
        store.save(&beta).await.expect("save beta");
        store.save(&alpha).await.expect("save alpha");
        std::fs::write(dir.path().join("notes.txt"), "ignore me").expect("write unrelated file");

        // Act
        let listed = store.list().await.expect("list collections");

        // Assert
        assert_eq!(listed, vec![alpha, beta]);
    }

    /// Validates `specs/storage/local-collection-store.md` (STO-003).
    #[tokio::test]
    async fn sto_003_delete_removes_file_and_subsequent_access_returns_not_found() {
        // Arrange
        let dir = tempdir().expect("create temp dir");
        let store = LocalCollectionStore::new(dir.path());
        let collection = Collection::new("Disposable").expect("valid collection");
        store.save(&collection).await.expect("save collection");

        // Act
        store
            .delete(collection.id())
            .await
            .expect("delete collection");
        let load_err = store.load(collection.id()).await.unwrap_err();
        let delete_err = store.delete(collection.id()).await.unwrap_err();
        let restarted_store = LocalCollectionStore::new(dir.path());
        let remaining = restarted_store.list().await.expect("list after restart");

        // Assert
        assert!(
            !dir.path()
                .join(format!("{}.json", collection.id()))
                .exists()
        );
        assert_eq!(
            load_err,
            StoreError::NotFound {
                id: collection.id()
            }
        );
        assert_eq!(
            delete_err,
            StoreError::NotFound {
                id: collection.id()
            }
        );
        assert!(remaining.is_empty());
    }

    /// Validates `specs/storage/local-collection-store.md` (STO-004).
    #[tokio::test]
    async fn sto_004_update_replaces_atomically_without_temp_leftovers() {
        // Arrange
        let dir = tempdir().expect("create temp dir");
        let store = LocalCollectionStore::new(dir.path());
        let mut collection = Collection::new("Initial Name").expect("valid collection");
        store.save(&collection).await.expect("initial save");

        // Act
        collection
            .rename("Updated Name")
            .expect("rename collection");
        store.save(&collection).await.expect("update save");
        let loaded = store.load(collection.id()).await.expect("reload updated");
        let file_names: Vec<String> = std::fs::read_dir(dir.path())
            .expect("read dir")
            .map(|entry| {
                entry
                    .expect("dir entry")
                    .file_name()
                    .to_string_lossy()
                    .into_owned()
            })
            .collect();

        // Assert
        assert_eq!(loaded.name(), "Updated Name");
        assert_eq!(file_names, vec![format!("{}.json", collection.id())]);
    }

    /// Validates `specs/storage/local-collection-store.md` (STO-005).
    #[tokio::test]
    async fn sto_005_malformed_or_unsupported_schema_returns_structured_error() {
        // Arrange
        let dir = tempdir().expect("create temp dir");
        let store = LocalCollectionStore::new(dir.path());
        let bad_json_id = CollectionId::new();
        let bad_version_id = CollectionId::new();

        std::fs::write(dir.path().join(format!("{bad_json_id}.json")), "{ not json")
            .expect("write malformed json");
        std::fs::write(
        dir.path().join(format!("{bad_version_id}.json")),
        r#"{"schema_version": 99, "id": "00000000-0000-0000-0000-000000000000", "name": "Future"}"#,
    )
    .expect("write unsupported schema version");

        // Act
        let json_err = store.load(bad_json_id).await.unwrap_err();
        let version_err = store.load(bad_version_id).await.unwrap_err();

        // Assert
        assert!(matches!(json_err, StoreError::Serialization(_)));
        assert_eq!(
            version_err,
            StoreError::UnsupportedSchemaVersion {
                expected: COLLECTION_SCHEMA_VERSION,
                found: 99,
            }
        );
    }

    /// Validates `specs/storage/local-collection-store.md` (STO-006).
    #[tokio::test]
    async fn sto_006_id_mismatch_errors_and_non_canonical_names_are_ignored() {
        // Arrange
        let dir = tempdir().expect("create temp dir");
        let store = LocalCollectionStore::new(dir.path());

        let valid = Collection::new("Valid").expect("valid collection");
        store.save(&valid).await.expect("save valid collection");

        // Write a non-canonical uppercase filename that should be ignored by list().
        let uppercase_col = Collection::new("Uppercase Copy").expect("valid collection");
        let upper_name = format!("{}.JSON", uppercase_col.id().to_string().to_uppercase());
        std::fs::write(
            dir.path().join(upper_name),
            serde_json::to_vec_pretty(&uppercase_col).expect("serialize uppercase"),
        )
        .expect("write uppercase file");

        // Copy valid collection under a different UUID filename to trigger IdMismatch.
        let wrong_id = CollectionId::new();
        let mismatch_dir = tempdir().expect("create mismatch temp dir");
        let mismatch_store = LocalCollectionStore::new(mismatch_dir.path());
        std::fs::write(
            mismatch_dir.path().join(format!("{wrong_id}.json")),
            serde_json::to_vec_pretty(&valid).expect("serialize mismatched"),
        )
        .expect("write mismatched file");

        // Act
        let listed = store.list().await.expect("list canonical collections");
        let mismatch_err = mismatch_store.load(wrong_id).await.unwrap_err();

        // Assert
        assert_eq!(listed, vec![valid.clone()]);
        assert_eq!(
            mismatch_err,
            StoreError::IdMismatch {
                expected: wrong_id,
                found: valid.id(),
            }
        );

        // Resilient scan loads valid collections alongside per-file errors instead of failing all.
        let bad_id = CollectionId::new();
        std::fs::write(dir.path().join(format!("{bad_id}.json")), "{corrupted json")
            .expect("write corrupt collection");
        let (resilient_cols, resilient_errs) =
            store.list_resilient().await.expect("resilient list");
        assert_eq!(resilient_cols, vec![valid]);
        assert_eq!(resilient_errs.len(), 1);
        assert!(matches!(
            resilient_errs[0].error,
            StoreError::Serialization(_)
        ));
    }
}

mod vault_header_store {
    use hopper_core::{Collection, CollectionStore, KdfParams};
    use tempfile::tempdir;

    use hopper_storage::{LocalCollectionStore, LocalVaultHeaderStore};

    use hopper_core::{StoreError, VAULT_FORMAT_VERSION, VaultHeader, VaultHeaderStore};

    fn sample_header() -> VaultHeader {
        VaultHeader {
            version: VAULT_FORMAT_VERSION,
            kdf: "argon2id".to_owned(),
            kdf_params: KdfParams::default_argon2id(),
            salt: "c2FtcGxlLXNhbHQ=".to_owned(),
            check_nonce: "c2FtcGxlLW5vbmNl".to_owned(),
            check_ciphertext: "c2FtcGxlLWNoZWNr".to_owned(),
        }
    }

    /// Validates `specs/storage/vault-header-store.md` (VLT-001).
    #[tokio::test]
    async fn vlt_001_save_writes_pretty_json_atomically_and_coexists_with_collections() {
        // Arrange
        let dir = tempdir().expect("create temp dir");
        let collection_store = LocalCollectionStore::new(dir.path());
        let vault_store = LocalVaultHeaderStore::new(dir.path());
        let collection = Collection::new("Users API").expect("valid collection");
        collection_store
            .save(&collection)
            .await
            .expect("save collection");
        let header = sample_header();

        // Act
        vault_store
            .save_header(&header)
            .await
            .expect("save vault header");
        let raw_json = std::fs::read_to_string(vault_store.header_path()).expect("read vault.json");
        let restarted_store = LocalVaultHeaderStore::new(dir.path());
        let loaded = restarted_store
            .load_header()
            .await
            .expect("load vault header");
        let collections = collection_store.list().await.expect("list collections");
        let file_count = std::fs::read_dir(dir.path()).expect("read dir").count();

        // Assert
        assert!(raw_json.contains("\n  \"version\": 1,"));
        assert_eq!(loaded, Some(header));
        assert_eq!(collections, vec![collection]);
        assert_eq!(file_count, 2);
    }

    /// Validates `specs/storage/vault-header-store.md` (VLT-002).
    #[tokio::test]
    async fn vlt_002_missing_header_returns_none_and_delete_removes_file() {
        // Arrange
        let dir = tempdir().expect("create temp dir");
        let store = LocalVaultHeaderStore::new(dir.path());
        let header = sample_header();

        // Act
        let initial = store.load_header().await.expect("load missing header");
        store.save_header(&header).await.expect("save header");
        store.delete_header().await.expect("delete header");
        store
            .delete_header()
            .await
            .expect("idempotent second delete");
        let after_delete = store.load_header().await.expect("load after delete");

        // Assert
        assert_eq!(initial, None);
        assert!(!store.header_path().exists());
        assert_eq!(after_delete, None);
    }

    /// Validates `specs/storage/vault-header-store.md` (VLT-003).
    #[tokio::test]
    async fn vlt_003_malformed_or_unsupported_version_returns_structured_error() {
        // Arrange
        let dir = tempdir().expect("create temp dir");
        let store = LocalVaultHeaderStore::new(dir.path());

        std::fs::write(store.header_path(), "{ bad json").expect("write malformed vault.json");
        let malformed_err = store.load_header().await.unwrap_err();

        std::fs::write(
        store.header_path(),
        r#"{"version": 99, "kdf": "argon2id", "salt": "", "check_nonce": "", "check_ciphertext": ""}"#,
    )
    .expect("write unsupported version");
        let version_err = store.load_header().await.unwrap_err();

        // Assert
        assert!(matches!(malformed_err, StoreError::Serialization(_)));
        assert_eq!(
            version_err,
            StoreError::UnsupportedSchemaVersion {
                expected: VAULT_FORMAT_VERSION,
                found: 99,
            }
        );
    }
}
