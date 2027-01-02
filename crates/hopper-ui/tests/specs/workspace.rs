//! Black-box integration tests validating `specs/ui/workspace-ui.md`.

use hopper_core::{
    ApiRequest, Collection, Folder, HttpMethod, KeyValueEntry, SecretText, ValidationIssue,
    VaultError,
};
use tempfile::tempdir;

use hopper_ui::state::*;

/// Validates `specs/ui/workspace-ui.md` (UI-001).
#[tokio::test]
async fn ui_001_no_vault_allows_non_secrets_and_requires_init_for_secrets() {
    // Arrange
    let dir = tempdir().expect("create temp dir");
    let mut controller = WorkspaceController::new();

    // Act
    let status = controller
        .open_workspace(dir.path().to_path_buf())
        .await
        .expect("open empty workspace");
    let col_id = controller
        .create_collection("Public APIs")
        .await
        .expect("create collection without vault");
    set_env_var(
        &mut controller,
        EnvScope::CollectionBase(col_id),
        "base_url",
        Some("https://api.example.com".to_owned()),
        false,
    )
    .await
    .expect("set plain variable without vault");
    let secret_err = set_env_var(
        &mut controller,
        EnvScope::CollectionBase(col_id),
        "api_key",
        Some("top-secret".to_owned()),
        true,
    )
    .await
    .expect_err("secret write must require lazy vault initialization");

    // Assert
    assert_eq!(status, VaultStatus::NoVault);
    assert_eq!(controller.vault_status(), VaultStatus::NoVault);
    assert!(matches!(secret_err, UiError::VaultNotInitialized));
}

/// Validates `specs/ui/workspace-ui.md` (UI-002).
#[tokio::test]
async fn ui_002_existing_vault_starts_locked_and_unlocks_with_valid_key() {
    // Arrange
    let dir = tempdir().expect("create temp dir");
    {
        let mut setup = WorkspaceController::new();
        setup
            .open_workspace(dir.path().to_path_buf())
            .await
            .expect("open setup workspace");
        setup
            .initialize_vault("correct-master-key")
            .await
            .expect("init vault");
        setup
            .create_collection("Existing")
            .await
            .expect("create initial collection");
    }

    let mut controller = WorkspaceController::new();

    // Act
    let initial_status = controller
        .open_workspace(dir.path().to_path_buf())
        .await
        .expect("open workspace with vault.json");
    let locked_create_err = controller
        .create_collection("Blocked")
        .await
        .expect_err("mutations must fail while locked");
    let wrong_key_err = controller
        .unlock_vault("wrong-master-key")
        .await
        .expect_err("wrong key must fail");
    let status_after_wrong = controller.vault_status();
    controller
        .unlock_vault("correct-master-key")
        .await
        .expect("valid key unlocks vault");
    let unlocked_create = controller.create_collection("Allowed After Unlock").await;

    // Assert
    assert_eq!(initial_status, VaultStatus::LockedReadOnly);
    assert!(matches!(
        locked_create_err,
        UiError::WorkspaceLockedReadOnly
    ));
    assert!(matches!(
        wrong_key_err,
        UiError::Vault(VaultError::InvalidMasterKey)
    ));
    assert_eq!(status_after_wrong, VaultStatus::LockedReadOnly);
    assert_eq!(controller.vault_status(), VaultStatus::Unlocked);
    assert!(unlocked_create.is_ok());
}

/// Validates `specs/ui/workspace-ui.md` (UI-003).
#[tokio::test]
async fn ui_003_lock_and_switch_workspace_clear_revealed_secrets() {
    // Arrange
    let dir_a = tempdir().expect("temp dir a");
    let dir_b = tempdir().expect("temp dir b");
    let mut controller = WorkspaceController::new();
    controller
        .open_workspace(dir_a.path().to_path_buf())
        .await
        .expect("open dir a");
    controller
        .initialize_vault("master-a")
        .await
        .expect("init vault a");
    let col_id = controller
        .create_collection("Auth")
        .await
        .expect("create collection");
    let scope = EnvScope::CollectionBase(col_id);
    set_env_var(
        &mut controller,
        scope,
        "token",
        Some("s3cr3t-value".to_owned()),
        true,
    )
    .await
    .expect("set secret var");
    let field_key = SecretFieldKey::EnvVar {
        scope,
        key: "token".to_owned(),
    };
    controller
        .reveal_secret(field_key.clone())
        .await
        .expect("reveal secret");
    assert_eq!(controller.revealed_secret(&field_key), Some("s3cr3t-value"));

    let req_id = controller
        .create_request(
            col_id,
            None,
            "Sensitive Call",
            HttpMethod::Get,
            "https://api.example.com/me",
        )
        .await
        .expect("create request");
    controller.set_execution_outcome(
        req_id,
        ExecutionOutcome::Error("cached sensitive error".to_owned()),
    );
    // Stage an unsaved NewSecret edit over the existing persisted secret `token`
    controller.select_item(SelectedItem::Collection(col_id));
    if let Some(draft) = controller.collection_draft_mut(col_id)
        && let Some(entry) = draft.base_environment.iter_mut().find(|e| e.key == "token")
    {
        entry.value = EnvValueDraft::NewSecret(SecretText::new("unsaved-override"));
    }

    // Act: lock vault -> clears revealed secrets AND cached responses, and restores persisted secret slot
    controller.lock_vault().await;
    let revealed_after_lock = controller.revealed_secret(&field_key).map(str::to_owned);
    let response_after_lock_is_none = controller.last_response(req_id).is_none();
    let status_after_lock = controller.vault_status();

    // Re-unlock, save collection draft (must NOT wipe persisted `token` to None!), reveal again, then switch workspace
    controller
        .unlock_vault("master-a")
        .await
        .expect("re-unlock");
    controller
        .save_collection_draft(col_id)
        .await
        .expect("save restored draft");
    controller
        .reveal_secret(field_key.clone())
        .await
        .expect("reveal restored secret");
    let restored_secret = controller.revealed_secret(&field_key).map(str::to_owned);
    controller
        .open_workspace(dir_b.path().to_path_buf())
        .await
        .expect("switch to dir b");

    // Assert
    assert_eq!(status_after_lock, VaultStatus::LockedReadOnly);
    assert_eq!(revealed_after_lock, None);
    assert!(response_after_lock_is_none);
    assert_eq!(restored_secret.as_deref(), Some("s3cr3t-value"));
    assert_eq!(controller.revealed_secret_count(), 0);
    assert_eq!(controller.revealed_secret(&field_key), None);
    assert_eq!(controller.vault_status(), VaultStatus::NoVault);
}

/// Validates `specs/ui/workspace-ui.md` (UI-004).
#[test]
fn ui_004_tree_search_matches_title_description_and_url() {
    // Arrange
    let mut col = Collection::new("Payments").expect("collection");
    let mut folder = Folder::new("Webhooks").expect("folder");
    let mut req_a = ApiRequest::new(
        "Create Charge",
        HttpMethod::Post,
        "https://api.stripe.local/v1/charges",
    )
    .expect("req a");
    req_a.set_description(Some("Processes card settlement".to_owned()));
    let req_b = ApiRequest::new(
        "Health Check",
        HttpMethod::Get,
        "https://status.example.com/ping",
    )
    .expect("req b");
    folder.add_request(req_a);
    col.add_folder(folder);
    col.add_request(req_b);
    let collections = vec![col];

    // Act
    let by_url = filter_collections(&collections, "stripe.local");
    let by_desc = filter_collections(&collections, "SETTLEMENT");
    let unmatched = filter_collections(&collections, "nonexistent-needle");
    let cleared = filter_collections(&collections, "");

    // Assert
    assert_eq!(by_url.len(), 1);
    assert_eq!(by_url[0].folders.len(), 1);
    assert_eq!(by_url[0].folders[0].requests.len(), 1);
    assert_eq!(by_url[0].folders[0].requests[0].name, "Create Charge");
    assert!(by_url[0].requests.is_empty());

    assert_eq!(by_desc.len(), 1);
    assert_eq!(by_desc[0].folders[0].requests[0].name, "Create Charge");

    assert!(unmatched.is_empty());

    assert_eq!(cleared.len(), 1);
    assert_eq!(cleared[0].folders.len(), 1);
    assert_eq!(cleared[0].requests.len(), 1);
}

/// Validates `specs/ui/workspace-ui.md` (UI-005).
#[tokio::test]
async fn ui_005_explicit_save_and_discard_manage_dirty_request_drafts() {
    // Arrange
    let dir = tempdir().expect("temp dir");
    let mut controller = WorkspaceController::new();
    controller
        .open_workspace(dir.path().to_path_buf())
        .await
        .expect("open workspace");
    let col_id = controller.create_collection("Core").await.expect("col");
    let req_id = controller
        .create_request(
            col_id,
            None,
            "Get Users",
            HttpMethod::Get,
            "https://api.example.com/v1/users",
        )
        .await
        .expect("req");
    let initial_rev = controller.find_collection(col_id).expect("col").revision();

    // Act: mutate draft without saving
    {
        let draft = controller.request_draft_mut(req_id).expect("draft");
        draft.url = "https://api.example.com/v2/users".to_owned();
        draft.headers.push(KeyValueEntry::new("X-Test", "1"));
    }
    let persisted_before_save = controller
        .find_collection(col_id)
        .and_then(|c| c.find_request(req_id))
        .expect("persisted req")
        .url()
        .to_owned();
    let dirty_before_discard = controller.dirty_count();

    // Discard reverts cleanly
    controller.discard_request_draft(col_id, req_id);
    let url_after_discard = controller.request_draft(req_id).expect("draft").url.clone();

    // Re-edit and explicitly save
    {
        let draft = controller.request_draft_mut(req_id).expect("draft");
        draft.url = "https://api.example.com/v3/users".to_owned();
    }
    controller
        .save_request_draft(req_id)
        .await
        .expect("explicit save");

    // Assert
    assert_eq!(persisted_before_save, "https://api.example.com/v1/users");
    assert_eq!(dirty_before_discard, 1);
    assert_eq!(url_after_discard, "https://api.example.com/v1/users");
    assert_eq!(controller.dirty_count(), 0);
    let saved_col = controller.find_collection(col_id).expect("saved col");
    assert!(saved_col.revision() > initial_rev);
    assert_eq!(
        saved_col.find_request(req_id).expect("saved req").url(),
        "https://api.example.com/v3/users"
    );

    // Dirty tab discarded via close_tab_discarding clears dirty state and closes tab
    let req_item = SelectedItem::Request {
        collection_id: col_id,
        request_id: req_id,
    };
    {
        let draft = controller.request_draft_mut(req_id).expect("draft");
        draft.url = "https://api.example.com/v4/unsaved".to_owned();
    }
    assert_eq!(controller.dirty_count(), 1);
    controller.close_tab_discarding(req_item);
    assert_eq!(controller.dirty_count(), 0);
    assert!(!controller.open_tabs().contains(&req_item));
}

/// Validates `specs/ui/workspace-ui.md` (UI-006).
#[tokio::test]
async fn ui_006_secret_writes_encrypt_at_rest_and_mask_by_default() {
    // Arrange
    let dir = tempdir().expect("temp dir");
    let mut controller = WorkspaceController::new();
    controller
        .open_workspace(dir.path().to_path_buf())
        .await
        .expect("open workspace");
    controller
        .initialize_vault("strong-master-key")
        .await
        .expect("init vault");
    let col_id = controller.create_collection("Vaulted").await.expect("col");
    let req_id = controller
        .create_request(
            col_id,
            None,
            "Secret Endpoint",
            HttpMethod::Get,
            "https://api.example.com/private",
        )
        .await
        .expect("req");

    // Act
    let scope = EnvScope::CollectionBase(col_id);
    set_env_var(
        &mut controller,
        scope,
        "api_secret",
        Some("env-secret-plaintext".to_owned()),
        true,
    )
    .await
    .expect("save secret env var");
    {
        let draft = controller.request_draft_mut(req_id).expect("draft");
        draft.auth = AuthDraft::Bearer {
            token: AuthValueDraft::NewSecret(SecretText::new("bearer-secret-plaintext")),
        };
    }
    controller
        .save_request_draft(req_id)
        .await
        .expect("save request with secret auth");

    let disk_json = std::fs::read_to_string(dir.path().join(format!("{col_id}.json")))
        .expect("read collection json");
    let env_field = SecretFieldKey::EnvVar {
        scope,
        key: "api_secret".to_owned(),
    };
    let auth_field = SecretFieldKey::RequestAuth(col_id, req_id);

    // Assert masked by default and encrypted on disk
    assert!(!disk_json.contains("env-secret-plaintext"));
    assert!(!disk_json.contains("bearer-secret-plaintext"));
    assert_eq!(controller.revealed_secret(&env_field), None);
    assert_eq!(controller.revealed_secret(&auth_field), None);

    // Explicit unmask decrypts cleanly while unlocked
    controller
        .reveal_secret(env_field.clone())
        .await
        .expect("reveal env secret");
    controller
        .reveal_secret(auth_field.clone())
        .await
        .expect("reveal auth secret");
    assert_eq!(
        controller.revealed_secret(&env_field),
        Some("env-secret-plaintext")
    );
    assert_eq!(
        controller.revealed_secret(&auth_field),
        Some("bearer-secret-plaintext")
    );
}

/// Validates `specs/ui/workspace-ui.md` (UI-007).
#[tokio::test]
async fn ui_007_active_named_environment_drives_validation_and_execution() {
    // Arrange
    let dir = tempdir().expect("temp dir");
    let mut controller = WorkspaceController::new();
    controller
        .open_workspace(dir.path().to_path_buf())
        .await
        .expect("open workspace");
    let col_id = controller.create_collection("Services").await.expect("col");
    let dev_env = controller
        .create_named_environment(col_id, "Dev")
        .await
        .expect("create Dev env");
    set_env_var(
        &mut controller,
        EnvScope::NamedEnvironment {
            collection_id: col_id,
            environment_id: dev_env,
        },
        "base_url",
        Some("https://dev.example.com".to_owned()),
        false,
    )
    .await
    .expect("set Dev base_url");
    let req_id = controller
        .create_request(
            col_id,
            None,
            "Health",
            HttpMethod::Get,
            "{{base_url}}/health",
        )
        .await
        .expect("create request");

    // Act
    controller.set_active_environment(col_id, None);
    let issues_without_env = controller
        .validate_request(col_id, req_id)
        .await
        .expect("validate without env");

    controller.set_active_environment(col_id, Some(dev_env));
    let issues_with_dev = controller
        .validate_request(col_id, req_id)
        .await
        .expect("validate with Dev");
    let prepared = controller
        .prepare_request(col_id, req_id)
        .await
        .expect("prepare with Dev");

    // Assert
    assert!(issues_without_env.iter().any(|issue| matches!(
        issue,
        ValidationIssue::MissingVariable { key, .. } if key == "base_url"
    )));
    assert!(issues_with_dev.is_empty());
    assert_eq!(prepared.url(), "https://dev.example.com/health");
}

/// Validates `specs/ui/workspace-ui.md` (UI-008).
#[tokio::test]
async fn ui_008_computed_dirty_prunes_deleted_subtrees_and_atomic_secret_save() {
    // Arrange
    let dir = tempdir().expect("temp dir");
    let mut controller = WorkspaceController::new();
    controller
        .open_workspace(dir.path().to_path_buf())
        .await
        .expect("open workspace");
    controller
        .initialize_vault("atomic-key")
        .await
        .expect("init vault");
    let col_id = controller.create_collection("Core").await.expect("col");
    let folder_id = controller
        .create_folder(col_id, None, "Payments")
        .await
        .expect("folder");
    let req_id = controller
        .create_request(
            col_id,
            Some(folder_id),
            "Charge",
            HttpMethod::Post,
            "https://api.example.com/charge",
        )
        .await
        .expect("req");

    // Act 1: edit and revert manually -> computed dirty clears immediately
    controller.request_draft_mut(req_id).expect("draft").url =
        "https://api.example.com/other".to_owned();
    let dirty_after_edit = controller.dirty_count();
    controller.request_draft_mut(req_id).expect("draft").url =
        "https://api.example.com/charge".to_owned();
    let dirty_after_revert = controller.dirty_count();

    // Act 2: save request with NewSecret auth -> single atomic revision bump
    let rev_before_save = controller.find_collection(col_id).expect("col").revision();
    controller.request_draft_mut(req_id).expect("draft").auth = AuthDraft::Bearer {
        token: AuthValueDraft::NewSecret(SecretText::new("single-bump-secret")),
    };
    controller
        .save_request_draft(req_id)
        .await
        .expect("atomic save with secret auth");
    let rev_after_save = controller.find_collection(col_id).expect("col").revision();

    // Act 3: dirty nested request, then delete parent folder -> orphaned draft is pruned
    controller.request_draft_mut(req_id).expect("draft").url =
        "https://api.example.com/dirty-nested".to_owned();
    assert_eq!(controller.dirty_count(), 1);
    controller
        .delete_folder(col_id, folder_id)
        .await
        .expect("delete parent folder");

    // Assert
    assert_eq!(dirty_after_edit, 1);
    assert_eq!(dirty_after_revert, 0);
    assert_eq!(rev_after_save, rev_before_save + 1);
    assert_eq!(controller.dirty_count(), 0);
    assert!(controller.request_draft(req_id).is_none());
}

/// Validates `specs/ui/workspace-ui.md` (UI-009).
#[tokio::test]
async fn ui_009_parent_secret_auth_draft_cascades_and_blank_name_preserves_runtime_edits() {
    // Arrange
    let dir = tempdir().expect("temp dir");
    let mut controller = WorkspaceController::new();
    controller
        .open_workspace(dir.path().to_path_buf())
        .await
        .expect("open workspace");
    controller
        .initialize_vault("cascade-key")
        .await
        .expect("init vault");
    let col_id = controller
        .create_collection("Inherited")
        .await
        .expect("col");
    let folder_id = controller
        .create_folder(col_id, None, "Admin")
        .await
        .expect("folder");
    let req_id = controller
        .create_request(
            col_id,
            Some(folder_id),
            "List Keys",
            HttpMethod::Get,
            "https://api.example.com/old",
        )
        .await
        .expect("req");

    // Act: configure unsaved NewSecret auth on parent folder AND blank child name + new URL
    controller.select_item(SelectedItem::Folder {
        collection_id: col_id,
        folder_id,
    });
    controller
        .folder_draft_mut(folder_id)
        .expect("folder draft")
        .auth = AuthDraft::Bearer {
        token: AuthValueDraft::NewSecret(SecretText::new("unsaved-folder-bearer")),
    };

    controller.select_item(SelectedItem::Request {
        collection_id: col_id,
        request_id: req_id,
    });
    {
        let draft = controller.request_draft_mut(req_id).expect("req draft");
        draft.name.clear();
        draft.url = "https://api.example.com/live-draft".to_owned();
    }

    let prepared = controller
        .prepare_request(col_id, req_id)
        .await
        .expect("prepare with unsaved parent auth & blank name");

    // Assert
    assert_eq!(prepared.url(), "https://api.example.com/live-draft");
    let auth_header = prepared
        .headers()
        .iter()
        .find(|h| h.name().eq_ignore_ascii_case("authorization"))
        .expect("cascaded Authorization header present");
    assert_eq!(auth_header.value(), "Bearer unsaved-folder-bearer");
    assert!(auth_header.is_sensitive());
}

/// Validates `specs/ui/workspace-ui.md` (UI-011).
#[tokio::test]
async fn ui_011_url_preview_and_attempt_summary_redact_secrets_and_warn_duplicate_scheme() {
    // Arrange
    let dir = tempdir().expect("temp dir");
    let mut controller = WorkspaceController::new();
    controller
        .open_workspace(dir.path().to_path_buf())
        .await
        .expect("open workspace");
    controller
        .initialize_vault("preview-master-key")
        .await
        .expect("init vault");

    let col_id = controller
        .create_collection("Custom services")
        .await
        .expect("col");
    set_env_var(
        &mut controller,
        EnvScope::CollectionBase(col_id),
        "base_url",
        Some("https://siemens-{{service}}{{?env}}.example.com".to_owned()),
        false,
    )
    .await
    .expect("set base_url");
    set_env_var(
        &mut controller,
        EnvScope::CollectionBase(col_id),
        "token",
        Some("super-secret-token".to_owned()),
        true,
    )
    .await
    .expect("set secret token");
    let qa_env = controller
        .create_named_environment(col_id, "QA")
        .await
        .expect("create QA env");
    set_env_var(
        &mut controller,
        EnvScope::NamedEnvironment {
            collection_id: col_id,
            environment_id: qa_env,
        },
        "env",
        Some("-qa".to_owned()),
        false,
    )
    .await
    .expect("set QA env suffix");

    let folder_id = controller
        .create_folder(col_id, None, "Kafka")
        .await
        .expect("folder");
    set_env_var(
        &mut controller,
        EnvScope::FolderOverride {
            collection_id: col_id,
            folder_id,
        },
        "service",
        Some("acekafka".to_owned()),
        false,
    )
    .await
    .expect("set service override");

    let req_id = controller
        .create_request(
            col_id,
            Some(folder_id),
            "Health",
            HttpMethod::Get,
            "{{base_url}}/health?t={{token}}",
        )
        .await
        .expect("req");
    controller.set_active_environment(col_id, Some(qa_env));

    // Act 1: preview valid cascading URL with secret variable
    let good_preview = controller
        .preview_request_url(col_id, req_id)
        .expect("good preview");

    // Act 2: build RequestAttemptSummary for failure/debug trace with secret header name/value, query, and path
    {
        let draft = controller.request_draft_mut(req_id).expect("draft");
        draft.auth = AuthDraft::Bearer {
            token: AuthValueDraft::NewSecret(SecretText::new("bearer-top-secret")),
        };
        draft
            .headers
            .push(KeyValueEntry::new("X-{{token}}-Key", "plain-val"));
    }
    let prepared = controller
        .prepare_request(col_id, req_id)
        .await
        .expect("prepare");
    let attempt = RequestAttemptSummary::from_prepared(&prepared);
    assert!(
        attempt
            .headers
            .iter()
            .all(|(k, v)| !k.contains("super-secret-token") && !v.contains("super-secret-token"))
    );
    assert!(
        attempt
            .headers
            .iter()
            .any(|(k, v)| k == "[REDACTED]" && v == "[REDACTED]")
    );

    controller.request_draft_mut(req_id).expect("draft").url =
        "{{base_url}}/services/{{token}}".to_owned();
    let path_prepared = controller
        .prepare_request(col_id, req_id)
        .await
        .expect("prepare path secret");
    let path_attempt = RequestAttemptSummary::from_prepared(&path_prepared);

    // Act 3: preview duplicated scheme URL (`https://{{base_url}}/health`)
    controller.request_draft_mut(req_id).expect("draft").url =
        "https://{{base_url}}/health".to_owned();
    let dup_preview = controller
        .preview_request_url(col_id, req_id)
        .expect("dup preview");

    // Assert
    assert_eq!(
        good_preview,
        UrlPreview::Resolved {
            url: "https://siemens-acekafka-qa.example.com/health?t=[SECRET]".to_owned(),
            warning: None,
        }
    );

    assert!(!attempt.sanitized_url.contains("super-secret-token"));
    assert_eq!(
        attempt.sanitized_url,
        "https://siemens-acekafka-qa.example.com/health?t=[REDACTED]"
    );
    assert!(!path_attempt.sanitized_url.contains("super-secret-token"));
    assert_eq!(
        path_attempt.sanitized_url,
        "https://siemens-acekafka-qa.example.com/services/[REDACTED]"
    );
    let auth_hdr = attempt
        .headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("authorization"))
        .expect("authorization header in attempt summary");
    assert_eq!(auth_hdr.1, "[REDACTED]");

    match dup_preview {
        UrlPreview::Resolved { url, warning } => {
            assert_eq!(
                url,
                "https://https://siemens-acekafka-qa.example.com/health"
            );
            assert!(
                warning
                    .as_deref()
                    .is_some_and(|w| w.contains("duplicate scheme"))
            );
        }
        other => panic!("expected duplicate scheme warning, got {other:?}"),
    }
}

/// Validates `specs/ui/workspace-ui.md` (UI-012).
#[tokio::test]
async fn ui_012_inline_env_drafts_track_dirty_preview_live_and_save_atomically() {
    // Arrange
    let dir = tempdir().expect("temp dir");
    let mut controller = WorkspaceController::new();
    controller
        .open_workspace(dir.path().to_path_buf())
        .await
        .expect("open workspace");
    let col_id = controller
        .create_collection("Inline Envs")
        .await
        .expect("col");
    let qa_env = controller
        .create_named_environment(col_id, "QA")
        .await
        .expect("QA env");
    let folder_id = controller
        .create_folder(col_id, None, "Orders")
        .await
        .expect("folder");
    let req_id = controller
        .create_request(
            col_id,
            Some(folder_id),
            "Status",
            HttpMethod::Get,
            "{{base_url}}/status?k={{api_key}}",
        )
        .await
        .expect("req");
    controller.set_active_environment(col_id, Some(qa_env));

    // Act 1: edit collection base & named env inline + folder override inline (without saving)
    controller.select_item(SelectedItem::Collection(col_id));
    {
        let col_draft = controller.collection_draft_mut(col_id).expect("col draft");
        col_draft.base_environment.push(EnvEntryDraft::new_plain(
            "base_url",
            "https://{{svc}}{{?env}}.example.com",
        ));
        col_draft.base_environment.push(EnvEntryDraft {
            key: "api_key".to_owned(),
            persisted_key: None,
            value: EnvValueDraft::NewSecret(SecretText::new("inline-secret-key")),
            enabled: true,
        });
        col_draft
            .environments
            .iter_mut()
            .find(|e| e.id == qa_env)
            .expect("qa draft")
            .entries
            .push(EnvEntryDraft::new_plain("env", "-qa"));
    }
    controller.select_item(SelectedItem::Folder {
        collection_id: col_id,
        folder_id,
    });
    controller
        .folder_draft_mut(folder_id)
        .expect("folder draft")
        .environment_overrides
        .push(EnvEntryDraft::new_plain("svc", "orders"));

    // Live URL preview reflects unsaved inline edits and masks the unsaved secret
    let live_preview = controller
        .preview_request_url(col_id, req_id)
        .expect("live preview");
    let dirty_before_save = controller.dirty_count();

    // Act 2: saving collection draft with NewSecret in NoVault triggers VaultNotInitialized
    let no_vault_err = controller
        .save_collection_draft(col_id)
        .await
        .expect_err("secret env save must require vault init");

    // Act 3: initialize vault and save collection + folder atomically
    controller
        .initialize_vault("inline-master")
        .await
        .expect("init vault");
    let rev_before = controller.find_collection(col_id).expect("col").revision();
    controller
        .save_collection_draft(col_id)
        .await
        .expect("save collection draft");
    let rev_after_col = controller.find_collection(col_id).expect("col").revision();
    controller
        .save_folder_draft(folder_id)
        .await
        .expect("save folder draft");

    let disk_json = std::fs::read_to_string(dir.path().join(format!("{col_id}.json")))
        .expect("read collection json");

    // Assert
    assert_eq!(dirty_before_save, 2);
    assert_eq!(
        live_preview,
        UrlPreview::Resolved {
            url: "https://orders-qa.example.com/status?k=[SECRET]".to_owned(),
            warning: None,
        }
    );
    assert!(matches!(no_vault_err, UiError::VaultNotInitialized));
    assert_eq!(rev_after_col, rev_before + 1);
    assert_eq!(controller.dirty_count(), 0);
    assert!(!disk_json.contains("inline-secret-key"));
    assert!(disk_json.contains("orders"));
}

/// Validates `specs/ui/workspace-ui.md` (UI-014).
#[tokio::test]
async fn ui_014_query_params_preview_and_saved_active_environment_fallback() {
    // Arrange
    let dir = tempdir().expect("temp dir");
    let mut controller = WorkspaceController::new();
    controller
        .open_workspace(dir.path().to_path_buf())
        .await
        .expect("open workspace");
    let col_id = controller.create_collection("Prefs").await.expect("col");
    let qa_env = controller
        .create_named_environment(col_id, "QA")
        .await
        .expect("QA env");
    let dev_env = controller
        .create_named_environment(col_id, "Dev")
        .await
        .expect("Dev env");
    controller
        .set_default_environment(col_id, Some(qa_env))
        .await
        .expect("set QA default");
    set_env_var(
        &mut controller,
        EnvScope::NamedEnvironment {
            collection_id: col_id,
            environment_id: dev_env,
        },
        "tag",
        Some("v2".to_owned()),
        false,
    )
    .await
    .expect("set tag");
    let req_id = controller
        .create_request(
            col_id,
            None,
            "Search",
            HttpMethod::Get,
            "https://api.example.com/items",
        )
        .await
        .expect("req");

    {
        let draft = controller.request_draft_mut(req_id).expect("draft");
        draft
            .query_params
            .push(KeyValueEntry::new("tag", "{{tag}}"));
        let mut disabled = KeyValueEntry::new("ignored", "yes");
        disabled.enabled = false;
        draft.query_params.push(disabled);
    }

    // Act 1: apply saved preference pointing to existing Dev environment -> preview includes ?tag=v2
    let mut saved_valid = std::collections::HashMap::new();
    saved_valid.insert(col_id, Some(dev_env));
    controller.apply_saved_active_environments(&saved_valid);
    let restored_dev = controller.active_environment(col_id);
    let preview = controller
        .preview_request_url(col_id, req_id)
        .expect("preview with query params");

    // Act 2: apply saved preference pointing to a deleted environment -> falls back to default (QA)
    let deleted_env_id = hopper_core::EnvironmentId::new();
    let mut saved_stale = std::collections::HashMap::new();
    saved_stale.insert(col_id, Some(deleted_env_id));
    controller.apply_saved_active_environments(&saved_stale);
    let fallback_env = controller.active_environment(col_id);

    // Assert
    assert_eq!(restored_dev, Some(dev_env));
    assert_eq!(
        preview,
        UrlPreview::Resolved {
            url: "https://api.example.com/items?tag=v2".to_owned(),
            warning: None,
        }
    );
    assert_eq!(fallback_env, Some(qa_env));
}

/// Validates `specs/ui/workspace-ui.md` (UI-015).
#[tokio::test]
async fn ui_015_missing_or_corrupted_vault_warns_and_resets_unreadable_secrets() {
    // Arrange: create workspace with encrypted env secret + encrypted auth secret
    let dir = tempdir().expect("temp dir");
    let (col_id, req_id) = {
        let mut setup = WorkspaceController::new();
        setup
            .open_workspace(dir.path().to_path_buf())
            .await
            .expect("open setup");
        setup
            .initialize_vault("original-master-key")
            .await
            .expect("init vault");
        let col_id = setup.create_collection("Secured").await.expect("col");
        set_env_var(
            &mut setup,
            EnvScope::CollectionBase(col_id),
            "api_key",
            Some("real-secret-value".to_owned()),
            true,
        )
        .await
        .expect("set secret env");
        let req_id = setup
            .create_request(
                col_id,
                None,
                "Call API",
                HttpMethod::Get,
                "https://api.example.com/data?k={{api_key}}",
            )
            .await
            .expect("req");
        setup.request_draft_mut(req_id).expect("draft").auth = AuthDraft::Bearer {
            token: AuthValueDraft::NewSecret(SecretText::new("bearer-secret-val")),
        };
        setup
            .save_request_draft(req_id)
            .await
            .expect("save secret auth");
        (col_id, req_id)
    };

    // Act 1: delete vault.json -> opens in NoVault with orphaned secret warning & blocks init_vault
    let vault_path = dir.path().join("vault.json");
    std::fs::remove_file(&vault_path).expect("delete vault.json");
    let mut controller = WorkspaceController::new();
    let status_missing = controller
        .open_workspace(dir.path().to_path_buf())
        .await
        .expect("open workspace with missing vault.json");
    let warning_missing = controller.vault_warning();
    let orphaned_count = controller.count_stored_secrets();
    let blocked_init = controller
        .initialize_vault("new-master-key")
        .await
        .expect_err("init_vault must be blocked while orphaned secrets exist");
    let prepare_missing_vault = controller.prepare_request(col_id, req_id).await;

    // Act 2: corrupt vault.json -> opens in CorruptedVault (read-only) with warning
    std::fs::write(&vault_path, "{broken json!!!").expect("write corrupt vault.json");
    let status_corrupt = controller
        .open_workspace(dir.path().to_path_buf())
        .await
        .expect("open workspace with corrupt vault.json");
    let warning_corrupt = controller.vault_warning();
    let blocked_write = controller.create_collection("Blocked").await;
    let prepare_corrupt_vault = controller.prepare_request(col_id, req_id).await;

    // Seed a cached response so we verify vault reset wipes cached responses too.
    controller.set_execution_outcome(
        req_id,
        ExecutionOutcome::Error("cached before reset".to_owned()),
    );
    assert!(controller.last_response(req_id).is_some());

    // Act 3: reset vault & clear unreadable secrets -> preserves secret slots & triggers validation issues
    let summary = controller
        .reset_vault_and_clear_secrets()
        .await
        .expect("reset vault and clear secrets");
    assert!(controller.last_response(req_id).is_none());
    let issues = controller
        .validate_request(col_id, req_id)
        .await
        .expect("validate after reset");
    let reset_auth = controller
        .find_collection(col_id)
        .and_then(|c| c.find_request(req_id))
        .expect("req exists")
        .auth()
        .clone();

    // Assert
    assert_eq!(status_missing, VaultStatus::NoVault);
    assert_eq!(orphaned_count, 2);
    assert!(warning_missing.is_some());
    assert!(matches!(blocked_init, UiError::InvalidInput(_)));
    assert!(matches!(
        prepare_missing_vault,
        Err(UiError::VaultNotInitialized)
    ));

    assert_eq!(status_corrupt, VaultStatus::CorruptedVault);
    assert!(warning_corrupt.is_some());
    assert!(matches!(blocked_write, Err(UiError::VaultCorrupted(_))));
    assert!(matches!(
        prepare_corrupt_vault,
        Err(UiError::VaultCorrupted(_))
    ));

    assert_eq!(summary.collections_updated, 1);
    assert_eq!(summary.env_secrets_cleared, 1);
    assert_eq!(summary.auth_secrets_cleared, 1);
    assert_eq!(controller.vault_status(), VaultStatus::NoVault);
    assert_eq!(controller.count_stored_secrets(), 0);
    assert_eq!(controller.vault_warning(), None);
    assert!(!vault_path.exists());
    assert!(matches!(
        reset_auth,
        hopper_core::AuthConfig::Bearer {
            token: hopper_core::AuthValue::Secret(None)
        }
    ));
    // Key name `api_key` and Bearer secret slot were preserved as unset, so pre-flight validation flags both!
    assert!(issues.iter().any(|i| matches!(
        i,
        ValidationIssue::MissingVariable { key, .. } if key == "api_key"
    )));
    assert!(issues.iter().any(|i| matches!(
        i,
        ValidationIssue::MissingSecretCredential { field } if field == "auth:bearer.token"
    )));

    // Resilient open_workspace loads healthy collections even when another `<uuid>.json` is corrupted
    let corrupt_col_id = hopper_core::CollectionId::new();
    std::fs::write(
        dir.path().join(format!("{corrupt_col_id}.json")),
        "{corrupted collection json",
    )
    .expect("write corrupt collection");
    let mut resilient_controller = WorkspaceController::new();
    resilient_controller
        .open_workspace(dir.path().to_path_buf())
        .await
        .expect("resilient open_workspace must not abort on one corrupt collection");
    assert_eq!(resilient_controller.collections().len(), 1);
    assert_eq!(resilient_controller.load_warnings().len(), 1);
    assert!(resilient_controller.load_warnings()[0].contains(&corrupt_col_id.to_string()));
}

/// Validates `specs/ui/workspace-ui.md` (UI-016).
#[tokio::test]
async fn ui_016_base_only_shadowed_secret_rename_reveal_and_delete_pruning() {
    // Arrange
    let dir = tempdir().expect("temp dir");
    let mut controller = WorkspaceController::new();
    controller
        .open_workspace(dir.path().to_path_buf())
        .await
        .expect("open workspace");
    controller
        .initialize_vault("ui-016-master-key")
        .await
        .expect("init vault");

    let col_id = controller.create_collection("Cascade").await.expect("col");
    let prod_env = controller
        .create_named_environment(col_id, "Prod")
        .await
        .expect("Prod env");
    let dev_env = controller
        .create_named_environment(col_id, "Dev")
        .await
        .expect("Dev env");
    controller
        .set_default_environment(col_id, Some(prod_env))
        .await
        .expect("set Prod default");

    let base_scope = EnvScope::CollectionBase(col_id);
    set_env_var(
        &mut controller,
        base_scope,
        "base_url",
        Some("https://base.example.com".to_owned()),
        false,
    )
    .await
    .expect("set base base_url");
    set_env_var(
        &mut controller,
        base_scope,
        "api_key",
        Some("base-secret-key".to_owned()),
        true,
    )
    .await
    .expect("set base secret api_key");
    set_env_var(
        &mut controller,
        EnvScope::NamedEnvironment {
            collection_id: col_id,
            environment_id: prod_env,
        },
        "base_url",
        Some("https://prod.example.com".to_owned()),
        false,
    )
    .await
    .expect("set prod base_url");
    set_env_var(
        &mut controller,
        EnvScope::NamedEnvironment {
            collection_id: col_id,
            environment_id: dev_env,
        },
        "api_key",
        Some("dev-plain-override".to_owned()),
        false,
    )
    .await
    .expect("set dev plain override");

    let folder_id = controller
        .create_folder(col_id, None, "Sub")
        .await
        .expect("folder");
    let folder_scope = EnvScope::FolderOverride {
        collection_id: col_id,
        folder_id,
    };
    set_env_var(
        &mut controller,
        folder_scope,
        "folder_secret",
        Some("sub-secret".to_owned()),
        true,
    )
    .await
    .expect("set folder secret");
    let req_id = controller
        .create_request(
            col_id,
            None,
            "Ping",
            HttpMethod::Get,
            "{{base_url}}/ping?k={{api_key}}",
        )
        .await
        .expect("req");

    // Act 1: explicit Base Only (`None`) must NOT fall back to default `Prod`
    controller.set_active_environment(col_id, None);
    let base_only_preview = controller
        .preview_request_url(col_id, req_id)
        .expect("base only preview");
    let base_only_prepared = controller
        .prepare_request(col_id, req_id)
        .await
        .expect("prepare base only");

    // Act 2: switch to `Dev` (which shadows Base's encrypted `api_key` with plain) and lock vault;
    // prepare_request must succeed without attempting to decrypt the shadowed Base secret.
    controller.set_active_environment(col_id, Some(dev_env));
    controller.lock_vault().await;
    let locked_dev_prepared = controller
        .prepare_request(col_id, req_id)
        .await
        .expect("shadowed parent secret must not be eagerly decrypted while locked");

    // Act 3: unlock, rename `api_key` inline in draft without saving, and reveal via lookup_key()
    controller
        .unlock_vault("ui-016-master-key")
        .await
        .expect("unlock");
    controller.select_item(SelectedItem::Collection(col_id));
    let lookup_key = {
        let draft = controller.collection_draft_mut(col_id).expect("col draft");
        let row = draft
            .base_environment
            .iter_mut()
            .find(|e| e.key == "api_key")
            .expect("api_key row");
        row.key = "primary_api_key".to_owned();
        row.lookup_key().to_owned()
    };
    let renamed_field_key = SecretFieldKey::EnvVar {
        scope: base_scope,
        key: lookup_key.clone(),
    };
    controller
        .reveal_secret(renamed_field_key.clone())
        .await
        .expect("reveal still works mid-rename via persisted_key");
    let revealed_mid_rename = controller
        .revealed_secret(&renamed_field_key)
        .map(str::to_owned);

    // Act 4: reveal folder secret + cache validation/response, then delete folder & collection
    let folder_field_key = SecretFieldKey::EnvVar {
        scope: folder_scope,
        key: "folder_secret".to_owned(),
    };
    controller
        .reveal_secret(folder_field_key.clone())
        .await
        .expect("reveal folder secret");
    controller.set_execution_outcome(
        req_id,
        ExecutionOutcome::ValidationFailed(vec![ValidationIssue::InvalidUrl {
            url: "bad".to_owned(),
            reason: "test".to_owned(),
        }]),
    );
    controller
        .delete_folder(col_id, folder_id)
        .await
        .expect("delete folder");
    let folder_secret_after_delete = controller.revealed_secret(&folder_field_key).is_some();

    controller
        .delete_collection(col_id)
        .await
        .expect("delete collection");

    // Assert
    assert_eq!(
        base_only_preview,
        UrlPreview::Resolved {
            url: "https://base.example.com/ping?k=[SECRET]".to_owned(),
            warning: None,
        }
    );
    assert_eq!(
        base_only_prepared.url(),
        "https://base.example.com/ping?k=base-secret-key"
    );
    assert_eq!(
        locked_dev_prepared.url(),
        "https://base.example.com/ping?k=dev-plain-override"
    );
    assert_eq!(lookup_key, "api_key");
    assert_eq!(revealed_mid_rename.as_deref(), Some("base-secret-key"));
    assert!(!folder_secret_after_delete);
    assert_eq!(controller.revealed_secret_count(), 0);
    assert!(controller.last_validation(req_id).is_none());
    assert!(controller.last_response(req_id).is_none());
}

/// Validates `specs/ui/workspace-ui.md` (UI-017).
#[test]
fn ui_017_trace_export_formats_markdown_and_json_with_secret_redaction() {
    // Arrange
    use std::time::Duration;

    use hopper_core::{
        HttpError, HttpExecutionOptions, HttpResponse, RedirectHop, ResponseTimings, TlsInfo,
    };

    let attempt = RequestAttemptSummary {
        method: HttpMethod::Get,
        sanitized_url: "https://api.example.com/services/[REDACTED]?k=[REDACTED]".to_owned(),
        headers: vec![
            ("Authorization".to_owned(), "[REDACTED]".to_owned()),
            ("Accept".to_owned(), "application/json".to_owned()),
        ],
        options: HttpExecutionOptions::default(),
    };

    let response = HttpResponse {
        status: 200,
        protocol: Some("HTTP/2".to_owned()),
        headers: vec![
            ("content-type".to_owned(), "application/json".to_owned()),
            ("content-encoding".to_owned(), "gzip".to_owned()),
            (
                "set-cookie".to_owned(),
                "sid=top-secret-session-cookie; HttpOnly".to_owned(),
            ),
        ],
        body: br#"{"ok":true,"count":2}"#.to_vec(),
        remote_addr: Some("[2603:1061:14:34::1]:443".to_owned()),
        tls_info: Some(TlsInfo {
            protocol_version: "TLSv1_3".to_owned(),
            cipher_suite: "TLS13_AES_256_GCM_SHA384".to_owned(),
            alpn_protocol: Some("h2".to_owned()),
        }),
        redirect_chain: vec![RedirectHop {
            status: 302,
            from_url: "https://api.example.com/old/[REDACTED]".to_owned(),
            to_url: "https://api.example.com/services/[REDACTED]".to_owned(),
            timings: ResponseTimings {
                total: Duration::from_millis(45),
                ..Default::default()
            },
        }],
        timings: ResponseTimings {
            dns: Some(Duration::from_millis(12)),
            tcp_connect: Some(Duration::from_millis(18)),
            tls_handshake: Some(Duration::from_millis(25)),
            ttfb: Some(Duration::from_millis(60)),
            download: Some(Duration::from_millis(2)),
            total: Duration::from_millis(117),
        },
        decoded_content_encoding: Some("gzip".to_owned()),
        wire_body_len: Some(42),
    };

    let success_outcome = ExecutionOutcome::Success {
        response: Box::new(response),
        attempt: Box::new(attempt.clone()),
    };
    let failure_outcome = ExecutionOutcome::HttpFailed {
        error: HttpError::Timeout,
        attempt: Box::new(attempt),
    };

    // Act
    let md = format_outcome_trace(&success_outcome, TraceExportFormat::Markdown)
        .expect("markdown trace");
    let json_raw =
        format_outcome_trace(&success_outcome, TraceExportFormat::Json).expect("json trace");
    let json: serde_json::Value = serde_json::from_str(&json_raw).expect("valid trace json");
    let fail_md = format_outcome_trace(&failure_outcome, TraceExportFormat::Markdown)
        .expect("failure markdown trace");
    let fail_json_raw = format_outcome_trace(&failure_outcome, TraceExportFormat::Json)
        .expect("failure json trace");
    let fail_json: serde_json::Value =
        serde_json::from_str(&fail_json_raw).expect("valid failure json");

    // Assert
    assert!(md.contains("https://api.example.com/services/[REDACTED]?k=[REDACTED]"));
    assert!(md.contains("TLS13_AES_256_GCM_SHA384"));
    assert!(md.contains("[2603:1061:14:34::1]:443"));
    assert!(md.contains("DNS Lookup"));
    assert!(md.contains("Redirect Chain"));
    assert!(md.contains("`set-cookie`: `[REDACTED]`"));
    assert!(md.contains("\"count\": 2"));
    assert!(!md.contains("top-secret-session-cookie"));

    assert_eq!(json["schema_version"], 1);
    assert_eq!(json["outcome"], "success");
    assert_eq!(json["response"]["status"], 200);
    assert_eq!(json["response"]["protocol"], "HTTP/2");
    assert_eq!(json["response"]["tls"]["alpn_protocol"], "h2");
    assert_eq!(json["response"]["timings_ms"]["total"], 117.0);
    assert!(
        json["response"]["body_text"]
            .as_str()
            .is_some_and(|b| b.contains("\"count\": 2"))
    );
    assert!(!json_raw.contains("top-secret-session-cookie"));

    assert!(fail_md.contains("HTTP request timed out"));
    assert!(fail_md.contains("https://api.example.com/services/[REDACTED]?k=[REDACTED]"));
    assert_eq!(fail_json["outcome"], "http_error");
    assert_eq!(fail_json["error"], "HTTP request timed out");
}

/// Validates `specs/ui/workspace-ui.md` (UI-018).
#[tokio::test]
async fn ui_018_controller_imports_curl_openapi_and_exports_redacted_curl() {
    // Arrange
    let dir = tempdir().expect("temp dir");
    let mut controller = WorkspaceController::new();
    controller
        .open_workspace(dir.path().to_path_buf())
        .await
        .expect("open workspace");

    let curl_cmd = "curl -X POST 'https://api.example.com/v1/items' -H 'Authorization: Bearer curl-secret-999' -d '{\"a\":1}'";

    // Act 1: Import cURL in NoVault mode -> secret must NOT be saved in plaintext
    let parsed_no_vault = hopper_import::parse_curl(curl_cmd).expect("parse curl");
    let (col_no_vault, req_no_vault, warnings_no_vault) = controller
        .import_curl_request(None, None, parsed_no_vault)
        .await
        .expect("import curl in NoVault");
    let disk_no_vault = std::fs::read_to_string(dir.path().join(format!("{col_no_vault}.json")))
        .expect("read no-vault collection json");

    // Act 2: Initialize vault and import cURL -> secret encrypted at rest
    controller
        .initialize_vault("import-master-key")
        .await
        .expect("init vault");
    let parsed_unlocked = hopper_import::parse_curl(curl_cmd).expect("parse curl unlocked");
    let (col_unlocked, req_unlocked, _) = controller
        .import_curl_request(Some(col_no_vault), None, parsed_unlocked)
        .await
        .expect("import curl while unlocked");
    let disk_unlocked = std::fs::read_to_string(dir.path().join(format!("{col_unlocked}.json")))
        .expect("read unlocked collection json");

    // Act 3: Edit draft URL with active env vars (plain + secret) and export as runnable redacted cURL
    set_env_var(
        &mut controller,
        EnvScope::CollectionBase(col_unlocked),
        "base_url",
        Some("https://api.example.com".to_owned()),
        false,
    )
    .await
    .expect("set plain base_url");
    set_env_var(
        &mut controller,
        EnvScope::CollectionBase(col_unlocked),
        "secret_key",
        Some("env-secret-value-42".to_owned()),
        true,
    )
    .await
    .expect("set secret env var");
    controller
        .request_draft_mut(req_unlocked)
        .expect("draft")
        .url = "{{base_url}}/v2/items?k={{secret_key}}&missing={{undefined_param}}".to_owned();
    let curl_preview = controller
        .build_curl_export_preview(col_unlocked, req_unlocked)
        .expect("build curl preview");
    let exported_curl = controller
        .export_request_curl(col_unlocked, req_unlocked)
        .expect("export curl");

    let draft_only_req = controller
        .create_request(
            col_unlocked,
            None,
            "Draft Auth Request".to_owned(),
            HttpMethod::Get,
            "https://api.example.com/draft-auth".to_owned(),
        )
        .await
        .expect("create draft auth request");
    controller
        .request_draft_mut(draft_only_req)
        .expect("draft auth")
        .auth = AuthDraft::Bearer {
        token: AuthValueDraft::NewSecret(hopper_core::SecretText::new("unsaved-draft-secret")),
    };
    let exported_unsaved_auth_curl = controller
        .export_request_curl(col_unlocked, draft_only_req)
        .expect("export unsaved draft auth curl");

    // Act 4: Import OpenAPI collection with 2 servers -> default env activated
    let openapi_yaml = "openapi: 3.0.3\ninfo:\n  title: Demo API\nservers:\n  - url: https://dev.demo.local\n    description: Dev\n  - url: https://prod.demo.local\n    description: Prod\npaths:\n  /ping:\n    get:\n      summary: Ping\n      responses:\n        '200':\n          description: OK\n";
    let preview = hopper_import::parse_openapi_preview(openapi_yaml).expect("parse openapi");
    let built_col = preview
        .build_collection(&hopper_import::OpenApiImportOverrides::default())
        .expect("build openapi collection");
    let expected_default = built_col.default_environment_id();
    let imported_col_id = controller
        .import_collection(built_col)
        .await
        .expect("import openapi collection");

    // Assert
    assert!(!disk_no_vault.contains("curl-secret-999"));
    assert!(
        warnings_no_vault
            .iter()
            .any(|w| w.contains("not initialized"))
    );
    assert_eq!(
        controller
            .find_collection(col_no_vault)
            .and_then(|c| c.find_request(req_no_vault))
            .map(ApiRequest::auth),
        Some(&hopper_core::AuthConfig::Bearer {
            token: hopper_core::AuthValue::Secret(None),
        })
    );

    assert!(!disk_unlocked.contains("curl-secret-999"));
    assert!(matches!(
        controller
            .find_collection(col_unlocked)
            .and_then(|c| c.find_request(req_unlocked))
            .map(ApiRequest::auth),
        Some(hopper_core::AuthConfig::Bearer {
            token: hopper_core::AuthValue::Secret(Some(_)),
        })
    ));

    // Missing variable in URL falls back to raw template + surfaces an explicit warning in preview;
    // when all URL vars resolve, non-secret env vars expand cleanly across all 3 shells.
    assert!(
        curl_preview
            .warnings
            .iter()
            .any(|w| w.contains("{{undefined_param}}"))
    );
    assert!(
        curl_preview
            .warnings
            .iter()
            .any(|w| w.contains("[REDACTED]"))
    );
    assert!(curl_preview.powershell.starts_with("curl.exe "));
    assert!(curl_preview.cmd.starts_with("curl.exe "));
    assert!(!curl_preview.posix.contains("env-secret-value-42"));
    assert!(!exported_curl.contains("curl-secret-999"));
    assert!(exported_curl.contains("Authorization: Bearer [REDACTED]"));

    // Fix missing var -> URL expands non-secret base_url while redacting secret_key
    controller
        .request_draft_mut(req_unlocked)
        .expect("draft")
        .url = "{{base_url}}/v2/items?k={{secret_key}}".to_owned();
    let clean_preview = controller
        .build_curl_export_preview(col_unlocked, req_unlocked)
        .expect("clean curl preview");
    assert!(
        clean_preview
            .posix
            .contains("https://api.example.com/v2/items?k=[REDACTED]")
    );
    assert!(!clean_preview.posix.contains("{{base_url}}"));
    assert!(!clean_preview.posix.contains("env-secret-value-42"));
    assert!(
        clean_preview
            .powershell
            .contains("'https://api.example.com/v2/items?k=[REDACTED]'")
    );
    assert!(
        clean_preview
            .cmd
            .contains("\"https://api.example.com/v2/items?k=[REDACTED]\"")
    );

    assert!(exported_unsaved_auth_curl.contains("Authorization: Bearer [REDACTED]"));
    assert!(!exported_unsaved_auth_curl.contains("unsaved-draft-secret"));

    assert_eq!(
        controller.active_environment(imported_col_id),
        expected_default
    );
    assert!(expected_default.is_some());
}

/// Validates `specs/ui/workspace-ui.md` (UI-019).
#[tokio::test]
async fn ui_019_oauth2_client_credentials_draft_discovery_and_lock_clearing() {
    // Arrange
    let dir = tempdir().expect("temp dir");
    let mut controller = WorkspaceController::new();
    controller
        .open_workspace(dir.path().to_path_buf())
        .await
        .expect("open workspace");
    controller
        .initialize_vault("oauth2-ui-master-key")
        .await
        .expect("init vault");

    let col_id = controller
        .create_collection("OAuth2 Workspace")
        .await
        .expect("create collection");
    let req_id = controller
        .create_request(
            col_id,
            None,
            "Fetch Orders",
            HttpMethod::Get,
            "https://api.example.com/orders",
        )
        .await
        .expect("create request");

    controller.select_item(SelectedItem::Collection(col_id));
    {
        let col_draft = controller
            .collection_draft_mut(col_id)
            .expect("collection draft");
        col_draft
            .base_environment
            .push(EnvEntryDraft::new_plain("tenant", "contoso"));
        col_draft.options.verify_tls = "false".to_owned();
        col_draft.auth = AuthDraft::OAuth2ClientCredentials {
            token_url: "https://old.example.com/token".to_owned(),
            client_id: "hopper-ui-client".to_owned(),
            client_secret: AuthValueDraft::NewSecret(hopper_core::SecretText::new(
                "ui-oauth2-secret-xyz",
            )),
            scope: "api://orders/.default".to_owned(),
            client_auth: hopper_core::OAuth2ClientAuthMethod::BasicHeader,
        };
    }

    let discovery_doc = hopper_core::OidcDiscoveryDocument {
        issuer: "https://login.example.com/contoso/v2.0".to_owned(),
        token_endpoint: "https://login.example.com/{{tenant}}/oauth2/v2.0/token".to_owned(),
        authorization_endpoint: None,
        jwks_uri: None,
        grant_types_supported: vec!["client_credentials".to_owned()],
        token_endpoint_auth_methods_supported: vec!["client_secret_post".to_owned()],
    };

    // Act
    let col_auth_key = SecretFieldKey::CollectionAuth(col_id);
    controller.apply_oidc_discovery_to_draft(&col_auth_key, &discovery_doc);
    controller
        .save_collection_draft(col_id)
        .await
        .expect("save collection oauth2 draft");

    let disk_json = std::fs::read_to_string(dir.path().join(format!("{col_id}.json")))
        .expect("read collection json");
    let (_prepared, oauth2_creds) = controller
        .prepare_request_for_execution(col_id, req_id)
        .await
        .expect("prepare oauth2 request");
    let creds = oauth2_creds.expect("expected oauth2 creds");

    controller.oauth2_cache().insert(
        creds.cache_key(),
        hopper_core::OAuth2Token::new(
            hopper_core::SecretText::new("ephemeral-live-access-token"),
            "Bearer",
            Some("api://orders/.default".to_owned()),
            Some(3600),
        ),
    );
    let cached_before_lock = controller.cached_oauth2_token_info(&col_auth_key);
    let exported_curl = controller
        .export_request_curl(col_id, req_id)
        .expect("export curl");

    controller.lock_vault().await;
    let cached_after_lock = controller.cached_oauth2_token_info(&col_auth_key);

    // Assert
    assert!(!disk_json.contains("ui-oauth2-secret-xyz"));
    assert!(!disk_json.contains("ephemeral-live-access-token"));
    assert_eq!(
        creds.token_url,
        "https://login.example.com/contoso/oauth2/v2.0/token"
    );
    assert_eq!(
        creds.client_auth,
        hopper_core::OAuth2ClientAuthMethod::RequestBody
    );
    assert!(!creds.options.verify_tls);
    assert_eq!(creds.client_secret.expose(), "ui-oauth2-secret-xyz");
    assert!(cached_before_lock.is_some());
    assert!(exported_curl.contains("Authorization: Bearer [REDACTED]"));
    assert!(!exported_curl.contains("ui-oauth2-secret-xyz"));
    assert!(cached_after_lock.is_none());
    assert!(controller.oauth2_cache().is_empty());
}

/// Validates `specs/ui/workspace-ui.md` (UI-021).
#[tokio::test]
async fn ui_021_duplicate_items_and_inline_variable_inspector_report_sources_safely() {
    // Arrange
    let dir = tempdir().expect("temp dir");
    let mut controller = WorkspaceController::new();
    controller
        .open_workspace(dir.path().to_path_buf())
        .await
        .expect("open workspace");
    controller
        .initialize_vault("inspector-master-key")
        .await
        .expect("init vault");

    let col_id = controller
        .create_collection("Custom services")
        .await
        .expect("create collection");
    let qa_id = controller
        .create_named_environment(col_id, "QA")
        .await
        .expect("create QA env");
    controller
        .set_default_environment(col_id, Some(qa_id))
        .await
        .expect("set QA default");

    set_env_var(
        &mut controller,
        EnvScope::CollectionBase(col_id),
        "base_url",
        Some("https://{{service}}{{?env}}.example.com".to_owned()),
        false,
    )
    .await
    .expect("set base_url");
    set_env_var(
        &mut controller,
        EnvScope::NamedEnvironment {
            collection_id: col_id,
            environment_id: qa_id,
        },
        "env",
        Some("-qa".to_owned()),
        false,
    )
    .await
    .expect("set qa env");
    set_env_var(
        &mut controller,
        EnvScope::NamedEnvironment {
            collection_id: col_id,
            environment_id: qa_id,
        },
        "api_key",
        Some("top-secret-api-key".to_owned()),
        true,
    )
    .await
    .expect("set qa secret");

    let kafka_id = controller
        .create_folder(col_id, None, "Kafka")
        .await
        .expect("create folder");
    set_env_var(
        &mut controller,
        EnvScope::FolderOverride {
            collection_id: col_id,
            folder_id: kafka_id,
        },
        "service",
        Some("kafka".to_owned()),
        false,
    )
    .await
    .expect("set folder service");

    let req_id = controller
        .create_request(
            col_id,
            Some(kafka_id),
            "Health endpoint",
            HttpMethod::Get,
            "{{base_url}}/health?k={{api_key}}&m={{missing_var}}",
        )
        .await
        .expect("create request");

    // Act
    let inspected = controller.inspect_request_variables(col_id, req_id);
    let dup_req_id = controller
        .duplicate_request(col_id, req_id)
        .await
        .expect("duplicate request");
    let dup_folder_id = controller
        .duplicate_folder(col_id, kafka_id)
        .await
        .expect("duplicate folder");

    // Assert: inline variable inspector discovers direct + nested vars without revealing secrets
    let find_var = |k: &str| inspected.iter().find(|v| v.key == k).cloned();
    assert_eq!(
        find_var("base_url").map(|v| (v.source, v.is_secret)),
        Some((VariableSourceLayer::CollectionBase, false))
    );
    assert_eq!(
        find_var("service").map(|v| (v.display_value, v.source)),
        Some((
            Some("kafka".to_owned()),
            VariableSourceLayer::FolderOverride("Kafka".to_owned())
        ))
    );
    assert_eq!(
        find_var("env").map(|v| (v.optional, v.display_value, v.source)),
        Some((
            true,
            Some("-qa".to_owned()),
            VariableSourceLayer::NamedEnvironment("QA".to_owned())
        ))
    );
    assert_eq!(
        find_var("api_key").map(|v| (v.display_value, v.is_secret, v.source)),
        Some((
            Some("[SECRET]".to_owned()),
            true,
            VariableSourceLayer::NamedEnvironment("QA".to_owned())
        ))
    );
    assert_eq!(
        find_var("missing_var").map(|v| (v.display_value, v.source)),
        Some((None, VariableSourceLayer::Missing))
    );
    assert!(!format!("{inspected:?}").contains("top-secret-api-key"));

    // Assert: duplicates received fresh IDs, "(Copy)" suffix, and preserved child structure
    assert_ne!(dup_req_id, req_id);
    assert_ne!(dup_folder_id, kafka_id);
    let col = controller.find_collection(col_id).expect("collection");
    let dup_req = col.find_request(dup_req_id).expect("duplicated request");
    assert_eq!(dup_req.name(), "Health endpoint (Copy)");
    let dup_folder = col.find_folder(dup_folder_id).expect("duplicated folder");
    assert_eq!(dup_folder.name(), "Kafka (Copy)");
    assert_eq!(dup_folder.requests().len(), 2);
    assert!(
        dup_folder
            .requests()
            .iter()
            .all(|r| r.id() != req_id && r.id() != dup_req_id)
    );
}

/// Validates `specs/ui/workspace-ui.md` (UI-022).
#[tokio::test]
async fn ui_022_command_palette_builds_context_commands_and_filters_queries() {
    // Arrange
    use hopper_ui::views::UiAction;
    use hopper_ui::views::palette::{build_palette_entries, filter_palette_entries};

    let dir = tempdir().expect("temp dir");
    let mut controller = WorkspaceController::new();
    controller
        .open_workspace(dir.path().to_path_buf())
        .await
        .expect("open workspace");

    let col_id = controller
        .create_collection("Custom services")
        .await
        .expect("create collection");
    let _dev_id = controller
        .create_named_environment(col_id, "Dev")
        .await
        .expect("create Dev");
    let qa_id = controller
        .create_named_environment(col_id, "QA")
        .await
        .expect("create QA");
    let kafka_id = controller
        .create_folder(col_id, None, "Kafka")
        .await
        .expect("create folder");
    let req_id = controller
        .create_request(
            col_id,
            Some(kafka_id),
            "Health endpoint",
            HttpMethod::Get,
            "https://example.com/health",
        )
        .await
        .expect("create request");
    controller.select_item(SelectedItem::Folder {
        collection_id: col_id,
        folder_id: kafka_id,
    });

    // Act
    let entries = build_palette_entries(&controller, true);
    let new_req_matches = filter_palette_entries(&entries, "new request");
    let switch_qa_matches = filter_palette_entries(&entries, "switch qa");
    let health_matches = filter_palette_entries(&entries, "health");

    // Assert
    let first_new_req = &entries[new_req_matches[0]];
    assert!(matches!(
        first_new_req.action,
        UiAction::OpenNewRequestModal {
            collection_id,
            parent_folder_id: Some(fid),
        } if collection_id == col_id && fid == kafka_id
    ));

    let first_switch_qa = &entries[switch_qa_matches[0]];
    assert!(matches!(
        first_switch_qa.action,
        UiAction::SetActiveEnvironment(cid, Some(eid)) if cid == col_id && eid == qa_id
    ));

    let first_health = &entries[health_matches[0]];
    assert!(matches!(
        first_health.action,
        UiAction::SelectItem(SelectedItem::Request {
            collection_id,
            request_id,
        }) if collection_id == col_id && request_id == req_id
    ));
}

/// Validates `specs/ui/workspace-ui.md` (UI-023).
#[tokio::test]
async fn ui_023_collection_cookie_jar_and_vault_encrypted_proxy_override() {
    // Arrange
    let dir = tempdir().expect("temp dir");
    let mut controller = WorkspaceController::new();
    controller
        .open_workspace(dir.path().to_path_buf())
        .await
        .expect("open workspace");
    controller
        .initialize_vault("proxy-cookie-master-key")
        .await
        .expect("init vault");

    let col_id = controller
        .create_collection("Enterprise API")
        .await
        .expect("create collection");
    let req_id = controller
        .create_request(
            col_id,
            None,
            "Status",
            HttpMethod::Get,
            "https://api.example.com/status",
        )
        .await
        .expect("create request");

    controller.select_item(SelectedItem::Collection(col_id));
    {
        let col_draft = controller
            .collection_draft_mut(col_id)
            .expect("collection draft");
        col_draft.base_environment.push(EnvEntryDraft::new_plain(
            "proxy_host",
            "proxy.internal:8443",
        ));
        col_draft.cookie_jar_enabled = true;
        col_draft.proxy = ProxyDraft::Manual {
            url: "http://{{proxy_host}}".to_owned(),
            username: "corp-user".to_owned(),
            password: AuthValueDraft::NewSecret(hopper_core::SecretText::new(
                "super-secret-proxy-pw",
            )),
            no_proxy: "localhost, .local".to_owned(),
        };
    }

    // Act
    controller
        .save_collection_draft(col_id)
        .await
        .expect("save collection proxy & cookie jar");

    let disk_json = std::fs::read_to_string(dir.path().join(format!("{col_id}.json")))
        .expect("read collection json");

    let app_default =
        hopper_core::ResolvedProxy::parse("http://127.0.0.1:8888", None, None, "").ok();

    let manual_resolved = controller
        .resolve_effective_proxy_for_request(col_id, req_id, app_default.clone())
        .await
        .expect("resolve manual proxy")
        .expect("manual proxy should be present");

    // Verify Direct override suppresses app default and does not fail on invalid global proxy
    controller
        .collection_draft_mut(col_id)
        .expect("draft")
        .proxy = ProxyDraft::Direct;
    let direct_resolved = controller
        .resolve_effective_proxy_for_request(col_id, req_id, app_default.clone())
        .await
        .expect("resolve direct proxy");
    let invalid_global = hopper_core::GlobalProxyConfig {
        mode: hopper_core::GlobalProxyMode::Manual,
        manual_url: "ftp://invalid-global-proxy:21".to_owned(),
        no_proxy: String::new(),
    };
    let direct_plan = controller
        .collect_execution_plan(col_id, req_id, &invalid_global)
        .await
        .expect("Direct collection proxy must ignore invalid global proxy");
    assert!(direct_plan.proxy.is_none());

    // Verify Inherit falls back to app default
    controller
        .collection_draft_mut(col_id)
        .expect("draft")
        .proxy = ProxyDraft::Inherit;
    let inherit_resolved = controller
        .resolve_effective_proxy_for_request(col_id, req_id, app_default.clone())
        .await
        .expect("resolve inherit proxy");

    // Store a cookie in the in-memory jar and verify lock_vault clears it
    controller.cookie_jar().store_from_response(
        col_id,
        "https://api.example.com/status",
        &[(
            "set-cookie".to_owned(),
            "sid=secret-session-cookie; Path=/; Secure; HttpOnly".to_owned(),
        )],
    );
    let cookie_count_before_lock = controller.collection_cookie_count(col_id);

    controller.lock_vault().await;
    let cookie_count_after_lock = controller.collection_cookie_count(col_id);

    // Assert
    assert!(!disk_json.contains("super-secret-proxy-pw"));
    assert!(controller.is_cookie_jar_enabled(col_id));
    assert_eq!(manual_resolved.host, "proxy.internal");
    assert_eq!(manual_resolved.port, 8443);
    assert_eq!(manual_resolved.username.as_deref(), Some("corp-user"));
    assert_eq!(
        manual_resolved.password.as_ref().map(|p| p.expose()),
        Some("super-secret-proxy-pw")
    );
    assert!(direct_resolved.is_none());
    assert_eq!(inherit_resolved.as_ref().map(|p| p.port), Some(8888));
    assert_eq!(cookie_count_before_lock, 1);
    assert_eq!(cookie_count_after_lock, 0);

    // Reject plaintext user:pass@ in AppConfig Settings (across all proxy modes) and Collection Proxy URLs
    assert!(
        hopper_ui::config::AppConfig::validate_proxy_settings(
            hopper_ui::config::AppProxyMode::Manual,
            "http://alice:plaintext@proxy.local:8080",
            "",
        )
        .is_err()
    );
    assert!(
        hopper_ui::config::AppConfig::validate_proxy_settings(
            hopper_ui::config::AppProxyMode::Direct,
            "http://alice:plaintext@proxy.local:8080",
            "",
        )
        .is_err()
    );
    assert!(
        hopper_ui::config::AppConfig::validate_proxy_settings(
            hopper_ui::config::AppProxyMode::SystemEnv,
            "http://alice:plaintext@proxy.local:8080",
            "",
        )
        .is_err()
    );
    controller
        .unlock_vault("proxy-cookie-master-key")
        .await
        .expect("re-unlock");
    controller
        .collection_draft_mut(col_id)
        .expect("draft")
        .proxy = ProxyDraft::Manual {
        url: "http://alice:plaintext@proxy.local:8080".to_owned(),
        username: String::new(),
        password: AuthValueDraft::Plain(String::new()),
        no_proxy: String::new(),
    };
    assert!(controller.save_collection_draft(col_id).await.is_err());
}

/// Validates `specs/ui/workspace-ui.md` (UI-025).
#[tokio::test]
async fn ui_025_inline_assertions_draft_save_validation_and_bottom_up_test_run() {
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use hopper_core::{
        AssertionResult, GlobalProxyConfig, HttpError, HttpExecutor, HttpResponse,
        PreparedHttpRequest, ResponseTimings, run_inline_request_tests,
    };

    #[derive(Clone, Default)]
    struct RecordingExecutor {
        urls: Arc<Mutex<Vec<String>>>,
    }

    impl HttpExecutor for RecordingExecutor {
        async fn execute(&self, request: &PreparedHttpRequest) -> Result<HttpResponse, HttpError> {
            self.urls
                .lock()
                .expect("lock urls")
                .push(request.url().to_owned());
            let body = if request.url().ends_with("/child") {
                br#"{"ok":true,"id":42}"#.to_vec()
            } else {
                br#"{"status":"healthy"}"#.to_vec()
            };
            Ok(HttpResponse {
                status: 200,
                headers: vec![("content-type".to_owned(), "application/json".to_owned())],
                body,
                timings: ResponseTimings {
                    dns: None,
                    tcp_connect: None,
                    tls_handshake: None,
                    ttfb: Some(Duration::from_millis(2)),
                    download: Some(Duration::from_millis(1)),
                    total: Duration::from_millis(3),
                },
                remote_addr: None,
                tls_info: None,
                protocol: Some("HTTP/1.1".to_owned()),
                redirect_chain: Vec::new(),
                decoded_content_encoding: None,
                wire_body_len: None,
            })
        }
    }

    // Arrange
    let dir = tempdir().expect("tempdir");
    let mut controller = WorkspaceController::new();
    controller
        .open_workspace(dir.path().to_path_buf())
        .await
        .expect("open workspace");
    controller
        .initialize_vault("assertions-master-key")
        .await
        .expect("init vault");

    let col_id = controller
        .create_collection("Orders API")
        .await
        .expect("create collection");
    let root_req_id = controller
        .create_request(
            col_id,
            None,
            "Root Health",
            HttpMethod::Get,
            "https://api.test/root",
        )
        .await
        .expect("root req");
    let empty_req_id = controller
        .create_request(
            col_id,
            None,
            "Plain",
            HttpMethod::Get,
            "https://api.test/plain",
        )
        .await
        .expect("empty req");
    let parent_folder_id = controller
        .create_folder(col_id, None, "Orders")
        .await
        .expect("parent folder");
    let child_folder_id = controller
        .create_folder(col_id, Some(parent_folder_id), "Items")
        .await
        .expect("child folder");
    let child_req_id = controller
        .create_request(
            col_id,
            Some(child_folder_id),
            "Child Item",
            HttpMethod::Get,
            "https://api.test/child",
        )
        .await
        .expect("child req");

    // Initially no assertions exist anywhere.
    assert!(!controller.item_has_tests(SelectedItem::Collection(col_id)));
    assert!(!controller.item_has_tests(SelectedItem::Folder {
        collection_id: col_id,
        folder_id: parent_folder_id,
    }));
    assert!(!controller.item_has_tests(SelectedItem::Request {
        collection_id: col_id,
        request_id: empty_req_id,
    }));

    // Act 1: Invalid 0-based XPath assertion must be rejected on save.
    controller.select_item(SelectedItem::Request {
        collection_id: col_id,
        request_id: child_req_id,
    });
    controller
        .request_draft_mut(child_req_id)
        .expect("child draft")
        .assertions
        .push(AssertionRowDraft::new(
            AssertionKindDraft::XmlPath,
            "/order/item[0]",
            AssertionOpDraft::Exists,
            "",
        ));
    let invalid_save = controller.save_request_draft(child_req_id).await;
    assert!(
        invalid_save.is_err(),
        "0-based XPath assertion must be rejected on save"
    );

    // Act 2: Replace with valid assertions on child & root requests and save.
    {
        let draft = controller
            .request_draft_mut(child_req_id)
            .expect("child draft");
        draft.assertions = vec![
            AssertionRowDraft::default_status_200(),
            AssertionRowDraft::new(
                AssertionKindDraft::JsonPath,
                "$.id",
                AssertionOpDraft::Equals,
                "42",
            ),
        ];
    }
    controller
        .save_request_draft(child_req_id)
        .await
        .expect("save valid child assertions");

    controller.select_item(SelectedItem::Request {
        collection_id: col_id,
        request_id: root_req_id,
    });
    controller
        .request_draft_mut(root_req_id)
        .expect("root draft")
        .assertions
        .push(AssertionRowDraft::new(
            AssertionKindDraft::JsonPath,
            "$.status",
            AssertionOpDraft::Equals,
            "healthy",
        ));
    controller
        .save_request_draft(root_req_id)
        .await
        .expect("save valid root assertion");

    // Assert: item_has_tests reflects requests & ancestors accurately.
    assert!(controller.item_has_tests(SelectedItem::Collection(col_id)));
    assert!(controller.item_has_tests(SelectedItem::Folder {
        collection_id: col_id,
        folder_id: parent_folder_id,
    }));
    assert!(controller.item_has_tests(SelectedItem::Folder {
        collection_id: col_id,
        folder_id: child_folder_id,
    }));
    assert!(controller.item_has_tests(SelectedItem::Request {
        collection_id: col_id,
        request_id: child_req_id,
    }));
    assert!(!controller.item_has_tests(SelectedItem::Request {
        collection_id: col_id,
        request_id: empty_req_id,
    }));

    // Act 3: Collect bottom-up test queue for the collection and execute via Mock executor.
    let (scope_title, queue) = controller
        .collect_test_run_queue(
            SelectedItem::Collection(col_id),
            &GlobalProxyConfig::default(),
        )
        .await
        .expect("collect test queue");
    let queued_names: Vec<&str> = queue.iter().map(|q| q.request_name.as_str()).collect();
    assert_eq!(queued_names, vec!["Child Item", "Root Health"]);

    let executor = RecordingExecutor::default();
    let exec_ctx = controller.execution_context(GlobalProxyConfig::default());
    let (per_req, report) = run_inline_request_tests(queue, &exec_ctx, &executor).await;
    for (req_id, outcome, assertions) in per_req {
        controller.set_execution_outcome(req_id, outcome);
        controller.set_assertion_results(req_id, assertions);
    }
    controller.set_last_test_report(scope_title, report.clone());

    // Assert: execution order was bottom-up and report counts are exact.
    let executed_urls = executor.urls.lock().expect("lock urls").clone();
    assert_eq!(
        executed_urls,
        vec![
            "https://api.test/child".to_owned(),
            "https://api.test/root".to_owned(),
        ]
    );
    assert!(report.all_passed());
    assert_eq!(report.total_cases, 2);
    assert_eq!(report.passed_cases, 2);
    assert_eq!(report.total_assertions, 3);
    assert_eq!(report.passed_assertions, 3);
    assert_eq!(controller.last_assertions(child_req_id).len(), 2);
    assert!(controller.last_test_report().is_some());

    // Act 4: Lock vault wipes transient last_assertions and last_test_report.
    controller.lock_vault().await;
    let empty: &[AssertionResult] = &[];
    assert_eq!(controller.last_assertions(child_req_id), empty);
    assert!(controller.last_test_report().is_none());
}

/// Validates `specs/ui/workspace-ui.md` (UI-026).
#[tokio::test]
async fn ui_026_test_dsl_editor_diagnostics_formatting_orphan_guard_and_suite_run() {
    use hopper_core::{GlobalProxyConfig, HttpResponse, MockHttpExecutor, ResponseTimings};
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

    // Arrange
    let dir = tempdir().expect("tempdir");
    let mut controller = WorkspaceController::new();
    controller
        .open_workspace(dir.path().to_path_buf())
        .await
        .expect("open workspace");
    controller
        .initialize_vault("dsl-ui-master-key")
        .await
        .expect("init vault");

    let col_id = controller
        .create_collection("DSL Workspace")
        .await
        .expect("create collection");
    let folder_id = controller
        .create_folder(col_id, None, "Accounts")
        .await
        .expect("create folder");
    let create_req_id = controller
        .create_request(
            col_id,
            Some(folder_id),
            "Create Account",
            HttpMethod::Post,
            "https://api.test/accounts?email={{email}}",
        )
        .await
        .expect("create req");
    let get_req_id = controller
        .create_request(
            col_id,
            Some(folder_id),
            "Get Account",
            HttpMethod::Get,
            "https://api.test/accounts/{{id}}",
        )
        .await
        .expect("get req");
    controller.select_item(SelectedItem::Request {
        collection_id: col_id,
        request_id: get_req_id,
    });
    controller
        .request_draft_mut(get_req_id)
        .expect("get draft")
        .headers
        .push(KeyValueEntry::new("X-Api-Key", "{{api_key}}"));
    controller
        .save_request_draft(get_req_id)
        .await
        .expect("save get req");

    // Act 1: Request DSL rejects top-level `expect` (owned by visual Assertions table).
    let create_item = SelectedItem::Request {
        collection_id: col_id,
        request_id: create_req_id,
    };
    controller.select_item(create_item);
    controller
        .request_draft_mut(create_req_id)
        .expect("create draft")
        .test_script = "expect { code: 201 }".to_owned();
    let inline_expect_diags = controller.draft_script_diagnostics(create_item);
    assert!(
        !inline_expect_diags.is_empty(),
        "top-level expect in Request DSL box must emit diagnostic"
    );
    assert!(controller.save_request_draft(create_req_id).await.is_err());

    // Act 2: Author an UNSAVED dormant `define create_account(ctx)` helper on Create Account.
    controller
        .request_draft_mut(create_req_id)
        .expect("create draft")
        .test_script = r#"
define create_account(ctx)
with { email: ctx.email }
expect { code: 201, json: { '$.id': exists } }
return extract(json) { account_id: '$.id', secret api_key: '$.apiKey' }
end
"#
    .to_owned();
    assert!(controller.draft_script_diagnostics(create_item).is_empty());
    controller
        .format_draft_script(create_item)
        .expect("format request DSL");
    assert!(
        controller
            .request_draft(create_req_id)
            .expect("draft")
            .test_script
            .contains("  with { email: ctx.email }")
    );

    // Assert: Dormant helper alone must NOT enable Run Tests!
    assert!(
        !controller.item_has_tests(create_item),
        "dormant define helper must not enable Run Tests on Request"
    );
    let folder_item = SelectedItem::Folder {
        collection_id: col_id,
        folder_id,
    };
    assert!(
        !controller.item_has_tests(folder_item),
        "folder with only dormant child helper must not enable Run Tests"
    );

    // Act 3: Add a nested subfolder with an unsaved helper AND author the parent Folder DSL
    // referencing both the unsaved Request helper and the unsaved Subfolder helper BEFORE saving.
    let sub_folder_id = controller
        .create_folder(col_id, Some(folder_id), "SubHelpers")
        .await
        .expect("create subfolder");
    let sub_folder_item = SelectedItem::Folder {
        collection_id: col_id,
        folder_id: sub_folder_id,
    };
    controller.select_item(sub_folder_item);
    controller
        .folder_draft_mut(sub_folder_id)
        .expect("sub folder draft")
        .test_script = r#"
define prep_email(ctx)
  return { email: 'smoke@example.com' }
end
"#
    .to_owned();
    assert!(
        !controller.item_has_tests(sub_folder_item),
        "subfolder with only dormant helper must not enable Run Tests"
    );

    controller.select_item(folder_item);
    controller
        .folder_draft_mut(folder_id)
        .expect("folder draft")
        .test_script = r#"
define account_flow(ctx)
when prep_email
when create_account with { email: ctx.email }
use 'Get Account' with { id: ctx.account_id, api_key: ctx.api_key }
expect { code: 200, json: { '$.id': ctx.account_id } }
end

when account_flow
"#
    .to_owned();
    assert!(
        controller.draft_script_diagnostics(folder_item).is_empty(),
        "unsaved child request & subfolder define helpers must be visible to parent diagnostics"
    );
    controller
        .format_draft_script(folder_item)
        .expect("format parent folder DSL referencing unsaved child helpers");
    assert!(
        controller.item_has_tests(folder_item),
        "unsaved folder draft referencing unsaved child helpers must enable Run Tests"
    );

    // Persist everything in one `save_all_dirty()` call (Requests -> Subfolder -> Parent Folder).
    let saved_count = controller
        .save_all_dirty()
        .await
        .expect("save_all_dirty deepest-first");
    assert_eq!(saved_count, 3);
    assert!(controller.item_has_tests(SelectedItem::Collection(col_id)));

    // Verify Command Palette exposes Run Tests for selected folder + BaseOnly & Named env Run All Tests.
    let qa_env_id = controller
        .create_named_environment(col_id, "QA")
        .await
        .expect("create QA env");
    controller.select_item(folder_item);
    let palette = hopper_ui::views::palette::build_palette_entries(&controller, true);
    assert!(palette.iter().any(|e| {
        matches!(e.action, hopper_ui::views::UiAction::RunTests(item) if item == folder_item)
    }));
    assert!(palette.iter().any(|e| {
        matches!(e.action, hopper_ui::views::UiAction::RunTests(SelectedItem::Collection(id)) if id == col_id)
    }));
    assert!(palette.iter().any(|e| {
        matches!(
            e.action,
            hopper_ui::views::UiAction::RunTestsWithEnv {
                item: SelectedItem::Collection(id),
                env: hopper_core::EnvironmentSelection::BaseOnly,
                ..
            } if id == col_id
        )
    }));
    assert!(palette.iter().any(|e| {
        matches!(
            e.action,
            hopper_ui::views::UiAction::RunTestsWithEnv {
                item: SelectedItem::Collection(id),
                env: hopper_core::EnvironmentSelection::Named(eid),
                ..
            } if id == col_id && eid == qa_env_id
        )
    }));

    // Act 3b: Rename `Get Account` -> `Fetch Account` while clean Folder tab is open.
    // Clean ancestor Folder draft must stay clean and auto-refresh its displayed DSL name.
    assert!(!controller.is_item_dirty(folder_item));
    controller.select_item(SelectedItem::Request {
        collection_id: col_id,
        request_id: get_req_id,
    });
    controller
        .request_draft_mut(get_req_id)
        .expect("get draft")
        .name = "Fetch Account".to_owned();
    controller
        .save_request_draft(get_req_id)
        .await
        .expect("save renamed Get Account");
    assert!(
        !controller.is_item_dirty(folder_item),
        "clean open ancestor Folder tab must remain clean after child Request rename"
    );
    assert!(
        controller
            .folder_draft(folder_id)
            .expect("folder draft")
            .test_script
            .contains("use 'Fetch Account'"),
        "clean open ancestor Folder tab must refresh displayed request name"
    );
    assert!(controller.draft_script_diagnostics(folder_item).is_empty());

    // Act 3c: Deleting a referenced Request or Folder must be blocked to prevent orphaned scripts.
    assert!(
        controller.delete_request(col_id, get_req_id).await.is_err(),
        "deleting a request referenced by a parent `use` step must be blocked"
    );
    assert!(
        controller
            .delete_folder(col_id, sub_folder_id)
            .await
            .is_err(),
        "deleting a subfolder referenced by a parent `when` step must be blocked"
    );

    // Act 4: Attempting to rename `create_account` on Request while Folder references it must fail.
    controller.select_item(create_item);
    controller
        .request_draft_mut(create_req_id)
        .expect("create draft")
        .test_script = r#"
define renamed_helper(ctx)
  expect { code: 201 }
end
"#
    .to_owned();
    let orphan_diags = controller.draft_script_diagnostics(create_item);
    assert!(
        !orphan_diags.is_empty(),
        "renaming referenced helper must surface parent-orphan diagnostic"
    );
    assert!(
        controller.save_request_draft(create_req_id).await.is_err(),
        "saving a rename that breaks parent `when` must be blocked"
    );
    controller.discard_request_draft(col_id, create_req_id);

    // Act 5: Run full Folder suite via prepare_collection_for_test_run + run_test_suite.
    let (_scope_title, col_snapshot, script_scope, selection) = controller
        .prepare_collection_for_test_run(folder_item)
        .expect("prepare test run");
    let mock = MockHttpExecutor::new();
    mock.push_response(Ok(json_resp(
        201,
        br#"{"id":"acc-99","apiKey":"top-secret-dsl-key"}"#,
    )));
    mock.push_response(Ok(json_resp(200, br#"{"id":"acc-99"}"#)));

    let exec_ctx = controller.execution_context(GlobalProxyConfig::default());
    let vault = controller.vault_handle();
    let out = run_test_suite(
        &col_snapshot,
        script_scope,
        selection,
        &vault,
        &exec_ctx,
        &mock,
    )
    .await;
    let report_json = serde_json::to_string_pretty(&out.report).expect("serialize report");

    // Assert
    assert!(out.report.all_passed(), "report failed: {:?}", out.report);
    assert_eq!(out.report.total_cases, 1);
    assert_eq!(out.report.passed_cases, 1);
    assert_eq!(out.report.total_assertions, 4);
    assert!(!report_json.contains("top-secret-dsl-key"));
    let recorded = mock.recorded_requests();
    assert_eq!(recorded.len(), 2);
    assert_eq!(recorded[1].url(), "https://api.test/accounts/acc-99");
    assert_eq!(
        recorded[1]
            .headers()
            .iter()
            .find(|h| h.name() == "X-Api-Key")
            .map(|h| h.value()),
        Some("top-secret-dsl-key")
    );
}

/// Validates `specs/ui/workspace-ui.md` (UI-027).
#[tokio::test]
async fn ui_027_move_force_delete_clean_script_bypass_prune_and_collision_recovery() {
    use hopper_core::{
        CollectionStore, GlobalProxyConfig, HttpResponse, MockHttpExecutor, MoveDestination,
        ResponseTimings, TestCaseStatus, TreeNodeRef,
    };
    use hopper_scripting::run_test_suite;
    use hopper_storage::LocalCollectionStore;
    use hopper_ui::state::TreeMutationMode;
    use hopper_ui::views::UiAction;
    use hopper_ui::views::palette::build_palette_entries;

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

    // Arrange: unlocked workspace with two collections (`Accounts API` and `Archive API`),
    // open tabs, revealed secret auth, a Folder test referencing a child request, and a healthy
    // sibling request with inline assertions.
    let dir = tempfile::tempdir().expect("tempdir");
    let mut controller = WorkspaceController::new();
    controller
        .open_workspace(dir.path().to_path_buf())
        .await
        .expect("open workspace");
    controller
        .initialize_vault("ui-027-master-key")
        .await
        .expect("init vault");

    let accounts_id = controller
        .create_collection("Accounts API")
        .await
        .expect("create accounts");
    let archive_id = controller
        .create_collection("Archive API")
        .await
        .expect("create archive");

    let folder_id = controller
        .create_folder(accounts_id, None, "Accounts")
        .await
        .expect("create folder");
    let target_req_id = controller
        .create_request(
            accounts_id,
            Some(folder_id),
            "Get Account",
            HttpMethod::Get,
            "https://api.test/accounts/1",
        )
        .await
        .expect("create get account");
    let movable_req_id = controller
        .create_request(
            accounts_id,
            Some(folder_id),
            "Portable Check",
            HttpMethod::Get,
            "https://api.test/portable",
        )
        .await
        .expect("create portable");
    let healthy_req_id = controller
        .create_request(
            accounts_id,
            None,
            "Healthy Root",
            HttpMethod::Get,
            "https://api.test/health",
        )
        .await
        .expect("create healthy");

    // Add encrypted bearer token on `Portable Check` and reveal it so we verify re-keying on move.
    let movable_item = SelectedItem::Request {
        collection_id: accounts_id,
        request_id: movable_req_id,
    };
    controller.select_item(movable_item);
    controller
        .request_draft_mut(movable_req_id)
        .expect("movable draft")
        .auth = hopper_ui::state::AuthDraft::Bearer {
        token: hopper_ui::state::AuthValueDraft::NewSecret(SecretText::new(
            "portable-secret-token",
        )),
    };
    controller
        .save_request_draft(movable_req_id)
        .await
        .expect("save portable secret auth");
    controller
        .reveal_secret(SecretFieldKey::RequestAuth(accounts_id, movable_req_id))
        .await
        .expect("reveal portable auth");

    // Add inline assertion on `Healthy Root`.
    let healthy_item = SelectedItem::Request {
        collection_id: accounts_id,
        request_id: healthy_req_id,
    };
    controller.select_item(healthy_item);
    controller
        .request_draft_mut(healthy_req_id)
        .expect("healthy draft")
        .assertions
        .push(hopper_ui::state::AssertionRowDraft::default_status_200());
    controller
        .save_request_draft(healthy_req_id)
        .await
        .expect("save healthy assertion");

    // Author Folder DSL workflow referencing `Get Account`.
    let folder_item = SelectedItem::Folder {
        collection_id: accounts_id,
        folder_id,
    };
    controller.select_item(folder_item);
    controller
        .folder_draft_mut(folder_id)
        .expect("folder draft")
        .test_script = r#"
define account_flow(ctx)
  use 'Get Account'
  expect { code: 200 }
end

when account_flow
"#
    .to_owned();
    controller
        .save_folder_draft(folder_id)
        .await
        .expect("save folder flow");

    // Act 1: Command Palette exposes `Move ...` and does NOT show `Clean Up Broken Test References`
    // while the collection is healthy.
    controller.select_item(movable_item);
    let palette_before = build_palette_entries(&controller, true);
    assert!(palette_before.iter().any(|e| {
        matches!(
            e.action,
            UiAction::OpenMoveItemModal(cid, TreeNodeRef::Request(rid))
                if cid == accounts_id && rid == movable_req_id
        )
    }));
    assert!(
        !palette_before
            .iter()
            .any(|e| matches!(e.action, UiAction::OpenCleanupBrokenTestsModal(_))),
        "cleanup command must stay hidden when no broken references exist"
    );

    // Act 2: Dirty draft blocks move until saved; once saved, cross-collection move succeeds and
    // re-keys open tabs, selection, drafts, and revealed secrets to `Archive API`.
    controller
        .request_draft_mut(movable_req_id)
        .expect("movable draft")
        .description = "dirty before move".to_owned();
    let dest_archive = MoveDestination {
        collection_id: archive_id,
        folder_id: None,
        index: None,
    };
    assert!(
        controller
            .move_item(
                accounts_id,
                TreeNodeRef::Request(movable_req_id),
                dest_archive,
                TreeMutationMode::Strict,
            )
            .await
            .is_err(),
        "dirty item must be blocked from moving until saved or discarded"
    );
    controller
        .save_request_draft(movable_req_id)
        .await
        .expect("save before move");
    controller
        .move_item(
            accounts_id,
            TreeNodeRef::Request(movable_req_id),
            dest_archive,
            TreeMutationMode::Strict,
        )
        .await
        .expect("cross-collection move");

    assert_eq!(
        controller.selected(),
        Some(SelectedItem::Request {
            collection_id: archive_id,
            request_id: movable_req_id,
        })
    );
    assert_eq!(
        controller
            .request_draft(movable_req_id)
            .expect("moved draft")
            .collection_id,
        archive_id
    );
    assert_eq!(
        controller.revealed_secret(&SecretFieldKey::RequestAuth(archive_id, movable_req_id)),
        Some("portable-secret-token"),
        "revealed secret must be re-keyed to destination CollectionId"
    );
    assert!(
        controller
            .revealed_secret(&SecretFieldKey::RequestAuth(accounts_id, movable_req_id))
            .is_none()
    );
    assert!(!controller.is_item_dirty(folder_item));

    // Act 2b: Same-collection no-op move must NOT bump collection revision.
    let rev_before_noop = controller
        .find_collection(archive_id)
        .expect("archive")
        .revision();
    controller
        .move_item(
            archive_id,
            TreeNodeRef::Request(movable_req_id),
            MoveDestination {
                collection_id: archive_id,
                folder_id: None,
                index: None,
            },
            TreeMutationMode::Strict,
        )
        .await
        .expect("same-slot no-op move");
    assert_eq!(
        controller
            .find_collection(archive_id)
            .expect("archive")
            .revision(),
        rev_before_noop,
        "same-slot no-op move must not bump collection revision"
    );

    // Act 3: Force-delete `Get Account` while clean `folder_item` tab is open.
    let del_impact = controller
        .analyze_delete_item(accounts_id, TreeNodeRef::Request(target_req_id))
        .expect("delete impact");
    assert_eq!(del_impact.broken_test_refs.len(), 1);
    controller
        .delete_request_with_mode(accounts_id, target_req_id, TreeMutationMode::Force)
        .await
        .expect("force delete");

    // Clean ancestor Folder tab stays clean (immediately refreshed with missing UUID), while
    // unrelated healthy tabs report ZERO diagnostics (so Format DSL stays enabled), and
    // non-DSL edits on that broken Folder AND saves on unrelated `Healthy Root` still succeed!
    assert!(!controller.is_item_dirty(folder_item));
    assert_eq!(controller.collection_broken_test_count(accounts_id), 1);
    assert_eq!(
        controller.folder_broken_test_counts(accounts_id, folder_id),
        (1, 1)
    );
    assert_eq!(
        controller.collection_broken_test_counts(accounts_id),
        (0, 1)
    );
    assert!(
        controller.draft_script_diagnostics(healthy_item).is_empty(),
        "pre-existing broken folder test must not pollute unrelated healthy tab diagnostics"
    );
    assert!(
        !controller.draft_script_diagnostics(folder_item).is_empty(),
        "broken folder itself must still surface its own missing-UUID diagnostic"
    );

    // Also verify `PruneBroken` delete on a second item leaves Folder A's pre-existing broken test intact!
    let extra_folder_id = controller
        .create_folder(accounts_id, None, "Temp Folder")
        .await
        .expect("temp folder");
    let extra_req_id = controller
        .create_request(
            accounts_id,
            Some(extra_folder_id),
            "Temp Req",
            HttpMethod::Get,
            "https://api.test/temp",
        )
        .await
        .expect("temp req");
    let extra_folder_item = SelectedItem::Folder {
        collection_id: accounts_id,
        folder_id: extra_folder_id,
    };
    controller.select_item(extra_folder_item);
    controller
        .folder_draft_mut(extra_folder_id)
        .expect("temp folder draft")
        .test_script =
        "define temp_flow(ctx)\n  use 'Temp Req'\n  expect { code: 200 }\nend\nwhen temp_flow\n"
            .to_owned();
    controller
        .save_folder_draft(extra_folder_id)
        .await
        .expect("save temp folder flow");
    let prune_del_summary = controller
        .delete_request_with_mode(accounts_id, extra_req_id, TreeMutationMode::PruneBroken)
        .await
        .expect("prune-delete temp req")
        .expect("summary");
    assert_eq!(prune_del_summary.removed_cases.len(), 1);
    assert_eq!(prune_del_summary.removed_entrypoints.len(), 1);
    assert_eq!(
        controller.collection_broken_test_count(accounts_id),
        1,
        "scoped PruneBroken must preserve unrelated pre-existing Force-broken test in Accounts folder"
    );
    controller
        .delete_folder_with_mode(accounts_id, extra_folder_id, TreeMutationMode::Strict)
        .await
        .expect("clean up empty temp folder");

    controller
        .folder_draft_mut(folder_id)
        .expect("folder draft")
        .environment_overrides
        .push(EnvEntryDraft::new_plain("env_note", "updated-non-dsl"));
    controller.save_folder_draft(folder_id).await.expect(
        "non-DSL edit on folder with pre-existing broken test must succeed via clean-script bypass",
    );

    controller
        .request_draft_mut(healthy_req_id)
        .expect("healthy draft")
        .description = "unrelated edit".to_owned();
    controller
        .save_request_draft(healthy_req_id)
        .await
        .expect("unrelated request save must not be blocked by pre-existing broken folder test");

    // Act 4: Run full Collection suite via `prepare_collection_for_test_run_with_diagnostics` +
    // `run_test_suite`: healthy sibling passes while broken Folder case reports `Inconclusive`.
    let prepared = controller
        .prepare_collection_for_test_run_with_diagnostics(SelectedItem::Collection(accounts_id))
        .expect("prepare suite with clean-script bypass");
    assert!(prepared.preflight_inconclusive.is_empty());
    let mock = MockHttpExecutor::new();
    mock.push_response(Ok(json_resp(200, br#"{"ok":true}"#)));
    let exec_ctx = controller.execution_context(GlobalProxyConfig::default());
    let vault = controller.vault_handle();
    let out = run_test_suite(
        &prepared.collection,
        prepared.script_scope,
        prepared.selection,
        &vault,
        &exec_ctx,
        &mock,
    )
    .await;
    assert_eq!(out.report.total_cases, 2);
    assert_eq!(out.report.passed_cases, 1);
    assert_eq!(out.report.failed_cases, 0);
    assert_eq!(out.report.inconclusive_cases, 1);
    assert!(!out.report.all_passed());
    assert!(
        out.report
            .results
            .iter()
            .any(|r| r.name == "Healthy Root" && r.effective_status() == TestCaseStatus::Passed)
    );
    assert!(out.report.results.iter().any(|r| {
        r.name == "account_flow" && r.effective_status() == TestCaseStatus::Inconclusive
    }));

    // Act 5: Command Palette now surfaces `Clean Up Broken Test References`, and `prune_broken_tests`
    // cleans it cleanly.
    let palette_broken = build_palette_entries(&controller, true);
    assert!(palette_broken.iter().any(|e| {
        matches!(e.action, UiAction::OpenCleanupBrokenTestsModal(cid) if cid == accounts_id)
    }));
    let prune_summary = controller
        .prune_broken_tests(accounts_id)
        .await
        .expect("prune broken tests");
    assert_eq!(prune_summary.removed_cases.len(), 1);
    assert_eq!(prune_summary.removed_entrypoints.len(), 1);
    assert_eq!(controller.collection_broken_test_count(accounts_id), 0);

    // Act 6: Simulate a mid-move crash duplicate (`movable_req_id` present in both collections on
    // disk), reload workspace, assert collision warning, and verify deleting the stale copy in
    // `accounts_id` does NOT clobber the surviving draft in `archive_id`.
    let store = LocalCollectionStore::new(dir.path().to_path_buf());
    let mut accounts_disk = store.load(accounts_id).await.expect("load accounts");
    let dup_req = controller
        .find_collection(archive_id)
        .and_then(|c| c.find_request(movable_req_id))
        .expect("moved req")
        .clone();
    accounts_disk.add_request(dup_req);
    store.save(&accounts_disk).await.expect("save crash dup");

    controller
        .open_workspace(dir.path().to_path_buf())
        .await
        .expect("reload workspace");
    controller
        .unlock_vault("ui-027-master-key")
        .await
        .expect("re-unlock");
    assert!(
        controller
            .load_warnings()
            .iter()
            .any(|w| w.contains("Duplicate Request ID")),
        "reload must surface cross-collection duplicate ID warning: {:?}",
        controller.load_warnings()
    );

    let archive_movable = SelectedItem::Request {
        collection_id: archive_id,
        request_id: movable_req_id,
    };
    controller.select_item(archive_movable);
    controller
        .request_draft_mut(movable_req_id)
        .expect("archive draft")
        .description = "surviving edit in archive".to_owned();

    controller
        .delete_request_with_mode(accounts_id, movable_req_id, TreeMutationMode::Force)
        .await
        .expect("delete stale crash copy from accounts");
    assert_eq!(
        controller
            .request_draft(movable_req_id)
            .expect("surviving archive draft must not be clobbered")
            .description,
        "surviving edit in archive"
    );
    assert_eq!(
        controller
            .request_draft(movable_req_id)
            .expect("surviving archive draft")
            .collection_id,
        archive_id
    );
}

/// Validates `specs/ui/workspace-ui.md` (UI-028).
#[tokio::test]
async fn ui_028_locked_readonly_selectively_runs_public_requests_and_marks_secret_tests_inconclusive()
 {
    use hopper_core::{
        GlobalProxyConfig, HttpResponse, MockHttpExecutor, ResponseTimings, TestCaseStatus,
    };

    // Arrange
    let dir = tempdir().expect("temp dir");
    let mut controller = WorkspaceController::new();
    controller
        .open_workspace(dir.path().to_path_buf())
        .await
        .expect("open workspace");
    controller
        .initialize_vault("ui-028-master-key")
        .await
        .expect("init vault");

    let col_id = controller
        .create_collection("Locked Selective API")
        .await
        .expect("create collection");
    set_env_var(
        &mut controller,
        EnvScope::CollectionBase(col_id),
        "base_url",
        Some("https://selective.test".to_owned()),
        false,
    )
    .await
    .expect("set base_url");
    set_env_var(
        &mut controller,
        EnvScope::CollectionBase(col_id),
        "admin_token",
        Some("super-secret-admin-tok".to_owned()),
        true,
    )
    .await
    .expect("set admin_token");

    let public_req_id = controller
        .create_request(
            col_id,
            None,
            "Public Health",
            HttpMethod::Get,
            "{{base_url}}/health",
        )
        .await
        .expect("create public req");
    controller.select_item(SelectedItem::Request {
        collection_id: col_id,
        request_id: public_req_id,
    });
    {
        let draft = controller
            .request_draft_mut(public_req_id)
            .expect("public draft");
        draft.assertions = vec![AssertionRowDraft::default_status_200()];
    }
    controller
        .save_request_draft(public_req_id)
        .await
        .expect("save public req");

    let secret_req_id = controller
        .create_request(
            col_id,
            None,
            "Admin Panel",
            HttpMethod::Get,
            "{{base_url}}/admin",
        )
        .await
        .expect("create secret req");
    controller.select_item(SelectedItem::Request {
        collection_id: col_id,
        request_id: secret_req_id,
    });
    {
        let draft = controller
            .request_draft_mut(secret_req_id)
            .expect("secret draft");
        draft.headers = vec![hopper_core::KeyValueEntry::new(
            "Authorization",
            "Bearer {{admin_token}}",
        )];
        draft.assertions = vec![AssertionRowDraft::default_status_200()];
    }
    controller
        .save_request_draft(secret_req_id)
        .await
        .expect("save secret req");

    // Lock the vault -> LockedReadOnly mode.
    controller.lock_vault().await;
    assert_eq!(controller.vault_status(), VaultStatus::LockedReadOnly);

    // Act 1: Single-request execution plans while locked.
    let global_proxy = GlobalProxyConfig::default();
    let public_plan = controller
        .collect_execution_plan(col_id, public_req_id, &global_proxy)
        .await
        .expect("public request plan must succeed while vault is locked");
    let secret_err = controller
        .collect_execution_plan(col_id, secret_req_id, &global_proxy)
        .await
        .expect_err("secret-referencing request plan must fail while vault is locked");

    // Act 2: Run full collection test suite while locked.
    let prepared = controller
        .prepare_collection_for_test_run_with_diagnostics(SelectedItem::Collection(col_id))
        .expect("prepare suite while locked");
    let mock = MockHttpExecutor::new();
    mock.push_response(Ok(HttpResponse {
        status: 200,
        protocol: Some("HTTP/1.1".to_owned()),
        headers: vec![("content-type".to_owned(), "application/json".to_owned())],
        body: br#"{"status":"ok"}"#.to_vec(),
        remote_addr: None,
        tls_info: None,
        redirect_chain: Vec::new(),
        timings: ResponseTimings::default(),
        decoded_content_encoding: None,
        wire_body_len: None,
    }));
    let exec_ctx = controller.execution_context(global_proxy);
    let vault = controller.vault_handle();
    let out = hopper_scripting::run_test_suite(
        &prepared.collection,
        prepared.script_scope,
        prepared.selection,
        &vault,
        &exec_ctx,
        &mock,
    )
    .await;

    // Assert
    assert!(public_plan.env.get("admin_token").is_none());
    assert_eq!(
        public_plan
            .env
            .get("base_url")
            .and_then(hopper_core::ResolvedValue::as_str),
        Some("https://selective.test")
    );
    assert!(matches!(secret_err, UiError::WorkspaceLockedReadOnly));

    assert_eq!(out.report.total_cases, 2);
    assert_eq!(out.report.passed_cases, 1);
    assert_eq!(out.report.failed_cases, 0);
    assert_eq!(out.report.inconclusive_cases, 1);
    assert!(!out.report.all_passed());

    let public_res = out
        .report
        .results
        .iter()
        .find(|r| r.name == "Public Health")
        .expect("public result");
    let admin_res = out
        .report
        .results
        .iter()
        .find(|r| r.name == "Admin Panel")
        .expect("admin result");
    assert_eq!(public_res.effective_status(), TestCaseStatus::Passed);
    assert_eq!(admin_res.effective_status(), TestCaseStatus::Inconclusive);

    let recorded = mock.recorded_requests();
    assert_eq!(recorded.len(), 1);
    assert_eq!(recorded[0].url(), "https://selective.test/health");

    // Regression: OIDC discovery target resolution on a public issuer URL also uses selective
    // decryption and succeeds in LockedReadOnly mode despite unrelated Base secrets.
    let (resolved_issuer, _opts) = controller
        .resolve_oidc_discovery_target(
            &SecretFieldKey::CollectionAuth(col_id),
            "{{base_url}}/.well-known",
        )
        .await
        .expect("OIDC discovery on public template must succeed while locked");
    assert_eq!(resolved_issuer, "https://selective.test/.well-known");
}

/// Helper updating an environment variable strictly through the public draft + save workflow.
async fn set_env_var(
    controller: &mut WorkspaceController,
    scope: EnvScope,
    key: &str,
    value: Option<String>,
    is_secret: bool,
) -> Result<(), UiError> {
    let entry = if is_secret {
        EnvEntryDraft {
            key: key.to_owned(),
            persisted_key: None,
            value: EnvValueDraft::NewSecret(SecretText::new(value.unwrap_or_default())),
            enabled: true,
        }
    } else {
        EnvEntryDraft::new_plain(key, value.unwrap_or_default())
    };
    let prev_selected = controller.selected();
    let res = match scope {
        EnvScope::CollectionBase(col_id) => {
            controller.select_item(SelectedItem::Collection(col_id));
            if let Some(draft) = controller.collection_draft_mut(col_id) {
                if let Some(slot) = draft.base_environment.iter_mut().find(|e| e.key == key) {
                    *slot = entry;
                } else {
                    draft.base_environment.push(entry);
                }
            }
            let r = controller.save_collection_draft(col_id).await;
            if r.is_err() {
                controller.discard_collection_draft(col_id);
            }
            r
        }
        EnvScope::NamedEnvironment {
            collection_id,
            environment_id,
        } => {
            controller.select_item(SelectedItem::Collection(collection_id));
            if let Some(draft) = controller.collection_draft_mut(collection_id)
                && let Some(env_draft) = draft
                    .environments
                    .iter_mut()
                    .find(|e| e.id == environment_id)
            {
                if let Some(slot) = env_draft.entries.iter_mut().find(|e| e.key == key) {
                    *slot = entry;
                } else {
                    env_draft.entries.push(entry);
                }
            }
            let r = controller.save_collection_draft(collection_id).await;
            if r.is_err() {
                controller.discard_collection_draft(collection_id);
            }
            r
        }
        EnvScope::FolderOverride {
            collection_id,
            folder_id,
        } => {
            controller.select_item(SelectedItem::Folder {
                collection_id,
                folder_id,
            });
            if let Some(draft) = controller.folder_draft_mut(folder_id) {
                if let Some(slot) = draft
                    .environment_overrides
                    .iter_mut()
                    .find(|e| e.key == key)
                {
                    *slot = entry;
                } else {
                    draft.environment_overrides.push(entry);
                }
            }
            let r = controller.save_folder_draft(folder_id).await;
            if r.is_err() {
                controller.discard_folder_draft(collection_id, folder_id);
            }
            r
        }
    };
    if let Some(prev) = prev_selected {
        controller.select_item(prev);
    }
    res
}

/// Validates `specs/ui/workspace-ui.md` (UI-029).
#[tokio::test]
async fn ui_029_jwt_hmac_draft_signing_caching_fresh_mode_curl_and_lock_clearing() {
    // Arrange
    let dir = tempdir().expect("temp dir");
    let mut controller = WorkspaceController::new();
    controller
        .open_workspace(dir.path().to_path_buf())
        .await
        .expect("open workspace");
    controller
        .initialize_vault("jwt-ui-master-key")
        .await
        .expect("init vault");

    let col_id = controller
        .create_collection("Local Dev API")
        .await
        .expect("create collection");
    let req_id = controller
        .create_request(
            col_id,
            None,
            "Get Profile",
            HttpMethod::Get,
            "https://api.example.com/profile",
        )
        .await
        .expect("create request");

    controller.select_item(SelectedItem::Collection(col_id));
    {
        let col_draft = controller
            .collection_draft_mut(col_id)
            .expect("collection draft");
        col_draft
            .base_environment
            .push(EnvEntryDraft::new_plain("tenant", "contoso"));
        col_draft.auth = AuthDraft::JwtHmac {
            algorithm: hopper_core::JwtHmacAlgorithm::Hs256,
            secret: AuthValueDraft::NewSecret(hopper_core::SecretText::new(
                "ui-jwt-hmac-signing-secret-xyz",
            )),
            secret_encoding: hopper_core::JwtSecretEncoding::Utf8,
            issuer: "https://{{tenant}}.local".to_owned(),
            subject: "dev-user".to_owned(),
            audience: "dotnet-api".to_owned(),
            audience_as_array: true,
            ttl_seconds: 300,
            include_nbf: true,
            include_jti: true,
            fresh_token_per_request: false,
            custom_claims: vec![
                hopper_core::JwtCustomClaim::text("emp_id", "007"),
                hopper_core::JwtCustomClaim::json("roles", r#"["Admin"]"#),
            ],
        };
    }

    let col_auth_key = SecretFieldKey::CollectionAuth(col_id);

    // Act
    controller
        .save_collection_draft(col_id)
        .await
        .expect("save collection jwt draft");
    let disk_json = std::fs::read_to_string(dir.path().join(format!("{col_id}.json")))
        .expect("read collection json");

    let manually_signed = controller
        .refresh_jwt_token_for_scope(&col_auth_key)
        .await
        .expect("refresh jwt token");
    let cached_after_refresh = controller.cached_jwt_token_info(&col_auth_key);

    // Execute the inheriting child request via collect_execution_plan + execute_resolved_plan
    let ok_response = || hopper_core::HttpResponse {
        status: 200,
        protocol: Some("HTTP/1.1".to_owned()),
        headers: Vec::new(),
        body: b"ok".to_vec(),
        remote_addr: None,
        tls_info: None,
        redirect_chain: Vec::new(),
        timings: hopper_core::ResponseTimings::default(),
        decoded_content_encoding: None,
        wire_body_len: None,
    };
    let mock = hopper_core::MockHttpExecutor::new();
    mock.push_response(Ok(ok_response()));
    mock.push_response(Ok(ok_response()));
    mock.push_response(Ok(ok_response()));

    let plan1 = controller
        .collect_execution_plan(col_id, req_id, &hopper_core::GlobalProxyConfig::default())
        .await
        .expect("plan 1");
    let exec_ctx = controller.execution_context(hopper_core::GlobalProxyConfig::default());
    let _out1 = hopper_core::execute_resolved_plan(plan1, &exec_ctx, &mock).await;

    let exported_curl = controller
        .export_request_curl(col_id, req_id)
        .expect("export curl");

    // Toggle fresh_token_per_request = true in draft -> cached info must be None and every Send signs fresh
    {
        let col_draft = controller
            .collection_draft_mut(col_id)
            .expect("collection draft");
        if let AuthDraft::JwtHmac {
            fresh_token_per_request,
            ..
        } = &mut col_draft.auth
        {
            *fresh_token_per_request = true;
        }
    }
    let cached_when_fresh_mode = controller.cached_jwt_token_info(&col_auth_key);
    let plan2 = controller
        .collect_execution_plan(col_id, req_id, &hopper_core::GlobalProxyConfig::default())
        .await
        .expect("plan 2");
    let plan3 = controller
        .collect_execution_plan(col_id, req_id, &hopper_core::GlobalProxyConfig::default())
        .await
        .expect("plan 3");
    let _out2 = hopper_core::execute_resolved_plan(plan2, &exec_ctx, &mock).await;
    let _out3 = hopper_core::execute_resolved_plan(plan3, &exec_ctx, &mock).await;

    // Switch back to cached mode, verify explicit clear, re-cache, then verify lock_vault wipes it
    controller.discard_collection_draft(col_id);
    controller.clear_jwt_token_for_scope(&col_auth_key);
    let cached_after_clear = controller.cached_jwt_token_info(&col_auth_key);
    controller
        .refresh_jwt_token_for_scope(&col_auth_key)
        .await
        .expect("re-cache before lock");
    assert!(controller.cached_jwt_token_info(&col_auth_key).is_some());

    controller.lock_vault().await;
    let cached_after_lock = controller.cached_jwt_token_info(&col_auth_key);

    // Assert
    assert!(!disk_json.contains("ui-jwt-hmac-signing-secret-xyz"));
    assert!(!disk_json.contains("eyJhbGci"));
    assert!(cached_after_refresh.is_some());
    assert!(cached_when_fresh_mode.is_none());
    assert!(cached_after_clear.is_none());
    assert!(cached_after_lock.is_none());
    assert!(controller.jwt_cache().is_empty());

    let sent = mock.recorded_requests();
    assert_eq!(sent.len(), 3);
    let auth_val = |idx: usize| -> String {
        sent[idx]
            .headers()
            .iter()
            .find(|h| h.name().eq_ignore_ascii_case("Authorization"))
            .expect("Authorization header")
            .value()
            .to_owned()
    };
    // First send reused the manually refreshed cached JWT
    assert_eq!(auth_val(0), format!("Bearer {}", manually_signed.token()));
    // Fresh-per-request sends produced distinct JWTs (new jti each call)
    assert_ne!(auth_val(1), auth_val(2));
    assert!(auth_val(1).starts_with("Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."));

    assert!(exported_curl.contains("Authorization: Bearer [REDACTED]"));
    assert!(!exported_curl.contains("ui-jwt-hmac-signing-secret-xyz"));
    assert!(!exported_curl.contains(manually_signed.token()));
}
