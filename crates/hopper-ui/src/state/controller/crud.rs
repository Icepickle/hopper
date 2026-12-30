//! Collection, folder, request, named environment, and cURL/collection import CRUD.

use super::super::drafts::NamedEnvDraft;
use super::execution::{find_ancestor_folder_ids, find_folder_path};
use super::{EnvScope, SecretFieldKey, SelectedItem, UiError, WorkspaceController};
use hopper_core::{
    ApiRequest, AuthConfig, AuthValue, Collection, CollectionId, CollectionStore, Environment,
    EnvironmentId, Folder, FolderId, HttpMethod, RequestId, SecretVault,
};
use hopper_import::ParsedCurlRequest;

impl WorkspaceController {
    /// Creates and persists a new collection in the open workspace.
    pub async fn create_collection(
        &mut self,
        name: impl Into<String>,
    ) -> Result<CollectionId, UiError> {
        self.ensure_writable()?;
        let collection = Collection::new(name)?;
        self.import_collection(collection).await
    }

    /// Persists an imported [`Collection`] (from OpenAPI or Hopper JSON) into the open workspace,
    /// activates its default environment, and selects it in the editor.
    pub async fn import_collection(
        &mut self,
        collection: Collection,
    ) -> Result<CollectionId, UiError> {
        self.ensure_writable()?;
        let id = collection.id();
        let default_env = collection.default_environment_id();
        let store = self.collection_store()?;
        store.save(&collection).await?;
        self.upsert_in_memory_collection(collection);
        self.active_environments.insert(id, default_env);
        self.select_item(SelectedItem::Collection(id));
        Ok(id)
    }

    /// Imports a parsed cURL request into `collection_id` (creating a new `"Imported cURL"`
    /// collection if `collection_id` is `None`), encrypting any extracted literal secret
    /// credential when the vault is unlocked and leaving it unset (`None`) otherwise.
    pub async fn import_curl_request(
        &mut self,
        collection_id: Option<CollectionId>,
        parent_folder_id: Option<FolderId>,
        mut parsed: ParsedCurlRequest,
    ) -> Result<(CollectionId, RequestId, Vec<String>), UiError> {
        self.ensure_writable()?;
        let col_id = match collection_id {
            Some(id) => id,
            None => self.create_collection("Imported cURL").await?,
        };

        if let Some(secret) = parsed.extracted_secret_auth.take() {
            if self.vault_status.secrets_unlocked() {
                let encrypted = self.vault.encrypt(secret.expose()).await?;
                let updated_auth = match parsed.request.auth().clone() {
                    AuthConfig::Bearer { .. } => AuthConfig::Bearer {
                        token: AuthValue::Secret(Some(encrypted)),
                    },
                    AuthConfig::Basic { username, .. } => AuthConfig::Basic {
                        username,
                        password: AuthValue::Secret(Some(encrypted)),
                    },
                    other => other,
                };
                parsed.request.set_auth(updated_auth);
            } else {
                parsed.warnings.push(
                    "Vault is not initialized; detected credential was left unset as a secret placeholder (initialize vault and enter it in Authentication)."
                        .to_owned(),
                );
            }
        }

        let request_id = parsed.request.id();
        let req_to_add = parsed.request;
        self.persist_collection_mutation(col_id, |collection| {
            match parent_folder_id {
                Some(folder_id) => {
                    let folder = collection.find_folder_mut(folder_id).ok_or_else(|| {
                        UiError::InvalidInput("parent folder not found".to_owned())
                    })?;
                    folder.add_request(req_to_add);
                }
                None => collection.add_request(req_to_add),
            }
            Ok(())
        })
        .await?;
        self.select_item(SelectedItem::Request {
            collection_id: col_id,
            request_id,
        });
        Ok((col_id, request_id, parsed.warnings))
    }

    /// Deletes a collection from disk and removes any open tabs, drafts, caches, and revealed secrets belonging to it.
    pub async fn delete_collection(&mut self, collection_id: CollectionId) -> Result<(), UiError> {
        self.ensure_writable()?;
        let store = self.collection_store()?;
        store.delete(collection_id).await?;
        self.active_environments.remove(&collection_id);
        self.execution_ctx.oauth2_cache.clear_all();
        self.execution_ctx
            .cookie_jar
            .clear_collection(collection_id);
        self.collections.retain(|c| c.id() != collection_id);
        self.prune_closed_items();
        Ok(())
    }

    /// Creates and persists a new folder under a collection root or parent folder.
    pub async fn create_folder(
        &mut self,
        collection_id: CollectionId,
        parent_folder_id: Option<FolderId>,
        name: impl Into<String>,
    ) -> Result<FolderId, UiError> {
        self.ensure_writable()?;
        let folder = Folder::new(name)?;
        let folder_id = folder.id();
        self.persist_collection_mutation(collection_id, |collection| {
            match parent_folder_id {
                Some(parent_id) => {
                    let parent = collection.find_folder_mut(parent_id).ok_or_else(|| {
                        UiError::InvalidInput("parent folder not found".to_owned())
                    })?;
                    parent.add_folder(folder);
                }
                None => collection.add_folder(folder),
            }
            Ok(())
        })
        .await?;
        self.select_item(SelectedItem::Folder {
            collection_id,
            folder_id,
        });
        Ok(folder_id)
    }

    /// Deletes a folder from a collection (blocked if a parent DSL script still references it).
    pub async fn delete_folder(
        &mut self,
        collection_id: CollectionId,
        folder_id: FolderId,
    ) -> Result<(), UiError> {
        self.ensure_writable()?;
        self.persist_collection_mutation(collection_id, |collection| {
            if collection.remove_folder(folder_id).is_none() {
                return Err(UiError::InvalidInput("folder not found".to_owned()));
            }
            let diags = hopper_scripting::validate_collection_tests(collection);
            if !diags.is_empty() {
                return Err(super::drafts::format_script_diagnostics(diags));
            }
            Ok(())
        })
        .await?;
        self.prune_closed_items();
        Ok(())
    }

    /// Duplicates `folder_id` (and all nested subfolders/requests with fresh UUIDs) as a sibling
    /// in the same parent folder or collection root, then opens the new folder.
    pub async fn duplicate_folder(
        &mut self,
        collection_id: CollectionId,
        folder_id: FolderId,
    ) -> Result<FolderId, UiError> {
        self.ensure_writable()?;
        let mut new_id = None;
        self.persist_collection_mutation(collection_id, |collection| {
            let duplicated = collection
                .find_folder(folder_id)
                .ok_or_else(|| UiError::InvalidInput("folder not found".to_owned()))?
                .duplicate();
            let dup_id = duplicated.id();
            let path = find_folder_path(collection, folder_id)
                .ok_or_else(|| UiError::InvalidInput("folder not found".to_owned()))?;
            if path.len() >= 2 {
                let parent_id = path[path.len() - 2];
                let parent = collection
                    .find_folder_mut(parent_id)
                    .ok_or_else(|| UiError::InvalidInput("parent folder not found".to_owned()))?;
                parent.add_folder(duplicated);
            } else {
                collection.add_folder(duplicated);
            }
            new_id = Some(dup_id);
            Ok(())
        })
        .await?;
        let dup_id = new_id.ok_or_else(|| UiError::InvalidInput("duplicate failed".to_owned()))?;
        self.select_item(SelectedItem::Folder {
            collection_id,
            folder_id: dup_id,
        });
        Ok(dup_id)
    }

    /// Creates and persists a new HTTP request under a collection root or folder.
    pub async fn create_request(
        &mut self,
        collection_id: CollectionId,
        parent_folder_id: Option<FolderId>,
        name: impl Into<String>,
        method: HttpMethod,
        url: impl Into<String>,
    ) -> Result<RequestId, UiError> {
        self.ensure_writable()?;
        let request = ApiRequest::new(name, method, url)?;
        let request_id = request.id();
        self.persist_collection_mutation(collection_id, |collection| {
            match parent_folder_id {
                Some(folder_id) => {
                    let folder = collection.find_folder_mut(folder_id).ok_or_else(|| {
                        UiError::InvalidInput("parent folder not found".to_owned())
                    })?;
                    folder.add_request(request);
                }
                None => collection.add_request(request),
            }
            Ok(())
        })
        .await?;
        self.select_item(SelectedItem::Request {
            collection_id,
            request_id,
        });
        Ok(request_id)
    }

    /// Deletes a request from a collection (blocked if a parent DSL script still references it).
    pub async fn delete_request(
        &mut self,
        collection_id: CollectionId,
        request_id: RequestId,
    ) -> Result<(), UiError> {
        self.ensure_writable()?;
        self.persist_collection_mutation(collection_id, |collection| {
            if collection.remove_request(request_id).is_none() {
                return Err(UiError::InvalidInput("request not found".to_owned()));
            }
            let diags = hopper_scripting::validate_collection_tests(collection);
            if !diags.is_empty() {
                return Err(super::drafts::format_script_diagnostics(diags));
            }
            Ok(())
        })
        .await?;
        self.request_drafts.remove(&request_id);
        self.last_validation.remove(&request_id);
        self.last_responses.remove(&request_id);
        self.prune_closed_items();
        Ok(())
    }

    /// Duplicates `request_id` (with a fresh [`RequestId`]) as a sibling in the same folder or
    /// collection root, then opens and selects the duplicated request.
    pub async fn duplicate_request(
        &mut self,
        collection_id: CollectionId,
        request_id: RequestId,
    ) -> Result<RequestId, UiError> {
        self.ensure_writable()?;
        let mut new_id = None;
        self.persist_collection_mutation(collection_id, |collection| {
            let duplicated = collection
                .find_request(request_id)
                .ok_or_else(|| UiError::InvalidInput("request not found".to_owned()))?
                .duplicate();
            let dup_id = duplicated.id();
            let ancestors = find_ancestor_folder_ids(collection, request_id)
                .ok_or_else(|| UiError::InvalidInput("request not found".to_owned()))?;
            if let Some(&parent_id) = ancestors.last() {
                let parent = collection
                    .find_folder_mut(parent_id)
                    .ok_or_else(|| UiError::InvalidInput("parent folder not found".to_owned()))?;
                parent.add_request(duplicated);
            } else {
                collection.add_request(duplicated);
            }
            new_id = Some(dup_id);
            Ok(())
        })
        .await?;
        let dup_id = new_id.ok_or_else(|| UiError::InvalidInput("duplicate failed".to_owned()))?;
        self.select_item(SelectedItem::Request {
            collection_id,
            request_id: dup_id,
        });
        Ok(dup_id)
    }

    /// Adds a named environment (e.g., `Dev`, `QA`, `Prod`) to a collection.
    pub async fn create_named_environment(
        &mut self,
        collection_id: CollectionId,
        name: impl Into<String>,
    ) -> Result<EnvironmentId, UiError> {
        self.ensure_writable()?;
        let env = Environment::new(name)?;
        let env_id = env.id();
        let env_draft = NamedEnvDraft::from_environment(&env);
        self.persist_collection_mutation(collection_id, |collection| {
            collection.add_environment(env);
            Ok(())
        })
        .await?;
        if let Some(col_draft) = self.collection_drafts.get_mut(&collection_id) {
            col_draft.environments.push(env_draft);
        }
        Ok(env_id)
    }

    /// Removes a named environment from a collection.
    pub async fn delete_named_environment(
        &mut self,
        collection_id: CollectionId,
        environment_id: EnvironmentId,
    ) -> Result<(), UiError> {
        self.ensure_writable()?;
        self.persist_collection_mutation(collection_id, |collection| {
            collection.remove_environment(environment_id);
            Ok(())
        })
        .await?;
        if self.active_environment(collection_id) == Some(environment_id) {
            self.active_environments.insert(collection_id, None);
        }
        self.revealed_secrets.retain(|k, _| {
            !matches!(
                k,
                SecretFieldKey::EnvVar {
                    scope: EnvScope::NamedEnvironment {
                        collection_id: cid,
                        environment_id: eid,
                    },
                    ..
                } if *cid == collection_id && *eid == environment_id
            )
        });
        if let Some(col_draft) = self.collection_drafts.get_mut(&collection_id) {
            col_draft.environments.retain(|e| e.id != environment_id);
        }
        Ok(())
    }

    /// Sets or clears the collection's default named environment.
    pub async fn set_default_environment(
        &mut self,
        collection_id: CollectionId,
        environment_id: Option<EnvironmentId>,
    ) -> Result<(), UiError> {
        self.ensure_writable()?;
        self.persist_collection_mutation(collection_id, |collection| {
            collection.set_default_environment(environment_id)?;
            Ok(())
        })
        .await?;
        self.active_environments
            .insert(collection_id, environment_id);
        Ok(())
    }
}
