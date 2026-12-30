//! Draft lifecycle, dirty checking, discard, and atomic encrypted persistence.

use std::collections::HashSet;

use hopper_core::{
    AuthConfig, AuthValue, Collection, CollectionId, CollectionStore, DomainError,
    EnvironmentEntry, EnvironmentId, FolderId, ProxyConfig, RequestId, ResolvedProxy, SecretVault,
    TestSuite,
};
use hopper_scripting::{
    ScriptDiagnostic, ScriptScope, compile_script, format_cases_and_entrypoints, format_suite,
    validate_collection_tests,
};

use super::super::drafts::{
    AuthDraft, AuthValueDraft, CollectionDraft, EnvEntryDraft, EnvValueDraft, FolderDraft,
    ProxyDraft, RequestDraft,
};
use super::{EnvScope, SecretFieldKey, SelectedItem, UiError, WorkspaceController};

impl WorkspaceController {
    pub(super) fn ensure_draft_for(&mut self, item: SelectedItem) {
        match item {
            SelectedItem::Collection(collection_id) => {
                if !self.collection_drafts.contains_key(&collection_id)
                    && let Some(col) = self.find_collection(collection_id)
                {
                    self.collection_drafts
                        .insert(collection_id, CollectionDraft::from_collection(col));
                }
            }
            SelectedItem::Folder {
                collection_id,
                folder_id,
            } => {
                if !self.folder_drafts.contains_key(&folder_id)
                    && let Some(col) = self.find_collection(collection_id)
                    && let Some(folder) = col.find_folder(folder_id)
                {
                    self.folder_drafts
                        .insert(folder_id, FolderDraft::from_folder(col, folder));
                }
            }
            SelectedItem::Request {
                collection_id,
                request_id,
            } => {
                if !self.request_drafts.contains_key(&request_id)
                    && let Some(col) = self.find_collection(collection_id)
                    && let Some(req) = col.find_request(request_id)
                {
                    self.request_drafts
                        .insert(request_id, RequestDraft::from_request(col, req));
                }
            }
        }
    }

    #[must_use]
    pub fn request_draft(&self, request_id: RequestId) -> Option<&RequestDraft> {
        self.request_drafts.get(&request_id)
    }

    pub fn request_draft_mut(&mut self, request_id: RequestId) -> Option<&mut RequestDraft> {
        self.request_drafts.get_mut(&request_id)
    }

    #[must_use]
    pub fn collection_draft(&self, collection_id: CollectionId) -> Option<&CollectionDraft> {
        self.collection_drafts.get(&collection_id)
    }

    pub fn collection_draft_mut(
        &mut self,
        collection_id: CollectionId,
    ) -> Option<&mut CollectionDraft> {
        self.collection_drafts.get_mut(&collection_id)
    }

    #[must_use]
    pub fn folder_draft(&self, folder_id: FolderId) -> Option<&FolderDraft> {
        self.folder_drafts.get(&folder_id)
    }

    pub fn folder_draft_mut(&mut self, folder_id: FolderId) -> Option<&mut FolderDraft> {
        self.folder_drafts.get_mut(&folder_id)
    }

    /// Returns `true` if `item` differs from its persisted snapshot.
    #[must_use]
    pub fn is_item_dirty(&self, item: SelectedItem) -> bool {
        match item {
            SelectedItem::Collection(id) => self
                .collection_drafts
                .get(&id)
                .zip(self.find_collection(id))
                .is_some_and(|(draft, saved)| draft.is_dirty(saved)),
            SelectedItem::Folder {
                collection_id,
                folder_id,
            } => self
                .folder_drafts
                .get(&folder_id)
                .zip(self.find_collection(collection_id))
                .and_then(|(draft, col)| {
                    col.find_folder(folder_id).map(|saved| (draft, col, saved))
                })
                .is_some_and(|(draft, col, saved)| draft.is_dirty(col, saved)),
            SelectedItem::Request {
                collection_id,
                request_id,
            } => self
                .request_drafts
                .get(&request_id)
                .zip(self.find_collection(collection_id))
                .and_then(|(draft, col)| {
                    col.find_request(request_id)
                        .map(|saved| (draft, col, saved))
                })
                .is_some_and(|(draft, col, saved)| draft.is_dirty(col, saved)),
        }
    }

    /// Returns total count of drafts that currently differ from their persisted snapshots.
    #[must_use]
    pub fn dirty_count(&self) -> usize {
        let dirty_reqs = self
            .request_drafts
            .values()
            .filter(|draft| {
                self.find_collection(draft.collection_id)
                    .and_then(|c| c.find_request(draft.request_id).map(|s| (c, s)))
                    .is_some_and(|(col, saved)| draft.is_dirty(col, saved))
            })
            .count();
        let dirty_cols = self
            .collection_drafts
            .values()
            .filter(|draft| {
                self.find_collection(draft.collection_id)
                    .is_some_and(|saved| draft.is_dirty(saved))
            })
            .count();
        let dirty_folders = self
            .folder_drafts
            .values()
            .filter(|draft| {
                self.find_collection(draft.collection_id)
                    .and_then(|c| c.find_folder(draft.folder_id).map(|s| (c, s)))
                    .is_some_and(|(col, saved)| draft.is_dirty(col, saved))
            })
            .count();
        dirty_reqs + dirty_cols + dirty_folders
    }

    /// Discards unsaved changes for a request draft by reloading from the persisted snapshot.
    pub fn discard_request_draft(&mut self, collection_id: CollectionId, request_id: RequestId) {
        if let Some(col) = self.find_collection(collection_id)
            && let Some(req) = col.find_request(request_id)
        {
            self.request_drafts
                .insert(request_id, RequestDraft::from_request(col, req));
        }
    }

    /// Discards unsaved changes for a collection draft.
    pub fn discard_collection_draft(&mut self, collection_id: CollectionId) {
        if let Some(col) = self.find_collection(collection_id) {
            self.collection_drafts
                .insert(collection_id, CollectionDraft::from_collection(col));
        }
    }

    /// Discards unsaved changes for a folder draft.
    pub fn discard_folder_draft(&mut self, collection_id: CollectionId, folder_id: FolderId) {
        if let Some(col) = self.find_collection(collection_id)
            && let Some(folder) = col.find_folder(folder_id)
        {
            self.folder_drafts
                .insert(folder_id, FolderDraft::from_folder(col, folder));
        }
    }

    /// Compiles the current draft DSL script for `item` and returns any live syntax, scoping,
    /// pre-flight rule, or cycle diagnostics (including parent-orphan warnings if a `define` case
    /// was renamed or removed while a parent still references it).
    #[must_use]
    pub fn draft_script_diagnostics(&self, item: SelectedItem) -> Vec<ScriptDiagnostic> {
        let Some(col) = self.find_collection(item.collection_id()) else {
            return Vec::new();
        };
        let (scope, compiled) = match item {
            SelectedItem::Collection(col_id) => {
                let Some(draft) = self.collection_drafts.get(&col_id) else {
                    return Vec::new();
                };
                (
                    ScriptScope::Collection,
                    compile_script(col, ScriptScope::Collection, &draft.test_script),
                )
            }
            SelectedItem::Folder { folder_id, .. } => {
                let Some(draft) = self.folder_drafts.get(&folder_id) else {
                    return Vec::new();
                };
                let scope = ScriptScope::Folder(folder_id);
                (scope, compile_script(col, scope, &draft.test_script))
            }
            SelectedItem::Request { request_id, .. } => {
                let Some(draft) = self.request_drafts.get(&request_id) else {
                    return Vec::new();
                };
                let scope = ScriptScope::Request(request_id);
                (scope, compile_request_dsl_script(col, request_id, draft))
            }
        };

        let suite = match compiled {
            Ok(suite) => suite,
            Err(diags) => return diags,
        };

        // Validate the whole collection with this candidate suite applied so renaming/deleting a
        // `define` helper immediately surfaces any orphaned parent `when` references.
        let mut candidate = col.clone();
        apply_suite_to_collection(&mut candidate, scope, suite);
        validate_collection_tests(&candidate)
    }

    /// Formats the active draft's DSL script into canonical Hopper Test DSL text when valid.
    pub fn format_draft_script(&mut self, item: SelectedItem) -> Result<(), UiError> {
        let col = self
            .find_collection(item.collection_id())
            .ok_or_else(|| UiError::InvalidInput("collection not found".to_owned()))?
            .clone();
        match item {
            SelectedItem::Collection(col_id) => {
                let draft = self.collection_drafts.get_mut(&col_id).ok_or_else(|| {
                    UiError::InvalidInput("collection draft not found".to_owned())
                })?;
                let suite = compile_script(&col, ScriptScope::Collection, &draft.test_script)
                    .map_err(format_script_diagnostics)?;
                draft.test_script = format_suite(&col, ScriptScope::Collection, &suite);
            }
            SelectedItem::Folder { folder_id, .. } => {
                let draft = self
                    .folder_drafts
                    .get_mut(&folder_id)
                    .ok_or_else(|| UiError::InvalidInput("folder draft not found".to_owned()))?;
                let scope = ScriptScope::Folder(folder_id);
                let suite = compile_script(&col, scope, &draft.test_script)
                    .map_err(format_script_diagnostics)?;
                draft.test_script = format_suite(&col, scope, &suite);
            }
            SelectedItem::Request { request_id, .. } => {
                let draft = self
                    .request_drafts
                    .get_mut(&request_id)
                    .ok_or_else(|| UiError::InvalidInput("request draft not found".to_owned()))?;
                let scope = ScriptScope::Request(request_id);
                let suite = compile_request_dsl_script(&col, request_id, draft)
                    .map_err(format_script_diagnostics)?;
                draft.test_script = format_cases_and_entrypoints(&col, scope, &suite);
            }
        }
        Ok(())
    }

    async fn encrypt_draft_auth_if_needed(
        &self,
        auth: &AuthDraft,
    ) -> Result<Option<AuthConfig>, UiError> {
        let Some(auth_input) = auth.to_auth_input_if_needed() else {
            return Ok(None);
        };
        self.ensure_secret_access()?;
        let service = self.workspace_service()?;
        Ok(Some(service.encrypt_auth(auth_input).await?))
    }

    pub(super) async fn persist_collection_mutation<F>(
        &mut self,
        collection_id: CollectionId,
        mutate: F,
    ) -> Result<(), UiError>
    where
        F: FnOnce(&mut Collection) -> Result<(), UiError>,
    {
        let store = self.collection_store()?;
        let mut collection = store.load(collection_id).await?;
        mutate(&mut collection)?;
        collection.bump_revision();
        store.save(&collection).await?;
        self.upsert_in_memory_collection(collection);
        Ok(())
    }

    /// Persists a dirty request draft atomically in a single write (encrypting any newly entered
    /// secret auth via [`WorkspaceService::encrypt_auth`] before writing).
    pub async fn save_request_draft(&mut self, request_id: RequestId) -> Result<(), UiError> {
        self.ensure_writable()?;
        let draft = self
            .request_drafts
            .get(&request_id)
            .cloned()
            .ok_or_else(|| UiError::InvalidInput("request draft not found".to_owned()))?;
        let inline_assertions = draft
            .validated_inline_assertions()
            .map_err(UiError::InvalidInput)?;
        let col_snapshot = self
            .find_collection(draft.collection_id)
            .ok_or_else(|| UiError::InvalidInput("collection not found".to_owned()))?;
        let mut compiled_suite = compile_request_dsl_script(col_snapshot, request_id, &draft)
            .map_err(format_script_diagnostics)?;
        compiled_suite.inline_assertions = inline_assertions;
        compiled_suite.inline_extractions = draft.preserved_extractions().to_vec();

        let mut candidate = col_snapshot.clone();
        apply_suite_to_collection(
            &mut candidate,
            ScriptScope::Request(request_id),
            compiled_suite.clone(),
        );
        let col_diags = validate_collection_tests(&candidate);
        if !col_diags.is_empty() {
            return Err(format_script_diagnostics(col_diags));
        }

        let encrypted_auth = self.encrypt_draft_auth_if_needed(&draft.auth).await?;
        let had_new_secret = encrypted_auth.is_some();

        self.persist_collection_mutation(draft.collection_id, |collection| {
            let target = collection.find_request_mut(request_id).ok_or_else(|| {
                UiError::InvalidInput("request not found in collection".to_owned())
            })?;
            draft.apply_non_secret_fields(target)?;
            target.set_tests(compiled_suite);
            if let Some(auth_cfg) = encrypted_auth {
                target.set_auth(auth_cfg);
            }
            Ok(())
        })
        .await?;

        if had_new_secret {
            self.revealed_secrets.remove(&SecretFieldKey::RequestAuth(
                draft.collection_id,
                request_id,
            ));
        }
        if let Some(updated_col) = self.find_collection(draft.collection_id)
            && let Some(updated_req) = updated_col.find_request(request_id)
        {
            self.request_drafts.insert(
                request_id,
                RequestDraft::from_request(updated_col, updated_req),
            );
        }
        Ok(())
    }

    async fn encrypt_env_entries_draft(
        &self,
        entries: &[EnvEntryDraft],
    ) -> Result<Vec<EnvironmentEntry>, UiError> {
        let mut seen_keys = HashSet::new();
        let mut out = Vec::with_capacity(entries.len());
        for row in entries {
            let key = row.key.trim();
            if key.is_empty() {
                return Err(UiError::Domain(DomainError::EmptyName {
                    entity: "environment variable key",
                }));
            }
            if !seen_keys.insert(key.to_owned()) {
                return Err(UiError::InvalidInput(format!(
                    "duplicate environment variable key '{key}'"
                )));
            }
            let mut entry = match &row.value {
                EnvValueDraft::Plain(raw) => {
                    let val = if raw.is_empty() {
                        None
                    } else {
                        Some(raw.clone())
                    };
                    EnvironmentEntry::plain(key, val)?
                }
                EnvValueDraft::ExistingSecret(existing) => {
                    EnvironmentEntry::secret(key, existing.clone())?
                }
                EnvValueDraft::NewSecret(secret) => {
                    self.ensure_secret_access()?;
                    let encrypted = if secret.expose().is_empty() {
                        None
                    } else {
                        Some(self.vault.encrypt(secret.expose()).await?)
                    };
                    EnvironmentEntry::secret(key, encrypted)?
                }
            };
            entry.set_enabled(row.enabled);
            out.push(entry);
        }
        Ok(out)
    }

    /// Persists a dirty collection draft atomically in a single write (encrypting any newly
    /// entered secret env vars and secret auth before writing).
    pub async fn save_collection_draft(
        &mut self,
        collection_id: CollectionId,
    ) -> Result<(), UiError> {
        self.ensure_writable()?;
        let draft = self
            .collection_drafts
            .get(&collection_id)
            .cloned()
            .ok_or_else(|| UiError::InvalidInput("collection draft not found".to_owned()))?;
        validate_proxy_draft_no_userinfo(&draft.proxy)?;
        let col_snapshot = self
            .find_collection(collection_id)
            .ok_or_else(|| UiError::InvalidInput("collection not found".to_owned()))?;
        let compiled_suite =
            compile_script(col_snapshot, ScriptScope::Collection, &draft.test_script)
                .map_err(format_script_diagnostics)?;
        let mut candidate = col_snapshot.clone();
        candidate.set_tests(compiled_suite.clone());
        let col_diags = validate_collection_tests(&candidate);
        if !col_diags.is_empty() {
            return Err(format_script_diagnostics(col_diags));
        }

        let encrypted_auth = self.encrypt_draft_auth_if_needed(&draft.auth).await?;
        let encrypted_proxy = self.encrypt_draft_proxy_if_needed(&draft.proxy).await?;
        let base_entries = self
            .encrypt_env_entries_draft(&draft.base_environment)
            .await?;
        let mut named_updates: Vec<(EnvironmentId, String, Vec<EnvironmentEntry>)> =
            Vec::with_capacity(draft.environments.len());
        for env_draft in &draft.environments {
            let entries = self.encrypt_env_entries_draft(&env_draft.entries).await?;
            named_updates.push((env_draft.id, env_draft.name.clone(), entries));
        }

        let had_new_secret =
            encrypted_auth.is_some() || encrypted_proxy.is_some() || draft.has_new_env_secrets();

        self.persist_collection_mutation(collection_id, |collection| {
            draft.apply_non_secret_fields(collection)?;
            collection.set_tests(compiled_suite);
            collection.set_base_environment(base_entries);
            for (env_id, env_name, entries) in named_updates {
                if let Some(env) = collection.find_environment_mut(env_id) {
                    env.rename(env_name)?;
                    env.set_entries(entries);
                }
            }
            if let Some(auth_cfg) = encrypted_auth {
                collection.set_auth(auth_cfg);
            }
            if let Some(proxy_cfg) = encrypted_proxy {
                collection.set_proxy(proxy_cfg);
            }
            Ok(())
        })
        .await?;

        if had_new_secret {
            self.revealed_secrets.retain(|k, _| match k {
                SecretFieldKey::CollectionAuth(id)
                | SecretFieldKey::CollectionProxyPassword(id) => *id != collection_id,
                SecretFieldKey::EnvVar {
                    scope:
                        EnvScope::CollectionBase(id)
                        | EnvScope::NamedEnvironment {
                            collection_id: id, ..
                        },
                    ..
                } => *id != collection_id,
                _ => true,
            });
        }
        if let Some(updated) = self.find_collection(collection_id) {
            self.collection_drafts
                .insert(collection_id, CollectionDraft::from_collection(updated));
        }
        Ok(())
    }

    /// Persists a dirty folder draft atomically in a single write (encrypting any newly entered
    /// secret env overrides and secret auth before writing).
    pub async fn save_folder_draft(&mut self, folder_id: FolderId) -> Result<(), UiError> {
        self.ensure_writable()?;
        let draft = self
            .folder_drafts
            .get(&folder_id)
            .cloned()
            .ok_or_else(|| UiError::InvalidInput("folder draft not found".to_owned()))?;
        let col_snapshot = self
            .find_collection(draft.collection_id)
            .ok_or_else(|| UiError::InvalidInput("collection not found".to_owned()))?;
        let folder_scope = ScriptScope::Folder(folder_id);
        let compiled_suite = compile_script(col_snapshot, folder_scope, &draft.test_script)
            .map_err(format_script_diagnostics)?;
        let mut candidate = col_snapshot.clone();
        apply_suite_to_collection(&mut candidate, folder_scope, compiled_suite.clone());
        let col_diags = validate_collection_tests(&candidate);
        if !col_diags.is_empty() {
            return Err(format_script_diagnostics(col_diags));
        }

        let encrypted_auth = self.encrypt_draft_auth_if_needed(&draft.auth).await?;
        let overrides = self
            .encrypt_env_entries_draft(&draft.environment_overrides)
            .await?;
        let had_new_secret = encrypted_auth.is_some() || draft.has_new_env_secrets();

        self.persist_collection_mutation(draft.collection_id, |collection| {
            let target = collection.find_folder_mut(folder_id).ok_or_else(|| {
                UiError::InvalidInput("folder not found in collection".to_owned())
            })?;
            draft.apply_non_secret_fields(target)?;
            target.set_tests(compiled_suite);
            target.set_environment_overrides(overrides);
            if let Some(auth_cfg) = encrypted_auth {
                target.set_auth(auth_cfg);
            }
            Ok(())
        })
        .await?;

        if had_new_secret {
            self.revealed_secrets.retain(|k, _| match k {
                SecretFieldKey::FolderAuth(cid, fid) => {
                    *cid != draft.collection_id || *fid != folder_id
                }
                SecretFieldKey::EnvVar {
                    scope:
                        EnvScope::FolderOverride {
                            collection_id: cid,
                            folder_id: fid,
                        },
                    ..
                } => *cid != draft.collection_id || *fid != folder_id,
                _ => true,
            });
        }
        if let Some(updated_col) = self.find_collection(draft.collection_id)
            && let Some(updated) = updated_col.find_folder(folder_id)
        {
            self.folder_drafts
                .insert(folder_id, FolderDraft::from_folder(updated_col, updated));
        }
        Ok(())
    }

    /// Persists all currently dirty collection, folder, and request drafts.
    pub async fn save_all_dirty(&mut self) -> Result<usize, UiError> {
        self.ensure_writable()?;
        let dirty_cols: Vec<CollectionId> = self
            .collection_drafts
            .iter()
            .filter(|(id, draft)| {
                self.find_collection(**id)
                    .is_some_and(|saved| draft.is_dirty(saved))
            })
            .map(|(id, _)| *id)
            .collect();
        let dirty_folders: Vec<FolderId> = self
            .folder_drafts
            .iter()
            .filter(|(id, draft)| {
                self.find_collection(draft.collection_id)
                    .and_then(|c| c.find_folder(**id).map(|s| (c, s)))
                    .is_some_and(|(col, saved)| draft.is_dirty(col, saved))
            })
            .map(|(id, _)| *id)
            .collect();
        let dirty_reqs: Vec<RequestId> = self
            .request_drafts
            .iter()
            .filter(|(id, draft)| {
                self.find_collection(draft.collection_id)
                    .and_then(|c| c.find_request(**id).map(|s| (c, s)))
                    .is_some_and(|(col, saved)| draft.is_dirty(col, saved))
            })
            .map(|(id, _)| *id)
            .collect();

        // Save bottom-up (Requests -> Folders -> Collections) so newly added `define` helpers in
        // Requests/Folders are persisted before parent Folder/Collection scripts referencing them.
        let mut saved = 0;
        for id in dirty_reqs {
            self.save_request_draft(id).await?;
            saved += 1;
        }
        for id in dirty_folders {
            self.save_folder_draft(id).await?;
            saved += 1;
        }
        for id in dirty_cols {
            self.save_collection_draft(id).await?;
            saved += 1;
        }
        Ok(saved)
    }

    async fn encrypt_draft_proxy_if_needed(
        &self,
        proxy: &ProxyDraft,
    ) -> Result<Option<ProxyConfig>, UiError> {
        let ProxyDraft::Manual {
            url,
            username,
            password: AuthValueDraft::NewSecret(secret),
            no_proxy,
        } = proxy
        else {
            return Ok(None);
        };
        self.ensure_secret_access()?;
        let enc = if secret.expose().is_empty() {
            None
        } else {
            Some(self.vault.encrypt(secret.expose()).await?)
        };
        Ok(Some(ProxyConfig::Manual {
            url: url.clone(),
            username: username.clone(),
            password: Some(AuthValue::Secret(enc)),
            no_proxy: no_proxy.clone(),
        }))
    }
}

fn validate_proxy_draft_no_userinfo(proxy: &ProxyDraft) -> Result<(), UiError> {
    let ProxyDraft::Manual { url, .. } = proxy else {
        return Ok(());
    };
    let trimmed = url.trim();
    if trimmed.is_empty() {
        return Ok(());
    }
    if !trimmed.contains("{{") {
        ResolvedProxy::parse(trimmed, None, None, "").map_err(UiError::InvalidInput)?;
        return Ok(());
    }
    // Even for templated proxy URLs (e.g. `http://user:pass@{{proxy_host}}`), reject `@` in the
    // authority segment so plaintext credentials cannot be persisted in collection JSON.
    if let Some((_, after_scheme)) = trimmed.split_once("://") {
        let authority = after_scheme.split(['/', '?', '#']).next().unwrap_or("");
        if authority.contains('@') {
            return Err(UiError::InvalidInput(
                "proxy URL must not contain embedded username/password credentials; use the Collection Proxy username & encrypted password fields instead".to_owned(),
            ));
        }
    }
    Ok(())
}

pub(super) fn compile_request_dsl_script(
    collection: &Collection,
    request_id: RequestId,
    draft: &RequestDraft,
) -> Result<TestSuite, Vec<ScriptDiagnostic>> {
    let suite = compile_script(
        collection,
        ScriptScope::Request(request_id),
        &draft.test_script,
    )?;
    if !suite.inline_assertions.is_empty() || !suite.inline_extractions.is_empty() {
        return Err(vec![ScriptDiagnostic {
            span: None,
            message: "Use the Assertions section above for inline request assertions; keep this DSL section for 'define ... end' cases and top-level 'when' entrypoints.".to_owned(),
        }]);
    }
    Ok(suite)
}

pub(super) fn apply_suite_to_collection(
    collection: &mut Collection,
    scope: ScriptScope,
    suite: TestSuite,
) {
    match scope {
        ScriptScope::Collection => collection.set_tests(suite),
        ScriptScope::Folder(fid) => {
            if let Some(folder) = collection.find_folder_mut(fid) {
                folder.set_tests(suite);
            }
        }
        ScriptScope::Request(rid) => {
            if let Some(req) = collection.find_request_mut(rid) {
                req.set_tests(suite);
            }
        }
    }
}

pub(super) fn format_script_diagnostics(diags: Vec<ScriptDiagnostic>) -> UiError {
    let joined = diags
        .into_iter()
        .map(|d| d.to_string())
        .collect::<Vec<_>>()
        .join("; ");
    UiError::InvalidInput(format!("Test DSL error: {joined}"))
}
