//! Validation, execution input collection, proxy/OAuth2 resolution, and cascading env layers.

use std::collections::{BTreeMap, HashSet};
use std::time::Duration;

use hopper_core::{
    AssertionRule, Collection, CollectionId, DEFAULT_JWT_EXPIRY_SKEW, EnvironmentSelection, Folder,
    FolderId, GlobalProxyConfig, HttpExecutionOptions, JwtClaimValueType, JwtMetadataKey,
    OAuth2ClientAuthMethod, OidcDiscoveryDocument, PreparedHttpRequest, ProxyResolutionError,
    QueuedInlineRequestTest, RequestId, RequestOptionsOverrides, ResolvedAuth, ResolvedAuthValue,
    ResolvedEnvironment, ResolvedJwtClaim, ResolvedJwtHmacConfig, ResolvedOAuth2ClientCredentials,
    ResolvedProxy, ResolvedRequestPlan, ResolvedValue, SecretVault, ServiceError, SignedJwtToken,
    TestCaseRunResult, TestCaseStatus, ValidationIssue, acquire_jwt_hmac_token,
    collect_auth_template_references, collect_bottom_up_inline_request_tests,
    collect_options_template_references, collect_proxy_template_references,
    collect_request_execution_template_references, collect_template_references,
    compute_jwt_metadata_key, expand_jwt_hmac_config, expand_oauth2_client_credentials,
    expand_referenced_plain_keys, expand_template, extract_url_scheme,
    prepare_request_with_options, resolve_execution_options_for_chain, resolve_manual_proxy,
    resolve_target_scheme_from_env, validate_request_with_options,
};

/// Prepared snapshot for a bottom-up test suite execution, including any pre-flight
/// `Inconclusive` results for dirty drafts whose DSL failed to compile.
#[derive(Debug, Clone)]
pub struct PreparedTestRun {
    pub scope_title: String,
    pub collection: Collection,
    pub script_scope: hopper_scripting::ScriptScope,
    pub selection: EnvironmentSelection,
    pub preflight_inconclusive: Vec<TestCaseRunResult>,
}

use super::super::drafts::{AuthDraft, AuthValueDraft, EnvEntryDraft, EnvValueDraft, ProxyDraft};
use super::super::preview::VariableSourceLayer;
use super::{ExecutionInputs, SecretFieldKey, SelectedItem, UiError, WorkspaceController};

impl WorkspaceController {
    /// Resolves the effective outbound [`ResolvedProxy`] for `request_id`:
    /// Collection `Manual` (expanding `{{env}}` templates + decrypting vault password) ->
    /// Collection `Direct` (`None`) -> Collection `Inherit` (`app_default_proxy`).
    pub async fn resolve_effective_proxy_for_request(
        &self,
        collection_id: CollectionId,
        request_id: RequestId,
        app_default_proxy: Option<ResolvedProxy>,
    ) -> Result<Option<ResolvedProxy>, UiError> {
        let collection = self
            .collection_with_runtime_drafts(collection_id, request_id)
            .ok_or_else(|| UiError::InvalidInput("collection not found".to_owned()))?;
        let env = self
            .resolve_env_with_drafts(&collection, request_id)
            .await?;
        let proxy_draft = self
            .collection_drafts
            .get(&collection.id())
            .map(|d| d.proxy.clone())
            .unwrap_or_else(|| ProxyDraft::from_proxy_config(collection.proxy()));

        match proxy_draft {
            ProxyDraft::Inherit => Ok(app_default_proxy),
            other => self.resolve_non_inherit_proxy_draft(other, &env).await,
        }
    }

    /// Resolves the effective outbound [`ResolvedProxy`] for an OAuth2/OIDC auth scope
    /// (`CollectionAuth`, `FolderAuth`, or `RequestAuth`), applying the same Collection override
    /// → App Default cascade as regular HTTP requests and only evaluating `global_proxy` when
    /// inheriting.
    pub async fn resolve_effective_proxy_for_scope(
        &self,
        target: &SecretFieldKey,
        global_proxy: &GlobalProxyConfig,
        target_url: &str,
    ) -> Result<Option<ResolvedProxy>, UiError> {
        let (collection, env, _) = self.resolve_scope_env_and_options(target, &[]).await?;
        let scheme = extract_url_scheme(target_url);
        self.resolve_proxy_with_global(&collection, &env, global_proxy, &scheme)
            .await
    }

    async fn resolve_proxy_with_global(
        &self,
        collection: &Collection,
        env: &ResolvedEnvironment,
        global_proxy: &GlobalProxyConfig,
        target_scheme: &str,
    ) -> Result<Option<ResolvedProxy>, UiError> {
        let proxy_draft = self
            .collection_drafts
            .get(&collection.id())
            .map(|d| d.proxy.clone())
            .unwrap_or_else(|| ProxyDraft::from_proxy_config(collection.proxy()));

        match proxy_draft {
            ProxyDraft::Inherit => global_proxy
                .resolve_for_scheme(target_scheme)
                .map_err(|err| {
                    UiError::InvalidInput(format!("Invalid default proxy in Settings: {err}"))
                }),
            other => self.resolve_non_inherit_proxy_draft(other, env).await,
        }
    }

    async fn resolve_non_inherit_proxy_draft(
        &self,
        proxy_draft: ProxyDraft,
        env: &ResolvedEnvironment,
    ) -> Result<Option<ResolvedProxy>, UiError> {
        match proxy_draft {
            ProxyDraft::Inherit | ProxyDraft::Direct => Ok(None),
            ProxyDraft::Manual {
                url,
                username,
                password,
                no_proxy,
            } => {
                let resolved_pw = self.resolve_auth_value_draft(&password).await?;
                resolve_manual_proxy(&url, &username, resolved_pw, &no_proxy, env).map_err(|err| {
                    match err {
                        ProxyResolutionError::Vault(v) => UiError::Service(ServiceError::Vault(v)),
                        ProxyResolutionError::Validation(issues) => {
                            UiError::Service(ServiceError::Validation(issues))
                        }
                        ProxyResolutionError::InvalidProxy(msg) => UiError::InvalidInput(msg),
                    }
                })
            }
        }
    }

    /// Returns `(remaining_ttl, scope)` if a valid OAuth2 access token is currently cached in
    /// memory for the OAuth2 Client Credentials auth draft at `target`.
    #[must_use]
    pub fn cached_oauth2_token_info(
        &self,
        target: &SecretFieldKey,
    ) -> Option<(Option<Duration>, Option<String>)> {
        let (token_url, client_id, scope, client_auth) =
            self.preview_oauth2_cache_metadata(target)?;
        let token = self.execution_ctx.oauth2_cache.get_valid_by_metadata(
            &token_url,
            &client_id,
            scope.as_deref(),
            client_auth,
        )?;
        Some((token.remaining_ttl(), token.scope().map(str::to_owned)))
    }

    /// Clears the cached OAuth2 token matching `target` (or clears the cache if templated keys
    /// cannot be preview-resolved).
    pub fn clear_oauth2_token_for_scope(&self, target: &SecretFieldKey) {
        if let Some((token_url, client_id, scope, client_auth)) =
            self.preview_oauth2_cache_metadata(target)
        {
            self.execution_ctx.oauth2_cache.remove_by_metadata(
                &token_url,
                &client_id,
                scope.as_deref(),
                client_auth,
            );
        } else {
            self.execution_ctx.oauth2_cache.clear_all();
        }
    }

    /// Returns remaining lifetime if a valid locally-signed JWT (HMAC) token is currently cached
    /// in memory for `target`. Always returns `None` when `fresh_token_per_request` is enabled.
    #[must_use]
    pub fn cached_jwt_token_info(&self, target: &SecretFieldKey) -> Option<Duration> {
        let (meta_key, skew_secs) = self.preview_jwt_cache_metadata(target)?;
        self.execution_ctx
            .jwt_cache
            .remaining_ttl_by_metadata(&meta_key, skew_secs)
    }

    /// Clears the cached JWT (HMAC) token matching `target` (or clears the cache if templated
    /// claims cannot be preview-resolved).
    pub fn clear_jwt_token_for_scope(&self, target: &SecretFieldKey) {
        if let Some((meta_key, _)) = self.preview_jwt_cache_metadata(target) {
            self.execution_ctx.jwt_cache.remove_by_metadata(&meta_key);
        } else {
            self.execution_ctx.jwt_cache.clear_all();
        }
    }

    /// Applies discovered OIDC endpoints (`token_endpoint` and preferred client auth method)
    /// into the active Collection, Folder, or Request auth draft for `target`.
    pub fn apply_oidc_discovery_to_draft(
        &mut self,
        target: &SecretFieldKey,
        doc: &OidcDiscoveryDocument,
    ) {
        let preferred_auth = doc.preferred_client_auth_method();
        let auth_mut = match target {
            SecretFieldKey::CollectionAuth(col_id) => {
                self.ensure_draft_for(SelectedItem::Collection(*col_id));
                self.collection_drafts.get_mut(col_id).map(|d| &mut d.auth)
            }
            SecretFieldKey::FolderAuth(col_id, folder_id) => {
                self.ensure_draft_for(SelectedItem::Folder {
                    collection_id: *col_id,
                    folder_id: *folder_id,
                });
                self.folder_drafts.get_mut(folder_id).map(|d| &mut d.auth)
            }
            SecretFieldKey::RequestAuth(col_id, request_id) => {
                self.ensure_draft_for(SelectedItem::Request {
                    collection_id: *col_id,
                    request_id: *request_id,
                });
                self.request_drafts.get_mut(request_id).map(|d| &mut d.auth)
            }
            SecretFieldKey::EnvVar { .. } | SecretFieldKey::CollectionProxyPassword(_) => None,
        };

        if let Some(AuthDraft::OAuth2ClientCredentials {
            token_url,
            client_auth,
            ..
        }) = auth_mut
        {
            *token_url = doc.token_endpoint.clone();
            *client_auth = preferred_auth;
        }
    }

    /// Resolves template variables inside `raw_issuer` and inherits HTTP execution options
    /// (`verify_tls`, `timeout_ms`) for an OIDC Discovery request from `target`.
    pub async fn resolve_oidc_discovery_target(
        &self,
        target: &SecretFieldKey,
        raw_issuer: &str,
    ) -> Result<(String, HttpExecutionOptions), UiError> {
        let (collection, env, options) = self
            .resolve_scope_env_and_options(target, &[raw_issuer])
            .await?;
        let _ = collection;
        let mut issues = Vec::new();
        let expanded = expand_template(raw_issuer, "auth:oidc.issuer_url", &env, &mut issues);
        if !issues.is_empty() {
            return Err(UiError::Service(ServiceError::Validation(issues)));
        }
        Ok((expanded.value.trim().to_owned(), options))
    }

    /// Resolves and validates OAuth2 Client Credentials configured on `target` (including
    /// unsaved draft edits, environment templates, and inherited execution options) for a
    /// manual token fetch/refresh.
    pub async fn resolve_oauth2_credentials_for_scope(
        &self,
        target: &SecretFieldKey,
    ) -> Result<ResolvedOAuth2ClientCredentials, UiError> {
        let (collection, env, options) = self.resolve_scope_env_and_options(target, &[]).await?;
        let draft = self.auth_draft_for_target(&collection, target)?;

        let resolved_auth = self.resolve_auth_draft(&draft).await?;
        expand_oauth2_client_credentials(&resolved_auth, &env, options)
            .map_err(|issues| UiError::Service(ServiceError::Validation(issues)))?
            .ok_or_else(|| {
                UiError::InvalidInput(
                    "Selected authentication mode is not OAuth2 Client Credentials.".to_owned(),
                )
            })
    }

    /// Resolves and validates JWT (HMAC) configuration on `target` (including unsaved draft edits
    /// and environment templates) for local signing.
    pub async fn resolve_jwt_hmac_for_scope(
        &self,
        target: &SecretFieldKey,
    ) -> Result<ResolvedJwtHmacConfig, UiError> {
        let (collection, env, _) = self.resolve_scope_env_and_options(target, &[]).await?;
        let draft = self.auth_draft_for_target(&collection, target)?;

        let resolved_auth = self.resolve_auth_draft(&draft).await?;
        expand_jwt_hmac_config(&resolved_auth, &env)
            .map_err(|issues| UiError::Service(ServiceError::Validation(issues)))?
            .ok_or_else(|| {
                UiError::InvalidInput("Selected authentication mode is not JWT (HMAC).".to_owned())
            })
    }

    /// Signs and caches a fresh JWT (HMAC) token in memory for `target` (or signs without caching
    /// when `fresh_token_per_request` is enabled).
    pub async fn refresh_jwt_token_for_scope(
        &self,
        target: &SecretFieldKey,
    ) -> Result<SignedJwtToken, UiError> {
        let cfg = self.resolve_jwt_hmac_for_scope(target).await?;
        acquire_jwt_hmac_token(&cfg, &self.execution_ctx.jwt_cache, true)
            .map_err(|err| UiError::InvalidInput(format!("JWT signing error: {err}")))
    }

    fn auth_draft_for_target(
        &self,
        collection: &Collection,
        target: &SecretFieldKey,
    ) -> Result<AuthDraft, UiError> {
        match target {
            SecretFieldKey::CollectionAuth(col_id) => Ok(self
                .collection_drafts
                .get(col_id)
                .map(|d| d.auth.clone())
                .unwrap_or_else(|| AuthDraft::from_auth_config(collection.auth()))),
            SecretFieldKey::FolderAuth(_, folder_id) => self
                .folder_drafts
                .get(folder_id)
                .map(|d| d.auth.clone())
                .or_else(|| {
                    collection
                        .find_folder(*folder_id)
                        .map(|f| AuthDraft::from_auth_config(f.auth()))
                })
                .ok_or_else(|| UiError::InvalidInput("folder not found".to_owned())),
            SecretFieldKey::RequestAuth(_, request_id) => self
                .effective_auth_draft(collection, *request_id)
                .ok_or_else(|| UiError::InvalidInput("request not found".to_owned())),
            SecretFieldKey::EnvVar { .. } | SecretFieldKey::CollectionProxyPassword(_) => {
                Err(UiError::InvalidInput(
                    "Auth credentials cannot be resolved for this field".to_owned(),
                ))
            }
        }
    }

    /// Runs pre-flight validation against the request (including unsaved draft edits if present)
    /// using the active named environment for `collection_id` without reading local multipart
    /// upload file bytes into RAM.
    pub async fn validate_request(
        &mut self,
        collection_id: CollectionId,
        request_id: RequestId,
    ) -> Result<Vec<ValidationIssue>, UiError> {
        let inputs = self
            .collect_execution_inputs(collection_id, request_id)
            .await?;
        let option_refs: Vec<&RequestOptionsOverrides> = inputs.options_chain.iter().collect();
        let issues =
            validate_request_with_options(&inputs.request, &inputs.env, &inputs.auth, &option_refs);
        self.last_validation.insert(request_id, issues.clone());
        Ok(issues)
    }

    /// Collects resolved request, environment, auth, and cascading options on the UI thread
    /// without reading multipart upload file bytes from disk, so final preparation can run inside
    /// a background blocking task.
    pub async fn collect_execution_inputs(
        &self,
        collection_id: CollectionId,
        request_id: RequestId,
    ) -> Result<ExecutionInputs, UiError> {
        let collection = self
            .collection_with_runtime_drafts(collection_id, request_id)
            .ok_or_else(|| UiError::InvalidInput("collection not found".to_owned()))?;
        let env = self
            .resolve_env_with_drafts(&collection, request_id)
            .await?;
        let auth = self
            .resolve_effective_auth_with_drafts(&collection, request_id)
            .await?;
        let request = collection
            .find_request(request_id)
            .ok_or_else(|| UiError::InvalidInput("request not found".to_owned()))?
            .clone();
        let options_chain = collection
            .request_options_chain(request_id)
            .ok_or_else(|| UiError::InvalidInput("request not found".to_owned()))?
            .into_iter()
            .cloned()
            .collect();

        Ok(ExecutionInputs {
            request,
            env,
            auth,
            options_chain,
        })
    }

    /// Collects a [`ResolvedRequestPlan`] (including active drafts and layered proxy resolution)
    /// ready to pass to [`hopper_core::execute_resolved_plan`] off the UI thread.
    pub async fn collect_execution_plan(
        &self,
        collection_id: CollectionId,
        request_id: RequestId,
        global_proxy: &GlobalProxyConfig,
    ) -> Result<ResolvedRequestPlan, UiError> {
        let collection = self
            .collection_with_runtime_drafts(collection_id, request_id)
            .ok_or_else(|| UiError::InvalidInput("collection not found".to_owned()))?;
        let env = self
            .resolve_env_with_drafts(&collection, request_id)
            .await?;
        let auth = self
            .resolve_effective_auth_with_drafts(&collection, request_id)
            .await?;
        let request = collection
            .find_request(request_id)
            .ok_or_else(|| UiError::InvalidInput("request not found".to_owned()))?
            .clone();
        let options_chain = collection
            .request_options_chain(request_id)
            .ok_or_else(|| UiError::InvalidInput("request not found".to_owned()))?
            .into_iter()
            .cloned()
            .collect();

        let target_scheme = resolve_target_scheme_from_env(request.url(), &env);
        let proxy = self
            .resolve_proxy_with_global(&collection, &env, global_proxy, &target_scheme)
            .await?;

        Ok(ResolvedRequestPlan {
            collection_id,
            request,
            env,
            auth,
            options_chain,
            proxy,
            collection_inherits_global_proxy: self.collection_inherits_default_proxy(collection_id),
            cookie_jar_enabled: self.is_cookie_jar_enabled(collection_id),
        })
    }

    /// Returns validated inline [`AssertionRule`]s for `request_id` (respecting active unsaved
    /// draft edits).
    pub fn request_inline_assertions(
        &self,
        collection_id: CollectionId,
        request_id: RequestId,
    ) -> Result<Vec<AssertionRule>, UiError> {
        if let Some(draft) = self.request_drafts.get(&request_id) {
            return draft
                .validated_inline_assertions()
                .map_err(UiError::InvalidInput);
        }
        let req = self
            .find_collection(collection_id)
            .and_then(|c| c.find_request(request_id))
            .ok_or_else(|| UiError::InvalidInput("request not found".to_owned()))?;
        Ok(req.tests().inline_assertions.clone())
    }

    /// Collects a bottom-up batch of [`QueuedInlineRequestTest`] items for `item` (Collection,
    /// Folder, or Request), overlaying active drafts and decrypting environments/auth/proxies on
    /// the caller's thread so execution and assertion evaluation run off the UI thread.
    pub async fn collect_test_run_queue(
        &self,
        item: SelectedItem,
        global_proxy: &GlobalProxyConfig,
    ) -> Result<(String, Vec<QueuedInlineRequestTest>), UiError> {
        let col_id = item.collection_id();
        let mut collection = self
            .find_collection(col_id)
            .ok_or_else(|| UiError::InvalidInput("collection not found".to_owned()))?
            .clone();

        let (scope_title, folder_id, request_id) = match item {
            SelectedItem::Collection(_) => {
                (format!("Collection: {}", collection.name()), None, None)
            }
            SelectedItem::Folder { folder_id, .. } => {
                let name = collection
                    .find_folder(folder_id)
                    .map(|f| f.name().to_owned())
                    .ok_or_else(|| UiError::InvalidInput("folder not found".to_owned()))?;
                (format!("Folder: {name}"), Some(folder_id), None)
            }
            SelectedItem::Request { request_id, .. } => {
                let name = collection
                    .find_request(request_id)
                    .map(|r| r.name().to_owned())
                    .ok_or_else(|| UiError::InvalidInput("request not found".to_owned()))?;
                (format!("Request: {name}"), None, Some(request_id))
            }
        };

        // Overlay active request drafts within the target scope so newly edited inline assertions
        // are discovered and validated without unrelated drafts blocking this run.
        for (&req_id, req_draft) in &self.request_drafts {
            if req_draft.collection_id != col_id {
                continue;
            }
            let in_scope = match (folder_id, request_id) {
                (_, Some(target_req)) => req_id == target_req,
                (Some(target_folder), None) => collection
                    .find_folder(target_folder)
                    .is_some_and(|f| f.find_request(req_id).is_some()),
                (None, None) => true,
            };
            if in_scope && let Some(req) = collection.find_request_mut(req_id) {
                req_draft
                    .validated_inline_assertions()
                    .map_err(|err| UiError::InvalidInput(format!("'{}': {err}", req_draft.name)))?;
                req_draft.apply_runtime_fields(req);
            }
        }

        let targets = collect_bottom_up_inline_request_tests(&collection, folder_id, request_id);
        let mut queue = Vec::with_capacity(targets.len());
        for target in targets {
            let assertions = self.request_inline_assertions(col_id, target.request_id)?;
            let plan = self
                .collect_execution_plan(col_id, target.request_id, global_proxy)
                .await?;
            queue.push(QueuedInlineRequestTest {
                request_id: target.request_id,
                request_name: target.request_name,
                scope_label: target.scope_label,
                plan,
                assertions,
            });
        }

        Ok((scope_title, queue))
    }

    /// Builds a draft-overlaid [`Collection`] snapshot, [`hopper_scripting::ScriptScope`], and
    /// [`hopper_core::EnvironmentSelection`] ready to execute via [`hopper_scripting::run_test_suite`]
    /// off the UI thread (covering inline assertions, inline extractions, and multi-step `define` /
    /// `when` / `use` workflows bottom-up).
    pub fn prepare_collection_for_test_run(
        &self,
        item: SelectedItem,
    ) -> Result<
        (
            String,
            Collection,
            hopper_scripting::ScriptScope,
            hopper_core::EnvironmentSelection,
        ),
        UiError,
    > {
        let prepared = self.prepare_collection_for_test_run_with_diagnostics(item)?;
        Ok((
            prepared.scope_title,
            prepared.collection,
            prepared.script_scope,
            prepared.selection,
        ))
    }

    /// Prepares a [`PreparedTestRun`] with clean-script AST bypass (so clean open tabs with
    /// Force-broken references do not abort healthy sibling tests) and pre-flight `Inconclusive`
    /// results for any dirty uncompilable drafts (ADR-0007 §3).
    pub fn prepare_collection_for_test_run_with_diagnostics(
        &self,
        item: SelectedItem,
    ) -> Result<PreparedTestRun, UiError> {
        let col_id = item.collection_id();
        let saved_col = self
            .find_collection(col_id)
            .ok_or_else(|| UiError::InvalidInput("collection not found".to_owned()))?;
        let mut collection = saved_col.clone();
        let mut preflight_inconclusive = Vec::new();

        self.ensure_no_unsaved_test_secrets(col_id)?;
        self.overlay_non_secret_test_drafts(col_id, &mut collection)?;
        self.overlay_request_test_drafts(
            saved_col,
            item,
            &mut collection,
            &mut preflight_inconclusive,
        );
        self.overlay_folder_test_drafts(
            saved_col,
            item,
            &mut collection,
            &mut preflight_inconclusive,
        );
        self.overlay_collection_test_draft(
            saved_col,
            item,
            &mut collection,
            &mut preflight_inconclusive,
        );

        let (scope_title, script_scope) = resolve_test_run_scope(&collection, item)?;
        let selection = hopper_core::EnvironmentSelection::from_override(
            self.active_environments.get(&col_id).copied(),
        );
        Ok(PreparedTestRun {
            scope_title,
            collection,
            script_scope,
            selection,
            preflight_inconclusive,
        })
    }

    /// Rejects unsaved plaintext secrets so tests never silently run stale secrets or write to disk.
    fn ensure_no_unsaved_test_secrets(&self, col_id: CollectionId) -> Result<(), UiError> {
        if let Some(col_draft) = self.collection_drafts.get(&col_id)
            && (col_draft.has_new_env_secrets()
                || col_draft.auth.requires_encryption()
                || col_draft.proxy.requires_encryption())
        {
            return Err(UiError::InvalidInput(
                "Save unsaved secret changes in this collection before running tests.".to_owned(),
            ));
        }
        for folder_draft in self.folder_drafts.values() {
            if folder_draft.collection_id == col_id
                && (folder_draft.has_new_env_secrets() || folder_draft.auth.requires_encryption())
            {
                return Err(UiError::InvalidInput(format!(
                    "Save unsaved secret changes in folder '{}' before running tests.",
                    folder_draft.name
                )));
            }
        }
        for req_draft in self.request_drafts.values() {
            if req_draft.collection_id == col_id && req_draft.auth.requires_encryption() {
                return Err(UiError::InvalidInput(format!(
                    "Save unsaved secret auth in request '{}' before running tests.",
                    req_draft.name
                )));
            }
        }
        Ok(())
    }

    /// Overlays non-secret runtime fields (base/named envs, options, folder settings) onto `collection`.
    fn overlay_non_secret_test_drafts(
        &self,
        col_id: CollectionId,
        collection: &mut Collection,
    ) -> Result<(), UiError> {
        if let Some(col_draft) = self.collection_drafts.get(&col_id) {
            col_draft.apply_runtime_fields(collection);
            overlay_non_secret_env_drafts(
                &col_draft.base_environment,
                collection.base_environment().to_vec(),
                |entries| collection.set_base_environment(entries),
            )?;
            for env_draft in &col_draft.environments {
                if let Some(env) = collection.find_environment_mut(env_draft.id) {
                    let existing = env.entries().to_vec();
                    overlay_non_secret_env_drafts(&env_draft.entries, existing, |entries| {
                        env.set_entries(entries);
                    })?;
                }
            }
        }
        for (&folder_id, folder_draft) in &self.folder_drafts {
            if folder_draft.collection_id == col_id
                && let Some(folder) = collection.find_folder_mut(folder_id)
            {
                folder_draft.apply_runtime_fields(folder);
                let existing = folder.environment_overrides().to_vec();
                overlay_non_secret_env_drafts(
                    &folder_draft.environment_overrides,
                    existing,
                    |entries| folder.set_environment_overrides(entries),
                )?;
            }
        }
        Ok(())
    }

    /// Overlays compiled request test suites (clean scripts bypass re-compilation so Force-broken
    /// persisted ASTs flow into `hopper-scripting::runner`; dirty uncompilable drafts emit `Inconclusive`).
    fn overlay_request_test_drafts(
        &self,
        saved_col: &Collection,
        item: SelectedItem,
        collection: &mut Collection,
        preflight_inconclusive: &mut Vec<TestCaseRunResult>,
    ) {
        let col_id = item.collection_id();
        let mut req_ids: Vec<RequestId> = self
            .request_drafts
            .iter()
            .filter(|(_, d)| d.collection_id == col_id)
            .map(|(id, _)| *id)
            .collect();
        req_ids.sort();
        for req_id in req_ids {
            let Some(req_draft) = self.request_drafts.get(&req_id) else {
                continue;
            };
            let inline_assertions = match req_draft.validated_inline_assertions() {
                Ok(rules) => rules,
                Err(err) => {
                    if scope_includes_request(collection, item, req_id) {
                        preflight_inconclusive.push(TestCaseRunResult::with_status(
                            None,
                            format!("{} (draft assertions)", req_draft.name),
                            format!("Request: {}", req_draft.name),
                            TestCaseStatus::Inconclusive,
                            0,
                            Vec::new(),
                            Some(err),
                        ));
                    }
                    Vec::new()
                }
            };
            let saved_script = saved_col.find_request(req_id).map(|r| {
                hopper_scripting::format_cases_and_entrypoints(
                    saved_col,
                    hopper_scripting::ScriptScope::Request(req_id),
                    r.tests(),
                )
            });
            let compiled = if saved_script.as_deref() == Some(req_draft.test_script.as_str()) {
                saved_col
                    .find_request(req_id)
                    .map(|r| r.tests().clone())
                    .unwrap_or_default()
            } else {
                match super::drafts::compile_request_dsl_script(collection, req_id, req_draft) {
                    Ok(suite) => suite,
                    Err(diags) => {
                        let msg = super::drafts::format_script_diagnostics(diags).to_string();
                        if scope_includes_request(collection, item, req_id) {
                            preflight_inconclusive.push(TestCaseRunResult::with_status(
                                None,
                                format!("{} (draft DSL)", req_draft.name),
                                format!("Request: {}", req_draft.name),
                                TestCaseStatus::Inconclusive,
                                0,
                                Vec::new(),
                                Some(msg),
                            ));
                        }
                        hopper_core::TestSuite::default()
                    }
                }
            };
            let mut final_suite = compiled;
            final_suite.inline_assertions = inline_assertions;
            final_suite.inline_extractions = req_draft.preserved_extractions().to_vec();
            if let Some(req) = collection.find_request_mut(req_id) {
                req_draft.apply_runtime_fields(req);
                req.set_tests(final_suite);
            }
        }
    }

    /// Overlays folder test drafts deepest-first so nested folders compile against inner changes.
    fn overlay_folder_test_drafts(
        &self,
        saved_col: &Collection,
        item: SelectedItem,
        collection: &mut Collection,
        preflight_inconclusive: &mut Vec<TestCaseRunResult>,
    ) {
        let col_id = item.collection_id();
        let mut folder_draft_ids: Vec<(usize, FolderId)> = self
            .folder_drafts
            .iter()
            .filter(|(_, d)| d.collection_id == col_id)
            .map(|(&fid, _)| {
                let depth = find_folder_path(collection, fid).map_or(0, |p| p.len());
                (depth, fid)
            })
            .collect();
        folder_draft_ids.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
        for (_, folder_id) in folder_draft_ids {
            let Some(folder_draft) = self.folder_drafts.get(&folder_id) else {
                continue;
            };
            let scope = hopper_scripting::ScriptScope::Folder(folder_id);
            let saved_script = saved_col
                .find_folder(folder_id)
                .map(|f| hopper_scripting::format_suite(saved_col, scope, f.tests()));
            if saved_script.as_deref() == Some(folder_draft.test_script.as_str()) {
                continue;
            }
            match hopper_scripting::compile_script(collection, scope, &folder_draft.test_script) {
                Ok(compiled) => {
                    if let Some(folder) = collection.find_folder_mut(folder_id) {
                        folder.set_tests(compiled);
                    }
                }
                Err(diags) => {
                    let msg = super::drafts::format_script_diagnostics(diags).to_string();
                    if scope_includes_folder(collection, item, folder_id) {
                        preflight_inconclusive.push(TestCaseRunResult::with_status(
                            None,
                            format!("{} (draft DSL)", folder_draft.name),
                            format!("Folder: {}", folder_draft.name),
                            TestCaseStatus::Inconclusive,
                            0,
                            Vec::new(),
                            Some(msg),
                        ));
                    }
                    if let Some(folder) = collection.find_folder_mut(folder_id) {
                        folder.set_tests(hopper_core::TestSuite::default());
                    }
                }
            }
        }
    }

    fn overlay_collection_test_draft(
        &self,
        saved_col: &Collection,
        item: SelectedItem,
        collection: &mut Collection,
        preflight_inconclusive: &mut Vec<TestCaseRunResult>,
    ) {
        let col_id = item.collection_id();
        let Some(col_draft) = self.collection_drafts.get(&col_id) else {
            return;
        };
        let saved_script = hopper_scripting::format_suite(
            saved_col,
            hopper_scripting::ScriptScope::Collection,
            saved_col.tests(),
        );
        if col_draft.test_script == saved_script {
            return;
        }
        match hopper_scripting::compile_script(
            collection,
            hopper_scripting::ScriptScope::Collection,
            &col_draft.test_script,
        ) {
            Ok(compiled) => collection.set_tests(compiled),
            Err(diags) => {
                let msg = super::drafts::format_script_diagnostics(diags).to_string();
                if matches!(item, SelectedItem::Collection(_)) {
                    preflight_inconclusive.push(TestCaseRunResult::with_status(
                        None,
                        format!("{} (draft DSL)", col_draft.name),
                        format!("Collection: {}", col_draft.name),
                        TestCaseStatus::Inconclusive,
                        0,
                        Vec::new(),
                        Some(msg),
                    ));
                }
                collection.set_tests(hopper_core::TestSuite::default());
            }
        }
    }

    /// Records the latest pre-flight validation issues for `request_id`.
    pub fn set_validation_issues(&mut self, request_id: RequestId, issues: Vec<ValidationIssue>) {
        self.last_validation.insert(request_id, issues);
    }

    /// Clones `collection_id` and overlays all active runtime draft fields infallibly so
    /// preparation and cURL export reflect unsaved edits even when a draft's name is blank.
    pub(super) fn collection_with_runtime_drafts(
        &self,
        collection_id: CollectionId,
        request_id: RequestId,
    ) -> Option<Collection> {
        let mut collection = self.find_collection(collection_id)?.clone();
        if let Some(col_draft) = self.collection_drafts.get(&collection_id) {
            col_draft.apply_runtime_fields(&mut collection);
        }
        for (folder_id, folder_draft) in &self.folder_drafts {
            if folder_draft.collection_id == collection_id
                && let Some(folder) = collection.find_folder_mut(*folder_id)
            {
                folder_draft.apply_runtime_fields(folder);
            }
        }
        if let Some(req_draft) = self.request_drafts.get(&request_id)
            && let Some(req) = collection.find_request_mut(request_id)
        {
            req_draft.apply_runtime_fields(req);
        }
        Some(collection)
    }

    /// Resolves cascading effective [`AuthDraft`] (Request -> ancestor Folders -> Collection)
    /// without decrypting secrets, used by both runtime prep and redacted cURL export.
    pub(super) fn effective_auth_draft(
        &self,
        collection: &Collection,
        request_id: RequestId,
    ) -> Option<AuthDraft> {
        let req_auth = self
            .request_drafts
            .get(&request_id)
            .map(|d| d.auth.clone())
            .or_else(|| {
                collection
                    .find_request(request_id)
                    .map(|r| AuthDraft::from_auth_config(r.auth()))
            })?;
        if !matches!(req_auth, AuthDraft::Inherit) {
            return Some(req_auth);
        }

        if let Some(ancestor_ids) = find_ancestor_folder_ids(collection, request_id) {
            for folder_id in ancestor_ids.into_iter().rev() {
                let folder_auth = self
                    .folder_drafts
                    .get(&folder_id)
                    .map(|d| d.auth.clone())
                    .or_else(|| {
                        collection
                            .find_folder(folder_id)
                            .map(|f| AuthDraft::from_auth_config(f.auth()))
                    });
                if let Some(auth) = folder_auth
                    && !matches!(auth, AuthDraft::Inherit)
                {
                    return Some(auth);
                }
            }
        }

        Some(
            self.collection_drafts
                .get(&collection.id())
                .map(|d| d.auth.clone())
                .unwrap_or_else(|| AuthDraft::from_auth_config(collection.auth())),
        )
    }

    /// Prepares a request (overlaying unsaved draft edits if active) for HTTP execution.
    pub async fn prepare_request(
        &self,
        collection_id: CollectionId,
        request_id: RequestId,
    ) -> Result<PreparedHttpRequest, UiError> {
        let (prepared, _) = self
            .prepare_request_for_execution(collection_id, request_id)
            .await?;
        Ok(prepared)
    }

    /// Prepares a request for execution and also returns any expanded OAuth2 Client Credentials
    /// required to auto-fetch/reuse an access token off the UI thread before sending.
    pub async fn prepare_request_for_execution(
        &self,
        collection_id: CollectionId,
        request_id: RequestId,
    ) -> Result<(PreparedHttpRequest, Option<ResolvedOAuth2ClientCredentials>), UiError> {
        let plan = self
            .collect_execution_plan(collection_id, request_id, &GlobalProxyConfig::default())
            .await?;
        let option_refs: Vec<&RequestOptionsOverrides> = plan.options_chain.iter().collect();

        let prepared =
            prepare_request_with_options(&plan.request, &plan.env, &plan.auth, &option_refs)
                .map_err(|issues| UiError::Service(ServiceError::Validation(issues)))?;

        let oauth2_creds = if prepared.has_header("Authorization") {
            None
        } else {
            expand_oauth2_client_credentials(&plan.auth, &plan.env, *prepared.options())
                .map_err(|issues| UiError::Service(ServiceError::Validation(issues)))?
        };

        Ok((prepared, oauth2_creds))
    }

    fn auth_draft_and_folder_chain(
        &self,
        target: &SecretFieldKey,
    ) -> Option<(&Collection, AuthDraft, Vec<FolderId>)> {
        let col_id = match target {
            SecretFieldKey::CollectionAuth(cid)
            | SecretFieldKey::FolderAuth(cid, _)
            | SecretFieldKey::RequestAuth(cid, _) => *cid,
            SecretFieldKey::EnvVar { .. } | SecretFieldKey::CollectionProxyPassword(_) => {
                return None;
            }
        };
        let collection = self.find_collection(col_id)?;
        let (draft, folder_chain) = match target {
            SecretFieldKey::CollectionAuth(_) => (
                self.collection_drafts
                    .get(&col_id)
                    .map(|d| d.auth.clone())
                    .unwrap_or_else(|| AuthDraft::from_auth_config(collection.auth())),
                Vec::new(),
            ),
            SecretFieldKey::FolderAuth(_, fid) => (
                self.folder_drafts
                    .get(fid)
                    .map(|d| d.auth.clone())
                    .or_else(|| {
                        collection
                            .find_folder(*fid)
                            .map(|f| AuthDraft::from_auth_config(f.auth()))
                    })?,
                find_folder_path(collection, *fid)?,
            ),
            SecretFieldKey::RequestAuth(_, rid) => (
                self.effective_auth_draft(collection, *rid)?,
                find_ancestor_folder_ids(collection, *rid)?,
            ),
            SecretFieldKey::EnvVar { .. } | SecretFieldKey::CollectionProxyPassword(_) => {
                return None;
            }
        };
        Some((collection, draft, folder_chain))
    }

    fn preview_oauth2_cache_metadata(
        &self,
        target: &SecretFieldKey,
    ) -> Option<(String, String, Option<String>, OAuth2ClientAuthMethod)> {
        let (collection, draft, folder_chain) = self.auth_draft_and_folder_chain(target)?;

        let AuthDraft::OAuth2ClientCredentials {
            token_url,
            client_id,
            scope,
            client_auth,
            ..
        } = draft
        else {
            return None;
        };

        let preview_env = self.resolve_preview_env_for_folders(collection, &folder_chain);
        let mut issues = Vec::new();
        let exp_url = expand_template(
            &token_url,
            "auth:oauth2.token_url",
            &preview_env,
            &mut issues,
        );
        let exp_id = expand_template(
            &client_id,
            "auth:oauth2.client_id",
            &preview_env,
            &mut issues,
        );
        let exp_scope = if scope.trim().is_empty() {
            None
        } else {
            let s = expand_template(&scope, "auth:oauth2.scope", &preview_env, &mut issues);
            let trimmed = s.value.trim();
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed.to_owned())
            }
        };
        if !issues.is_empty() || exp_url.value.trim().is_empty() || exp_id.value.trim().is_empty() {
            return None;
        }
        Some((
            exp_url.value.trim().to_owned(),
            exp_id.value.trim().to_owned(),
            exp_scope,
            client_auth,
        ))
    }

    fn preview_jwt_cache_metadata(&self, target: &SecretFieldKey) -> Option<(JwtMetadataKey, u64)> {
        let (collection, draft, folder_chain) = self.auth_draft_and_folder_chain(target)?;
        let AuthDraft::JwtHmac {
            algorithm,
            secret_encoding,
            issuer,
            subject,
            audience,
            audience_as_array,
            ttl_seconds,
            include_nbf,
            include_jti,
            fresh_token_per_request,
            custom_claims,
            ..
        } = draft
        else {
            return None;
        };
        if fresh_token_per_request {
            return None;
        }

        let preview_env = self.resolve_preview_env_for_folders(collection, &folder_chain);
        let mut issues = Vec::new();
        let expand_opt = |raw: &str, field: &str, issues: &mut Vec<ValidationIssue>| {
            if raw.trim().is_empty() {
                return None;
            }
            let exp = expand_template(raw, field, &preview_env, issues);
            let trimmed = exp.value.trim();
            (!trimmed.is_empty()).then(|| trimmed.to_owned())
        };
        let exp_iss = expand_opt(&issuer, "auth:jwt_hmac.issuer", &mut issues);
        let exp_sub = expand_opt(&subject, "auth:jwt_hmac.subject", &mut issues);
        let exp_aud: Vec<String> = expand_opt(&audience, "auth:jwt_hmac.audience", &mut issues)
            .map(|raw| {
                raw.split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default();

        let mut exp_claims = Vec::new();
        for (idx, claim) in custom_claims.iter().enumerate() {
            if !claim.enabled {
                continue;
            }
            let exp_name = expand_template(
                &claim.name,
                &format!("auth:jwt_hmac.custom_claims[{idx}].name"),
                &preview_env,
                &mut issues,
            );
            let trimmed_name = exp_name.value.trim();
            if trimmed_name.is_empty() {
                return None;
            }
            let exp_val = expand_template(
                &claim.value,
                &format!("auth:jwt_hmac.custom_claims[{idx}].value"),
                &preview_env,
                &mut issues,
            );
            let json_val = match claim.value_type {
                JwtClaimValueType::Text => serde_json::Value::String(exp_val.value.clone()),
                JwtClaimValueType::Json => serde_json::from_str(&exp_val.value).ok()?,
            };
            exp_claims.push(ResolvedJwtClaim::new(trimmed_name, json_val));
        }

        if !issues.is_empty() {
            return None;
        }
        let meta = compute_jwt_metadata_key(
            algorithm,
            secret_encoding,
            exp_iss.as_deref(),
            exp_sub.as_deref(),
            &exp_aud,
            audience_as_array,
            ttl_seconds,
            include_nbf,
            include_jti,
            fresh_token_per_request,
            &exp_claims,
        );
        let skew = (ttl_seconds / 4).min(DEFAULT_JWT_EXPIRY_SKEW.as_secs());
        Some((meta, skew))
    }

    async fn resolve_scope_env_and_options(
        &self,
        target: &SecretFieldKey,
        extra_templates: &[&str],
    ) -> Result<(Collection, ResolvedEnvironment, HttpExecutionOptions), UiError> {
        let (col_id, folder_ids, request_id) = match target {
            SecretFieldKey::CollectionAuth(cid) => (*cid, Vec::new(), None),
            SecretFieldKey::FolderAuth(cid, fid) => {
                let col = self
                    .find_collection(*cid)
                    .ok_or_else(|| UiError::InvalidInput("collection not found".to_owned()))?;
                let path = find_folder_path(col, *fid)
                    .ok_or_else(|| UiError::InvalidInput("folder not found".to_owned()))?;
                (*cid, path, None)
            }
            SecretFieldKey::RequestAuth(cid, rid) => {
                let col = self
                    .find_collection(*cid)
                    .ok_or_else(|| UiError::InvalidInput("collection not found".to_owned()))?;
                let path = find_ancestor_folder_ids(col, *rid)
                    .ok_or_else(|| UiError::InvalidInput("request not found".to_owned()))?;
                (*cid, path, Some(*rid))
            }
            SecretFieldKey::EnvVar { .. } | SecretFieldKey::CollectionProxyPassword(_) => {
                return Err(UiError::InvalidInput(
                    "invalid target for OAuth2/OIDC scope".to_owned(),
                ));
            }
        };

        let mut collection = self
            .find_collection(col_id)
            .ok_or_else(|| UiError::InvalidInput("collection not found".to_owned()))?
            .clone();
        if let Some(col_draft) = self.collection_drafts.get(&col_id) {
            col_draft.apply_runtime_fields(&mut collection);
        }
        for (fid, folder_draft) in &self.folder_drafts {
            if folder_draft.collection_id == col_id
                && let Some(folder) = collection.find_folder_mut(*fid)
            {
                folder_draft.apply_runtime_fields(folder);
            }
        }
        if let Some(rid) = request_id
            && let Some(req_draft) = self.request_drafts.get(&rid)
            && let Some(req) = collection.find_request_mut(rid)
        {
            req_draft.apply_runtime_fields(req);
        }

        let options_chain: Vec<&RequestOptionsOverrides> = if let Some(rid) = request_id {
            collection
                .request_options_chain(rid)
                .ok_or_else(|| UiError::InvalidInput("request not found".to_owned()))?
        } else {
            let mut chain: Vec<&RequestOptionsOverrides> = vec![collection.request_options()];
            for fid in &folder_ids {
                if let Some(folder) = collection.find_folder(*fid) {
                    chain.push(folder.request_options());
                }
            }
            chain
        };

        let mut raw_refs = Vec::new();
        for raw in extra_templates {
            collect_template_references(raw, &mut raw_refs);
        }
        let mut merged_opts = RequestOptionsOverrides::default();
        for layer in &options_chain {
            merged_opts.merge_from(layer);
        }
        collect_options_template_references(&merged_opts, &mut raw_refs);

        let scope_auth = match target {
            SecretFieldKey::CollectionAuth(_) => self
                .collection_drafts
                .get(&col_id)
                .map(|d| d.auth.to_redacted_auth_config())
                .unwrap_or_else(|| collection.auth().clone()),
            SecretFieldKey::FolderAuth(_, fid) => self
                .folder_drafts
                .get(fid)
                .map(|d| d.auth.to_redacted_auth_config())
                .or_else(|| collection.find_folder(*fid).map(|f| f.auth().clone()))
                .unwrap_or(hopper_core::AuthConfig::None),
            SecretFieldKey::RequestAuth(_, rid) => self
                .effective_auth_draft(&collection, *rid)
                .map(|d| d.to_redacted_auth_config())
                .unwrap_or(hopper_core::AuthConfig::None),
            SecretFieldKey::EnvVar { .. } | SecretFieldKey::CollectionProxyPassword(_) => {
                hopper_core::AuthConfig::None
            }
        };
        collect_auth_template_references(&scope_auth, &mut raw_refs);

        let effective_proxy = self
            .collection_drafts
            .get(&col_id)
            .map(|d| d.proxy.to_redacted_proxy_config())
            .unwrap_or_else(|| collection.proxy().clone());
        collect_proxy_template_references(&effective_proxy, &mut raw_refs);

        let referenced_keys: HashSet<String> = raw_refs.into_iter().map(|(k, _)| k).collect();
        let env = self
            .resolve_env_for_folders_selective(&collection, &folder_ids, Some(&referenced_keys))
            .await?;

        let options = resolve_execution_options_for_chain(&options_chain, &env)
            .map_err(|issues| UiError::Service(ServiceError::Validation(issues)))?;

        Ok((collection, env, options))
    }

    pub(super) fn collect_labeled_draft_env_layers(
        &self,
        collection: &Collection,
        folder_ids: &[FolderId],
    ) -> Vec<(VariableSourceLayer, Vec<EnvEntryDraft>)> {
        let mut layers: Vec<(VariableSourceLayer, Vec<EnvEntryDraft>)> = Vec::new();
        let selection = EnvironmentSelection::from_override(
            self.active_environments.get(&collection.id()).copied(),
        );
        let active_env_id = selection.resolve_id(collection);

        // Layer 1: Collection Base
        let base_entries: Vec<EnvEntryDraft> = self
            .collection_drafts
            .get(&collection.id())
            .map(|d| d.base_environment.clone())
            .unwrap_or_else(|| {
                collection
                    .base_environment()
                    .iter()
                    .map(EnvEntryDraft::from_entry)
                    .collect()
            });
        layers.push((VariableSourceLayer::CollectionBase, base_entries));

        // Layer 2: Active Named Environment
        if let Some(env_id) = active_env_id {
            let (env_name, named_entries) = self
                .collection_drafts
                .get(&collection.id())
                .and_then(|d| d.environments.iter().find(|e| e.id == env_id))
                .map(|e| (e.name.clone(), e.entries.clone()))
                .or_else(|| {
                    collection.find_environment(env_id).map(|e| {
                        (
                            e.name().to_owned(),
                            e.entries().iter().map(EnvEntryDraft::from_entry).collect(),
                        )
                    })
                })
                .unwrap_or_else(|| ("Named".to_owned(), Vec::new()));
            layers.push((
                VariableSourceLayer::NamedEnvironment(env_name),
                named_entries,
            ));
        }

        // Layer 3: Ancestor Folder Overrides (outermost -> innermost)
        for &folder_id in folder_ids {
            let (folder_name, folder_entries) = self
                .folder_drafts
                .get(&folder_id)
                .map(|d| (d.name.clone(), d.environment_overrides.clone()))
                .or_else(|| {
                    collection.find_folder(folder_id).map(|f| {
                        (
                            f.name().to_owned(),
                            f.environment_overrides()
                                .iter()
                                .map(EnvEntryDraft::from_entry)
                                .collect(),
                        )
                    })
                })
                .unwrap_or_else(|| ("Folder".to_owned(), Vec::new()));
            layers.push((
                VariableSourceLayer::FolderOverride(folder_name),
                folder_entries,
            ));
        }

        layers
    }

    fn collect_effective_draft_env_layers_for_folders(
        &self,
        collection: &Collection,
        folder_ids: &[FolderId],
    ) -> Vec<EnvEntryDraft> {
        self.collect_labeled_draft_env_layers(collection, folder_ids)
            .into_iter()
            .flat_map(|(_, entries)| entries)
            .collect()
    }

    fn resolve_preview_env_for_folders(
        &self,
        collection: &Collection,
        folder_ids: &[FolderId],
    ) -> ResolvedEnvironment {
        self.resolve_masked_env_for_folders(collection, folder_ids, "[SECRET]")
    }

    pub(super) fn resolve_curl_export_env_with_drafts(
        &self,
        collection: &Collection,
        request_id: RequestId,
    ) -> Option<ResolvedEnvironment> {
        let ancestor_ids = find_ancestor_folder_ids(collection, request_id)?;
        Some(self.resolve_masked_env_for_folders(collection, &ancestor_ids, "[REDACTED]"))
    }

    fn resolve_masked_env_for_folders(
        &self,
        collection: &Collection,
        folder_ids: &[FolderId],
        secret_mask: &str,
    ) -> ResolvedEnvironment {
        let layers = self.collect_effective_draft_env_layers_for_folders(collection, folder_ids);
        let mut resolved = ResolvedEnvironment::default();
        for entry in layers {
            let key = entry.key.trim();
            if !entry.enabled || key.is_empty() {
                continue;
            }
            let val = match entry.value {
                EnvValueDraft::Plain(s) => {
                    ResolvedValue::Plain(if s.is_empty() { None } else { Some(s) })
                }
                EnvValueDraft::ExistingSecret(Some(_)) => {
                    ResolvedValue::Plain(Some(secret_mask.to_owned()))
                }
                EnvValueDraft::ExistingSecret(None) => ResolvedValue::Plain(None),
                EnvValueDraft::NewSecret(secret) => {
                    if secret.expose().is_empty() {
                        ResolvedValue::Plain(None)
                    } else {
                        ResolvedValue::Plain(Some(secret_mask.to_owned()))
                    }
                }
            };
            resolved.insert(key.to_owned(), val);
        }
        resolved
    }

    pub(super) fn resolve_preview_env_with_drafts(
        &self,
        collection: &Collection,
        request_id: RequestId,
    ) -> Option<ResolvedEnvironment> {
        let ancestor_ids = find_ancestor_folder_ids(collection, request_id)?;
        Some(self.resolve_preview_env_for_folders(collection, &ancestor_ids))
    }

    async fn resolve_env_for_folders_selective(
        &self,
        collection: &Collection,
        folder_ids: &[FolderId],
        referenced_keys: Option<&HashSet<String>>,
    ) -> Result<ResolvedEnvironment, UiError> {
        let layers = self.collect_effective_draft_env_layers_for_folders(collection, folder_ids);
        // Merge all cascading layers first so overridden/shadowed parent secrets are not eagerly decrypted.
        let mut merged: BTreeMap<String, EnvValueDraft> = BTreeMap::new();
        for entry in layers {
            let key = entry.key.trim();
            if !entry.enabled || key.is_empty() {
                continue;
            }
            merged.insert(key.to_owned(), entry.value);
        }

        let needed_keys = referenced_keys.map(|initial| {
            expand_referenced_plain_keys(initial, |key| match merged.get(key) {
                Some(EnvValueDraft::Plain(raw)) => Some(raw.as_str()),
                _ => None,
            })
        });

        let mut resolved = ResolvedEnvironment::default();
        for (key, value) in merged {
            let val = match value {
                EnvValueDraft::Plain(s) => {
                    ResolvedValue::Plain(if s.is_empty() { None } else { Some(s) })
                }
                EnvValueDraft::ExistingSecret(Some(enc)) => {
                    if needed_keys
                        .as_ref()
                        .is_some_and(|needed| !needed.contains(&key))
                    {
                        continue;
                    }
                    self.ensure_secret_access()?;
                    let decrypted = self.vault.decrypt(&enc).await?;
                    ResolvedValue::Secret(Some(decrypted))
                }
                EnvValueDraft::ExistingSecret(None) => ResolvedValue::Secret(None),
                EnvValueDraft::NewSecret(secret) => {
                    if secret.expose().is_empty() {
                        ResolvedValue::Secret(None)
                    } else {
                        ResolvedValue::Secret(Some(secret))
                    }
                }
            };
            resolved.insert(key, val);
        }
        Ok(resolved)
    }

    async fn resolve_env_with_drafts(
        &self,
        collection: &Collection,
        request_id: RequestId,
    ) -> Result<ResolvedEnvironment, UiError> {
        let ancestor_ids = find_ancestor_folder_ids(collection, request_id)
            .ok_or_else(|| UiError::InvalidInput("request not found".to_owned()))?;
        let request = collection
            .find_request(request_id)
            .ok_or_else(|| UiError::InvalidInput("request not found".to_owned()))?;
        let options_chain = collection
            .request_options_chain(request_id)
            .ok_or_else(|| UiError::InvalidInput("request not found".to_owned()))?;
        let effective_auth = self
            .effective_auth_draft(collection, request_id)
            .map(|d| d.to_redacted_auth_config());
        let effective_proxy = self
            .collection_drafts
            .get(&collection.id())
            .map(|d| d.proxy.to_redacted_proxy_config())
            .unwrap_or_else(|| collection.proxy().clone());
        let inline_assertions = self
            .request_inline_assertions(collection.id(), request_id)
            .unwrap_or_else(|_| request.tests().inline_assertions.clone());

        let mut raw_refs = Vec::new();
        collect_request_execution_template_references(
            request,
            effective_auth.as_ref(),
            &options_chain,
            Some(&effective_proxy),
            &inline_assertions,
            &mut raw_refs,
        );

        let referenced_keys: HashSet<String> = raw_refs.into_iter().map(|(k, _)| k).collect();
        self.resolve_env_for_folders_selective(collection, &ancestor_ids, Some(&referenced_keys))
            .await
    }

    async fn resolve_effective_auth_with_drafts(
        &self,
        collection: &Collection,
        request_id: RequestId,
    ) -> Result<ResolvedAuth, UiError> {
        let draft = self
            .effective_auth_draft(collection, request_id)
            .ok_or_else(|| UiError::InvalidInput("request not found".to_owned()))?;
        self.resolve_auth_draft(&draft).await
    }

    async fn resolve_auth_draft(&self, draft: &AuthDraft) -> Result<ResolvedAuth, UiError> {
        match draft {
            AuthDraft::Inherit | AuthDraft::None => Ok(ResolvedAuth::None),
            AuthDraft::Bearer { token } => Ok(ResolvedAuth::Bearer {
                token: self.resolve_auth_value_draft(token).await?,
            }),
            AuthDraft::Basic { username, password } => Ok(ResolvedAuth::Basic {
                username: username.clone(),
                password: self.resolve_auth_value_draft(password).await?,
            }),
            AuthDraft::ApiKey {
                key,
                value,
                location,
                prefix,
            } => Ok(ResolvedAuth::ApiKey {
                key: key.clone(),
                value: self.resolve_auth_value_draft(value).await?,
                location: *location,
                prefix: if prefix.trim().is_empty() {
                    None
                } else {
                    Some(prefix.trim().to_owned())
                },
            }),
            AuthDraft::OAuth2ClientCredentials {
                token_url,
                client_id,
                client_secret,
                scope,
                client_auth,
            } => Ok(ResolvedAuth::OAuth2ClientCredentials {
                token_url: token_url.clone(),
                client_id: client_id.clone(),
                client_secret: self.resolve_auth_value_draft(client_secret).await?,
                scope: if scope.trim().is_empty() {
                    None
                } else {
                    Some(scope.trim().to_owned())
                },
                client_auth: *client_auth,
            }),
            AuthDraft::JwtHmac {
                algorithm,
                secret,
                secret_encoding,
                issuer,
                subject,
                audience,
                audience_as_array,
                ttl_seconds,
                include_nbf,
                include_jti,
                fresh_token_per_request,
                custom_claims,
            } => Ok(ResolvedAuth::JwtHmac {
                algorithm: *algorithm,
                secret: self.resolve_auth_value_draft(secret).await?,
                secret_encoding: *secret_encoding,
                issuer: (!issuer.trim().is_empty()).then(|| issuer.trim().to_owned()),
                subject: (!subject.trim().is_empty()).then(|| subject.trim().to_owned()),
                audience: (!audience.trim().is_empty()).then(|| audience.trim().to_owned()),
                audience_as_array: *audience_as_array,
                ttl_seconds: *ttl_seconds,
                include_nbf: *include_nbf,
                include_jti: *include_jti,
                fresh_token_per_request: *fresh_token_per_request,
                custom_claims: custom_claims.clone(),
            }),
        }
    }

    async fn resolve_auth_value_draft(
        &self,
        value: &AuthValueDraft,
    ) -> Result<ResolvedAuthValue, UiError> {
        match value {
            AuthValueDraft::Plain(s) => Ok(ResolvedAuthValue::Plain(s.clone())),
            AuthValueDraft::NewSecret(secret) => {
                if secret.expose().is_empty() {
                    Ok(ResolvedAuthValue::Secret(None))
                } else {
                    Ok(ResolvedAuthValue::Secret(Some(secret.clone())))
                }
            }
            AuthValueDraft::ExistingSecret(Some(enc)) => {
                self.ensure_secret_access()?;
                Ok(ResolvedAuthValue::Secret(Some(
                    self.vault.decrypt(enc).await?,
                )))
            }
            AuthValueDraft::ExistingSecret(None) => Ok(ResolvedAuthValue::Secret(None)),
        }
    }
}

pub(super) fn find_folder_path(collection: &Collection, target: FolderId) -> Option<Vec<FolderId>> {
    let mut path = Vec::new();
    if collect_folder_path(collection.folders(), target, &mut path) {
        Some(path)
    } else {
        None
    }
}

fn collect_folder_path(folders: &[Folder], target: FolderId, path: &mut Vec<FolderId>) -> bool {
    for folder in folders {
        path.push(folder.id());
        if folder.id() == target || collect_folder_path(folder.folders(), target, path) {
            return true;
        }
        path.pop();
    }
    false
}

pub(super) fn find_ancestor_folder_ids(
    collection: &Collection,
    request_id: RequestId,
) -> Option<Vec<FolderId>> {
    if collection.requests().iter().any(|r| r.id() == request_id) {
        return Some(Vec::new());
    }
    let mut path = Vec::new();
    if collect_request_folder_path(collection.folders(), request_id, &mut path) {
        Some(path)
    } else {
        None
    }
}

fn collect_request_folder_path(
    folders: &[Folder],
    target: RequestId,
    path: &mut Vec<FolderId>,
) -> bool {
    for folder in folders {
        path.push(folder.id());
        if folder.requests().iter().any(|r| r.id() == target)
            || collect_request_folder_path(folder.folders(), target, path)
        {
            return true;
        }
        path.pop();
    }
    false
}

fn overlay_non_secret_env_drafts<F>(
    drafts: &[super::super::drafts::EnvEntryDraft],
    _existing: Vec<hopper_core::EnvironmentEntry>,
    apply: F,
) -> Result<(), UiError>
where
    F: FnOnce(Vec<hopper_core::EnvironmentEntry>),
{
    let mut entries = Vec::with_capacity(drafts.len());
    for row in drafts {
        let key = row.key.trim();
        if key.is_empty() {
            continue;
        }
        let mut entry = match &row.value {
            super::super::drafts::EnvValueDraft::Plain(raw) => {
                let val = (!raw.is_empty()).then(|| raw.clone());
                hopper_core::EnvironmentEntry::plain(key, val)?
            }
            super::super::drafts::EnvValueDraft::ExistingSecret(enc) => {
                hopper_core::EnvironmentEntry::secret(key, enc.clone())?
            }
            super::super::drafts::EnvValueDraft::NewSecret(_) => {
                return Err(UiError::InvalidInput(
                    "Save unsaved secret environment variables before running tests.".to_owned(),
                ));
            }
        };
        entry.set_enabled(row.enabled);
        entries.push(entry);
    }
    apply(entries);
    Ok(())
}

fn scope_includes_request(collection: &Collection, item: SelectedItem, req_id: RequestId) -> bool {
    match item {
        SelectedItem::Collection(_) => true,
        SelectedItem::Request { request_id, .. } => request_id == req_id,
        SelectedItem::Folder { folder_id, .. } => collection
            .find_folder(folder_id)
            .is_some_and(|f| f.find_request(req_id).is_some()),
    }
}

fn resolve_test_run_scope(
    collection: &Collection,
    item: SelectedItem,
) -> Result<(String, hopper_scripting::ScriptScope), UiError> {
    match item {
        SelectedItem::Collection(_) => Ok((
            format!("Collection: {}", collection.name()),
            hopper_scripting::ScriptScope::Collection,
        )),
        SelectedItem::Folder { folder_id, .. } => {
            let name = collection
                .find_folder(folder_id)
                .map(|f| f.name().to_owned())
                .ok_or_else(|| UiError::InvalidInput("folder not found".to_owned()))?;
            Ok((
                format!("Folder: {name}"),
                hopper_scripting::ScriptScope::Folder(folder_id),
            ))
        }
        SelectedItem::Request { request_id, .. } => {
            let name = collection
                .find_request(request_id)
                .map(|r| r.name().to_owned())
                .ok_or_else(|| UiError::InvalidInput("request not found".to_owned()))?;
            Ok((
                format!("Request: {name}"),
                hopper_scripting::ScriptScope::Request(request_id),
            ))
        }
    }
}

fn scope_includes_folder(
    collection: &Collection,
    item: SelectedItem,
    target_fid: FolderId,
) -> bool {
    match item {
        SelectedItem::Collection(_) => true,
        SelectedItem::Request { .. } => false,
        SelectedItem::Folder { folder_id, .. } => {
            folder_id == target_fid
                || collection
                    .find_folder(folder_id)
                    .is_some_and(|f| f.find_folder(target_fid).is_some())
        }
    }
}
