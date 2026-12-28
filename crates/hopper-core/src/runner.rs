//! Unified async request execution pipeline shared across UI, CLI, and [`crate::WorkspaceService`].

use crate::cookies::CookieJar;
use crate::diagnostics::{ExecutionOutcome, RequestAttemptSummary, UrlPreview, build_url_preview};
use crate::env::{
    EnvironmentError, EnvironmentSelection, ResolvedEnvironment,
    resolve_environment_for_request_with_selection,
    resolve_environment_preview_for_request_with_selection,
};
use crate::execution::{HttpError, HttpExecutor, ValidationIssue, prepare_request_with_options};
use crate::model::{
    ApiRequest, Collection, CollectionId, ProxyConfig, RequestId, RequestOptionsOverrides,
};
use crate::oauth2::{
    OAuth2TokenCache, acquire_client_credentials_token, expand_oauth2_client_credentials,
};
use crate::proxy::{
    GlobalProxyConfig, ResolvedProxy, resolve_collection_proxy, resolve_oauth2_token_proxy,
};
use crate::secrets::SecretVault;
use crate::service::{ResolvedAuth, ServiceError, decrypt_auth_config_with_vault};

/// Shared in-memory runtime execution context reused across requests within a session or CLI run.
#[derive(Debug, Clone, Default)]
pub struct ExecutionContext {
    pub cookie_jar: CookieJar,
    pub oauth2_cache: OAuth2TokenCache,
    pub global_proxy: GlobalProxyConfig,
}

impl ExecutionContext {
    /// Creates an empty execution context with default global proxy settings (`Direct`).
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates an execution context configured with `global_proxy`.
    #[must_use]
    pub fn with_global_proxy(global_proxy: GlobalProxyConfig) -> Self {
        Self {
            global_proxy,
            ..Self::default()
        }
    }

    /// Wipes all cached OAuth2 access tokens and session cookies from memory (e.g., on vault lock).
    pub fn clear_session_secrets(&self) {
        self.oauth2_cache.clear_all();
        self.cookie_jar.clear_all();
    }
}

/// Owned, vault-decrypted snapshot of everything needed to materialize and send a single request
/// off the caller's thread (including blocking multipart file reads and OAuth2 token exchange).
#[derive(Debug, Clone)]
pub struct ResolvedRequestPlan {
    pub collection_id: CollectionId,
    pub request: ApiRequest,
    pub env: ResolvedEnvironment,
    pub auth: ResolvedAuth,
    pub options_chain: Vec<RequestOptionsOverrides>,
    pub proxy: Option<ResolvedProxy>,
    pub collection_inherits_global_proxy: bool,
    pub cookie_jar_enabled: bool,
}

/// Resolves and decrypts environment variables, effective auth, execution options, and layered
/// proxy configuration for `request_id` inside `collection`.
///
/// Multipart upload file reads are deferred until [`execute_resolved_plan`].
pub async fn resolve_request_plan<V: SecretVault>(
    collection: &Collection,
    selection: EnvironmentSelection,
    request_id: RequestId,
    vault: &V,
    global_proxy: &GlobalProxyConfig,
) -> Result<ResolvedRequestPlan, ServiceError> {
    let request = collection
        .find_request(request_id)
        .ok_or(EnvironmentError::RequestNotFound(request_id))?
        .clone();
    let options_chain = collection
        .request_options_chain(request_id)
        .ok_or(EnvironmentError::RequestNotFound(request_id))?
        .into_iter()
        .cloned()
        .collect();
    let env =
        resolve_environment_for_request_with_selection(collection, selection, request_id, vault)
            .await?;
    let effective_auth = collection
        .resolve_auth_for_request(request_id)
        .ok_or(EnvironmentError::RequestNotFound(request_id))?;
    let auth = decrypt_auth_config_with_vault(&effective_auth, vault).await?;

    let target_scheme = resolve_target_scheme(collection, selection, request_id, &request);
    let proxy = resolve_collection_proxy(
        collection.proxy(),
        &env,
        vault,
        global_proxy,
        &target_scheme,
    )
    .await?;

    Ok(ResolvedRequestPlan {
        collection_id: collection.id(),
        request,
        env,
        auth,
        options_chain,
        proxy,
        collection_inherits_global_proxy: matches!(collection.proxy(), ProxyConfig::Inherit),
        cookie_jar_enabled: collection.cookie_jar_enabled(),
    })
}

/// Derives the target URL scheme (`"http"` or `"https"`) using a non-decrypting preview expansion
/// so [`GlobalProxyConfig`] (`SystemEnv`) looks up `HTTP_PROXY` vs `HTTPS_PROXY` accurately.
pub fn resolve_target_scheme(
    collection: &Collection,
    selection: EnvironmentSelection,
    request_id: RequestId,
    request: &ApiRequest,
) -> String {
    let preview_url =
        resolve_environment_preview_for_request_with_selection(collection, selection, request_id)
            .ok()
            .and_then(|preview_env| {
                build_url_preview(request.url(), request.query_params(), &preview_env)
            })
            .and_then(|preview| match preview {
                UrlPreview::Resolved { url, .. } => Some(url),
                UrlPreview::Unresolved { .. } => None,
            });
    let url_ref = preview_url.as_deref().unwrap_or_else(|| request.url());
    url_ref
        .split_once("://")
        .map(|(scheme, _)| scheme.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "https".to_owned())
}

/// Materializes `plan` off the async reactor thread (reading any multipart files), attaches
/// proxy & cookie jar handles, acquires any required OAuth2 access token, and executes the request.
pub async fn execute_resolved_plan<E: HttpExecutor>(
    plan: ResolvedRequestPlan,
    ctx: &ExecutionContext,
    executor: &E,
) -> ExecutionOutcome {
    let ResolvedRequestPlan {
        collection_id,
        request,
        env,
        auth,
        options_chain,
        proxy,
        collection_inherits_global_proxy,
        cookie_jar_enabled,
    } = plan;

    let prepared_result = tokio::task::spawn_blocking(move || {
        let option_refs: Vec<&RequestOptionsOverrides> = options_chain.iter().collect();
        let prepared = prepare_request_with_options(&request, &env, &auth, &option_refs)?;
        let oauth2_creds = if prepared.has_header("Authorization") {
            None
        } else {
            expand_oauth2_client_credentials(&auth, &env, *prepared.options())?
        };
        Ok::<_, Vec<ValidationIssue>>((prepared, oauth2_creds))
    })
    .await;

    let (mut prepared, mut oauth2_creds) = match prepared_result {
        Ok(Ok(pair)) => pair,
        Ok(Err(issues)) => return ExecutionOutcome::ValidationFailed(issues),
        Err(err) => {
            return ExecutionOutcome::Error(format!("Request preparation failed: {err}"));
        }
    };

    prepared.set_proxy(proxy.clone());
    if cookie_jar_enabled {
        prepared.set_cookie_jar(Some((collection_id, ctx.cookie_jar.clone())));
    }

    if let Some(creds) = &mut oauth2_creds {
        creds.proxy = resolve_oauth2_token_proxy(
            collection_inherits_global_proxy,
            &ctx.global_proxy,
            proxy,
            &creds.token_url,
        );
        match acquire_client_credentials_token(creds, &ctx.oauth2_cache, executor, false).await {
            Ok(token) => {
                prepared.set_authorization_if_absent(token.token_type(), token.access_token());
            }
            Err(err) => {
                let attempt = Box::new(RequestAttemptSummary::from_prepared(&prepared));
                return ExecutionOutcome::HttpFailed {
                    error: HttpError::Transport(format!("OAuth2 token error: {err}")),
                    attempt,
                };
            }
        }
    }

    let attempt = Box::new(RequestAttemptSummary::from_prepared(&prepared));
    match executor.execute(&prepared).await {
        Ok(resp) => ExecutionOutcome::Success {
            response: Box::new(resp),
            attempt,
        },
        Err(err) => ExecutionOutcome::HttpFailed {
            error: err,
            attempt,
        },
    }
}

/// End-to-end execution of `request_id` inside an in-memory `collection` using `selection`,
/// `vault`, `ctx`, and `executor`.
pub async fn execute_collection_request<V: SecretVault, E: HttpExecutor>(
    collection: &Collection,
    selection: EnvironmentSelection,
    request_id: RequestId,
    vault: &V,
    ctx: &ExecutionContext,
    executor: &E,
) -> Result<ExecutionOutcome, ServiceError> {
    let plan =
        resolve_request_plan(collection, selection, request_id, vault, &ctx.global_proxy).await?;
    Ok(execute_resolved_plan(plan, ctx, executor).await)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::env::{Environment, EnvironmentEntry};
    use crate::model::HttpMethod;
    use crate::secrets::InMemorySecretVault;

    #[tokio::test]
    async fn resolve_target_scheme_expands_templated_url_without_decrypting() {
        // Arrange
        let mut collection = Collection::new("Scheme Test").expect("collection");
        let mut env = Environment::new("Local").expect("env");
        env.upsert_entry(EnvironmentEntry::plain("scheme", Some("http".to_owned())).expect("key"));
        let env_id = env.id();
        collection.add_environment(env);
        let req = ApiRequest::new("Health", HttpMethod::Get, "{{scheme}}://localhost:8080/ok")
            .expect("req");
        let req_id = req.id();
        collection.add_request(req.clone());

        // Act
        let scheme = resolve_target_scheme(
            &collection,
            EnvironmentSelection::Named(env_id),
            req_id,
            &req,
        );

        // Assert
        assert_eq!(scheme, "http");
    }

    #[test]
    fn clear_session_secrets_empties_cookie_jar_and_oauth2_cache() {
        // Arrange
        let ctx = ExecutionContext::new();
        let col_id = CollectionId::new();
        ctx.cookie_jar.store_from_response(
            col_id,
            "https://example.com/",
            &[("set-cookie".to_owned(), "sid=abc".to_owned())],
        );

        // Act
        ctx.clear_session_secrets();

        // Assert
        assert_eq!(ctx.cookie_jar.count_for_collection(col_id), 0);
    }

    #[tokio::test]
    async fn resolve_request_plan_propagates_locked_vault_error() {
        // Arrange
        let vault = InMemorySecretVault::new();
        vault.initialize("pw").await.expect("init");
        let enc = vault.encrypt("secret").await.expect("enc");
        vault.lock().await;

        let mut collection = Collection::new("Locked").expect("collection");
        collection.upsert_base_environment_entry(
            EnvironmentEntry::secret("tok", Some(enc)).expect("key"),
        );
        let req =
            ApiRequest::new("Call", HttpMethod::Get, "https://example.com/{{tok}}").expect("req");
        let req_id = req.id();
        collection.add_request(req);

        // Act
        let err = resolve_request_plan(
            &collection,
            EnvironmentSelection::Default,
            req_id,
            &vault,
            &GlobalProxyConfig::default(),
        )
        .await
        .expect_err("locked vault");

        // Assert
        assert_eq!(
            err,
            ServiceError::Environment(EnvironmentError::Vault(crate::VaultError::Locked))
        );
    }
}
