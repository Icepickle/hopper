//! Unified async request execution pipeline shared across UI, CLI, and [`crate::WorkspaceService`].

use std::collections::HashSet;
use std::time::Instant;

use crate::cookies::CookieJar;
use crate::diagnostics::{
    ExecutionOutcome, RequestAttemptSummary, collect_request_execution_template_references,
};
use crate::env::{
    EnvironmentError, EnvironmentSelection, ResolvedEnvironment, RuntimeOverrides,
    resolve_environment_for_scope_selective,
};
use crate::execution::{HttpError, HttpExecutor, ValidationIssue, prepare_request_with_options};
use crate::jwt::{JwtTokenCache, acquire_jwt_hmac_token, expand_jwt_hmac_config};
use crate::model::{
    ApiRequest, Collection, CollectionId, ProxyConfig, RequestId, RequestOptionsOverrides,
};
use crate::oauth2::{
    OAuth2TokenCache, acquire_client_credentials_token, expand_oauth2_client_credentials,
};
use crate::proxy::{
    GlobalProxyConfig, ResolvedProxy, extract_url_scheme, resolve_collection_proxy,
    resolve_oauth2_token_proxy,
};
use crate::secrets::SecretVault;
use crate::service::{ResolvedAuth, ServiceError, decrypt_auth_config_with_vault};
use crate::template::expand_template;
use crate::testing::{
    AssertionResult, AssertionRule, TestCaseRunResult, TestCaseStatus, TestContext, TestRunReport,
    evaluate_assertions,
};
use crate::tree_ops::TreeScope;

/// Shared in-memory runtime execution context reused across requests within a session or CLI run.
#[derive(Debug, Clone, Default)]
pub struct ExecutionContext {
    pub cookie_jar: CookieJar,
    pub oauth2_cache: OAuth2TokenCache,
    pub jwt_cache: JwtTokenCache,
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

    /// Wipes all cached OAuth2/JWT tokens and session cookies from memory (e.g., on vault lock).
    pub fn clear_session_secrets(&self) {
        self.oauth2_cache.clear_all();
        self.jwt_cache.clear_all();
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
    resolve_request_plan_with_overrides(
        collection,
        selection,
        request_id,
        None,
        vault,
        global_proxy,
    )
    .await
}

/// Resolves and decrypts environment variables (including an optional 4th-layer
/// [`RuntimeOverrides`]), effective auth, execution options, and layered proxy configuration for
/// `request_id` inside `collection`.
///
/// Environment secret decryption is demand-driven: only secret keys referenced (directly or
/// transitively through plain variables) by the request, effective auth, merged options,
/// collection proxy, and inline request assertions are decrypted.
pub async fn resolve_request_plan_with_overrides<V: SecretVault>(
    collection: &Collection,
    selection: EnvironmentSelection,
    request_id: RequestId,
    runtime_overrides: Option<&RuntimeOverrides>,
    vault: &V,
    global_proxy: &GlobalProxyConfig,
) -> Result<ResolvedRequestPlan, ServiceError> {
    resolve_request_plan_with_overrides_and_keys(
        collection,
        selection,
        request_id,
        runtime_overrides,
        true,
        None,
        vault,
        global_proxy,
    )
    .await
}

/// Like [`resolve_request_plan_with_overrides`], allowing callers to control whether
/// `request.tests().inline_assertions` are scanned (`true` for standalone / inline request runs,
/// `false` for multi-step `use <request>` steps) and to include `extra_referenced_keys` (such as
/// step-level `expect` / `return` templates).
#[allow(clippy::too_many_arguments)]
pub async fn resolve_request_plan_with_overrides_and_keys<V: SecretVault>(
    collection: &Collection,
    selection: EnvironmentSelection,
    request_id: RequestId,
    runtime_overrides: Option<&RuntimeOverrides>,
    include_inline_assertions: bool,
    extra_referenced_keys: Option<&HashSet<String>>,
    vault: &V,
    global_proxy: &GlobalProxyConfig,
) -> Result<ResolvedRequestPlan, ServiceError> {
    let request = collection
        .find_request(request_id)
        .ok_or(EnvironmentError::RequestNotFound(request_id))?
        .clone();
    let options_chain: Vec<RequestOptionsOverrides> = collection
        .request_options_chain(request_id)
        .ok_or(EnvironmentError::RequestNotFound(request_id))?
        .into_iter()
        .cloned()
        .collect();
    let effective_auth = collection
        .resolve_auth_for_request(request_id)
        .ok_or(EnvironmentError::RequestNotFound(request_id))?;

    let options_refs: Vec<&RequestOptionsOverrides> = options_chain.iter().collect();
    let inline_assertions: &[AssertionRule] = if include_inline_assertions {
        &request.tests().inline_assertions
    } else {
        &[]
    };
    let mut raw_refs = Vec::new();
    collect_request_execution_template_references(
        &request,
        Some(&effective_auth),
        &options_refs,
        Some(collection.proxy()),
        inline_assertions,
        &mut raw_refs,
    );
    let mut referenced_keys: HashSet<String> = raw_refs.into_iter().map(|(k, _)| k).collect();
    if let Some(extra) = extra_referenced_keys {
        referenced_keys.extend(extra.iter().cloned());
    }

    let env = resolve_environment_for_scope_selective(
        collection,
        selection,
        TreeScope::Request(request_id),
        runtime_overrides,
        &referenced_keys,
        vault,
    )
    .await?;
    let auth = decrypt_auth_config_with_vault(&effective_auth, vault).await?;

    let target_scheme = resolve_target_scheme_from_env(request.url(), &env);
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

/// Derives the lowercase target URL scheme (`"http"` or `"https"`) by expanding `raw_url` against
/// an already-resolved [`ResolvedEnvironment`], ignoring query parameters and letting
/// [`crate::ExpandedText`]'s `Drop` impl zeroize any secret-tainted expansion buffer.
#[must_use]
pub fn resolve_target_scheme_from_env(raw_url: &str, env: &ResolvedEnvironment) -> String {
    let mut issues = Vec::new();
    let expanded = expand_template(raw_url, "url", env, &mut issues);
    extract_url_scheme(&expanded.value)
}

/// Materializes `plan` off the async reactor thread (reading any multipart files), attaches
/// proxy & cookie jar handles, acquires any required OAuth2 access token, and executes the request.
pub async fn execute_resolved_plan<E: HttpExecutor>(
    plan: ResolvedRequestPlan,
    ctx: &ExecutionContext,
    executor: &E,
) -> ExecutionOutcome {
    let (outcome, _) = execute_resolved_plan_with_assertions(plan, &[], ctx, executor).await;
    outcome
}

async fn attach_ephemeral_auth_tokens<E: HttpExecutor>(
    prepared: &mut crate::execution::PreparedHttpRequest,
    mut oauth2_creds: Option<crate::oauth2::ResolvedOAuth2ClientCredentials>,
    jwt_cfg: Option<&crate::jwt::ResolvedJwtHmacConfig>,
    collection_inherits_global_proxy: bool,
    proxy: Option<ResolvedProxy>,
    ctx: &ExecutionContext,
    executor: &E,
) -> Result<(), String> {
    if let Some(creds) = &mut oauth2_creds {
        creds.proxy = resolve_oauth2_token_proxy(
            collection_inherits_global_proxy,
            &ctx.global_proxy,
            proxy,
            &creds.token_url,
        );
        let token = acquire_client_credentials_token(creds, &ctx.oauth2_cache, executor, false)
            .await
            .map_err(|err| format!("OAuth2 token error: {err}"))?;
        prepared.set_authorization_if_absent(token.token_type(), token.access_token());
    }
    if let Some(cfg) = jwt_cfg {
        let token = acquire_jwt_hmac_token(cfg, &ctx.jwt_cache, false)
            .map_err(|err| format!("JWT signing error: {err}"))?;
        prepared.set_authorization_if_absent("Bearer", token.access_token());
    }
    Ok(())
}

/// Executes `plan` and evaluates any inline `assertions` off the caller's thread against the
/// same decrypted environment snapshot (which is dropped immediately afterward so secret material
/// never crosses back to the UI thread).
pub async fn execute_resolved_plan_with_assertions<E: HttpExecutor>(
    plan: ResolvedRequestPlan,
    assertions: &[AssertionRule],
    ctx: &ExecutionContext,
    executor: &E,
) -> (ExecutionOutcome, Vec<AssertionResult>) {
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

    let env_for_assertions = if assertions.is_empty() {
        None
    } else {
        Some(env.clone())
    };

    let prepared_result = tokio::task::spawn_blocking(move || {
        let option_refs: Vec<&RequestOptionsOverrides> = options_chain.iter().collect();
        let prepared = prepare_request_with_options(&request, &env, &auth, &option_refs)?;
        let (oauth2_creds, jwt_cfg) = if prepared.has_header("Authorization") {
            (None, None)
        } else {
            (
                expand_oauth2_client_credentials(&auth, &env, *prepared.options())?,
                expand_jwt_hmac_config(&auth, &env)?,
            )
        };
        Ok::<_, Vec<ValidationIssue>>((prepared, oauth2_creds, jwt_cfg))
    })
    .await;

    let (mut prepared, oauth2_creds, jwt_cfg) = match prepared_result {
        Ok(Ok(triple)) => triple,
        Ok(Err(issues)) => return (ExecutionOutcome::ValidationFailed(issues), Vec::new()),
        Err(err) => {
            return (
                ExecutionOutcome::Error(format!("Request preparation failed: {err}")),
                Vec::new(),
            );
        }
    };

    prepared.set_proxy(proxy.clone());
    if cookie_jar_enabled {
        prepared.set_cookie_jar(Some((collection_id, ctx.cookie_jar.clone())));
    }

    if let Err(err_msg) = attach_ephemeral_auth_tokens(
        &mut prepared,
        oauth2_creds,
        jwt_cfg.as_ref(),
        collection_inherits_global_proxy,
        proxy,
        ctx,
        executor,
    )
    .await
    {
        let attempt = Box::new(RequestAttemptSummary::from_prepared(&prepared));
        return (
            ExecutionOutcome::HttpFailed {
                error: HttpError::Transport(err_msg),
                attempt,
            },
            Vec::new(),
        );
    }

    let attempt = Box::new(RequestAttemptSummary::from_prepared(&prepared));
    match executor.execute(&prepared).await {
        Ok(resp) => {
            let assertion_results = match env_for_assertions {
                Some(ref eval_env) => {
                    evaluate_assertions(assertions, &resp, eval_env, &TestContext::new())
                }
                None => Vec::new(),
            };
            (
                ExecutionOutcome::Success {
                    response: Box::new(resp),
                    attempt,
                },
                assertion_results,
            )
        }
        Err(err) => (
            ExecutionOutcome::HttpFailed {
                error: err,
                attempt,
            },
            Vec::new(),
        ),
    }
}

/// Prepared request test item ready for bottom-up batch execution in [`run_inline_request_tests`].
pub struct QueuedInlineRequestTest {
    pub request_id: RequestId,
    pub request_name: String,
    pub scope_label: String,
    pub plan: ResolvedRequestPlan,
    pub assertions: Vec<AssertionRule>,
}

/// Executes a bottom-up batch of [`QueuedInlineRequestTest`] items sequentially against `ctx` and
/// `executor`, returning per-request outcomes alongside an aggregate secret-redacted
/// [`TestRunReport`].
pub async fn run_inline_request_tests<E: HttpExecutor>(
    items: Vec<QueuedInlineRequestTest>,
    ctx: &ExecutionContext,
    executor: &E,
) -> (
    Vec<(RequestId, ExecutionOutcome, Vec<AssertionResult>)>,
    TestRunReport,
) {
    let suite_start = Instant::now();
    let mut per_request = Vec::with_capacity(items.len());
    let mut case_results = Vec::with_capacity(items.len());

    for item in items {
        let case_start = Instant::now();
        let (outcome, assertion_results) =
            execute_resolved_plan_with_assertions(item.plan, &item.assertions, ctx, executor).await;
        let case_ms = u64::try_from(case_start.elapsed().as_millis()).unwrap_or(u64::MAX);

        let (passed, error) = match &outcome {
            ExecutionOutcome::Success { .. } => (assertion_results.iter().all(|a| a.passed), None),
            ExecutionOutcome::ValidationFailed(issues) => (
                false,
                Some(format!(
                    "Pre-flight validation failed ({} issue(s))",
                    issues.len()
                )),
            ),
            ExecutionOutcome::HttpFailed { error, .. } => (false, Some(error.to_string())),
            ExecutionOutcome::Error(msg) => (false, Some(msg.clone())),
        };

        let status = if passed {
            TestCaseStatus::Passed
        } else {
            TestCaseStatus::Failed
        };
        case_results.push(TestCaseRunResult::with_status(
            None,
            item.request_name,
            item.scope_label,
            status,
            case_ms,
            assertion_results.clone(),
            error,
        ));
        per_request.push((item.request_id, outcome, assertion_results));
    }

    let total_ms = u64::try_from(suite_start.elapsed().as_millis()).unwrap_or(u64::MAX);
    let report = TestRunReport::from_results(case_results, total_ms);
    (per_request, report)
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
    execute_collection_request_with_overrides(
        collection, selection, request_id, None, vault, ctx, executor,
    )
    .await
}

/// End-to-end execution of `request_id` inside an in-memory `collection` with an optional
/// 4th-layer ephemeral [`RuntimeOverrides`].
pub async fn execute_collection_request_with_overrides<V: SecretVault, E: HttpExecutor>(
    collection: &Collection,
    selection: EnvironmentSelection,
    request_id: RequestId,
    runtime_overrides: Option<&RuntimeOverrides>,
    vault: &V,
    ctx: &ExecutionContext,
    executor: &E,
) -> Result<ExecutionOutcome, ServiceError> {
    let plan = resolve_request_plan_with_overrides(
        collection,
        selection,
        request_id,
        runtime_overrides,
        vault,
        &ctx.global_proxy,
    )
    .await?;
    Ok(execute_resolved_plan(plan, ctx, executor).await)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::env::{EnvironmentEntry, ResolvedValue};
    use crate::model::HttpMethod;
    use crate::secrets::{InMemorySecretVault, SecretText};

    #[test]
    fn resolve_target_scheme_from_env_handles_secret_urls_and_whitespace() {
        // Arrange
        let mut env = ResolvedEnvironment::default();
        env.insert(
            "secret_http",
            ResolvedValue::Secret(Some(SecretText::new("http://internal.local:8080"))),
        );
        env.insert(
            "secret_https",
            ResolvedValue::Secret(Some(SecretText::new("https://internal.local"))),
        );
        env.insert("scheme", ResolvedValue::Plain(Some("http".to_owned())));

        // Act & Assert
        assert_eq!(
            resolve_target_scheme_from_env("{{secret_http}}/health", &env),
            "http"
        );
        assert_eq!(
            resolve_target_scheme_from_env("{{secret_https}}/cb?next=http://example.com", &env),
            "https"
        );
        assert_eq!(
            resolve_target_scheme_from_env(" https://api.example.com/items", &env),
            "https"
        );
        assert_eq!(
            resolve_target_scheme_from_env("{{scheme}}://localhost:8080/ok", &env),
            "http"
        );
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
