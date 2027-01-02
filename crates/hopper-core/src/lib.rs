//! Core domain models, error types, async port traits, and services for Hopper.

/// Current Hopper version compiled into binaries.
///
/// Release builds may override `CARGO_PKG_VERSION` at compile time via `HOPPER_VERSION`
/// (e.g., `0.2.1` stripped from a Git tag `v0.2.1`). Empty `HOPPER_VERSION=""` falls back
/// to `CARGO_PKG_VERSION`.
pub const HOPPER_VERSION: &str = match option_env!("HOPPER_VERSION") {
    Some(version) if !version.is_empty() => version,
    _ => env!("CARGO_PKG_VERSION"),
};

pub mod cookies;
pub mod diagnostics;
pub mod env;
pub mod execution;
pub mod jwt;
pub mod model;
pub mod oauth2;
pub mod ports;
pub mod proxy;
pub mod response_preview;
pub mod runner;
pub mod secrets;
pub mod selector;
pub mod service;
pub mod template;
pub mod testing;
pub mod tree_ops;
pub mod xml;

pub use cookies::{
    CookieJar, CookieJarEpoch, MAX_COOKIE_BYTES_PER_COLLECTION, MAX_COOKIE_BYTES_PER_COOKIE,
    MAX_COOKIES_PER_COLLECTION,
};
pub use diagnostics::{
    ExecutionOutcome, InspectEnvEntry, InspectedVariable, MAX_TRACE_BODY_BYTES,
    RequestAttemptSummary, TraceExportFormat, UrlPreview, VariableSourceLayer, build_url_preview,
    collect_assertion_rule_template_references, collect_auth_template_references,
    collect_options_template_references, collect_proxy_template_references,
    collect_request_execution_template_references, collect_request_template_references,
    collect_template_references, expand_referenced_plain_keys, format_outcome_trace,
    format_outcome_trace_with_limit, inspect_request_variables, resolve_inspected_variables,
};

pub use env::{
    Environment, EnvironmentEntry, EnvironmentError, EnvironmentId, EnvironmentSelection,
    EnvironmentValue, ResolvedEnvironment, ResolvedValue, RuntimeOverrides,
    resolve_environment_for_collection, resolve_environment_for_collection_with_overrides,
    resolve_environment_for_collection_with_selection, resolve_environment_for_folder,
    resolve_environment_for_folder_with_overrides, resolve_environment_for_folder_with_selection,
    resolve_environment_for_request, resolve_environment_for_request_with_overrides,
    resolve_environment_for_request_with_selection, resolve_environment_for_scope_selective,
    resolve_environment_preview_for_request,
    resolve_environment_preview_for_request_with_selection, scope_requires_encrypted_secrets,
};
#[cfg(any(test, feature = "test-utils"))]
pub use execution::MockHttpExecutor;
pub use execution::{
    DEFAULT_MAX_MULTIPART_FILE_BYTES, HttpError, HttpExecutionOptions, HttpExecutor, HttpResponse,
    PreparedBody, PreparedHeader, PreparedHttpRequest, RedirectHop, ResponseTimings, TlsInfo,
    ValidationIssue, prepare_request, prepare_request_with_options,
    resolve_execution_options_for_chain, validate_request_with_options,
};
pub use jwt::{
    DEFAULT_JWT_EXPIRY_SKEW, JwtCacheKey, JwtError, JwtMetadataKey, JwtTokenCache,
    ResolvedJwtClaim, ResolvedJwtHmacConfig, SignedJwtToken, acquire_jwt_hmac_token,
    acquire_jwt_hmac_token_at, compute_jwt_metadata_key, decode_signing_secret,
    expand_jwt_hmac_config, jwt_expiry_skew_secs, preview_jwt_metadata_key, sign_jwt_hmac,
    sign_jwt_hmac_at,
};
pub use model::{
    ApiKeyLocation, ApiRequest, AuthConfig, AuthValue, COLLECTION_SCHEMA_VERSION, Collection,
    CollectionId, DEFAULT_JWT_TTL_SECONDS, DomainError, Folder, FolderId, HttpMethod,
    JwtClaimValueType, JwtCustomClaim, JwtHmacAlgorithm, JwtHmacConfig, JwtSecretEncoding,
    KeyValueEntry, MAX_JWT_TTL_SECONDS, MultipartField, MultipartFieldValue,
    OAuth2ClientAuthMethod, OAuth2ClientCredentialsConfig, OptionValue, ProxyConfig, RequestBody,
    RequestId, RequestOptionsOverrides, SecretClearCounts,
};
pub use oauth2::{
    DEFAULT_TOKEN_EXPIRY_SKEW, OAuth2CacheKey, OAuth2Error, OAuth2Token, OAuth2TokenCache,
    OidcDiscoveryDocument, ResolvedOAuth2ClientCredentials, acquire_client_credentials_token,
    build_oidc_discovery_url, discover_oidc_configuration, discover_oidc_configuration_with_proxy,
    expand_oauth2_client_credentials, fetch_client_credentials_token,
};
pub use ports::{
    CollectionStore, InMemoryCollectionStore, InMemoryVaultHeaderStore, StoreError,
    VaultHeaderStore,
};
pub use proxy::{
    GlobalProxyConfig, GlobalProxyMode, ProxyResolutionError, ProxyScheme, ResolvedProxy,
    extract_url_scheme, resolve_collection_proxy, resolve_manual_proxy, resolve_oauth2_token_proxy,
};
pub use response_preview::{
    MAX_INLINE_PREVIEW_BYTES, ResponsePreview, build_response_preview,
    build_response_preview_with_limit, decode_utf8_prefix, format_bytes,
};
pub use runner::{
    ExecutionContext, QueuedInlineRequestTest, ResolvedRequestPlan, execute_collection_request,
    execute_collection_request_with_overrides, execute_resolved_plan,
    execute_resolved_plan_with_assertions, resolve_request_plan,
    resolve_request_plan_with_overrides, resolve_request_plan_with_overrides_and_keys,
    resolve_target_scheme_from_env, run_inline_request_tests,
};
#[cfg(any(test, feature = "test-utils"))]
pub use secrets::InMemorySecretVault;
pub use secrets::{
    EncryptedSecret, KdfParams, SecretText, SecretVault, VAULT_FORMAT_VERSION, VaultError,
    VaultHeader,
};
pub use selector::{
    AmbiguousCandidate, SelectorEntry, SelectorError, collect_collection_folder_selectors,
    collect_collection_request_selectors, resolve_selector,
};
pub use service::{
    AuthInput, AuthValueInput, ResolvedAuth, ResolvedAuthValue, ServiceError, WorkspaceService,
};
pub use template::{ExpandedText, expand_template};
pub use testing::{
    AssertionResult, AssertionRule, DurationMatcher, ExtractBlock, ExtractFormat, ExtractRule,
    ExtractionError, InlineTestTarget, NumericMatcher, QueryError, ReturnExpr, StatusMatcher,
    StringMatcher, TEST_REPORT_SCHEMA_VERSION, TestCase, TestCaseId, TestCaseRunResult,
    TestCaseStatus, TestContext, TestExpr, TestInvocation, TestRunReport, TestStep, TestSuite,
    TestVarBinding, ValueMatcher, XmlDocument, collect_bottom_up_inline_request_tests,
    evaluate_assertions, evaluate_assertions_with_ctx_param, evaluate_extractions,
    is_sensitive_response_header, query_json_path, query_xml_path, validate_assertion_rule,
    validate_extract_rule, validate_json_path, validate_xml_path,
};
pub use tree_ops::{
    BrokenRefKind, BrokenTestRef, CleanupSummary, CollidingIdKind, CrossCollectionIdCollision,
    EnvVisibilityGap, InheritanceChange, MoveDestination, MutationImpact, TreeNodeRef, TreeOpError,
    TreeScope, analyze_delete_impact, analyze_move_impact, collect_test_suite_template_references,
    find_broken_and_transitive_case_ids, find_broken_test_references,
    find_cross_collection_id_collisions, find_newly_broken_test_references,
    move_between_collections, move_within_collection, prune_broken_test_references,
    prune_newly_broken_test_references,
};
pub use xml::{format_xml_pretty, is_xml_content_type, validate_xml};
