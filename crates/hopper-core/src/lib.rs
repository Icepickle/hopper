//! Core domain models, error types, async port traits, and services for Hopper.

pub mod cookies;
pub mod env;
pub mod execution;
pub mod model;
pub mod oauth2;
pub mod ports;
pub mod proxy;
pub mod secrets;
pub mod service;
pub mod template;
pub mod xml;

pub use cookies::{CookieJar, CookieJarEpoch, MAX_COOKIES_PER_COLLECTION};

pub use env::{
    Environment, EnvironmentEntry, EnvironmentError, EnvironmentId, EnvironmentSelection,
    EnvironmentValue, ResolvedEnvironment, ResolvedValue, resolve_environment_for_collection,
    resolve_environment_for_collection_with_selection, resolve_environment_for_folder,
    resolve_environment_for_folder_with_selection, resolve_environment_for_request,
    resolve_environment_for_request_with_selection, resolve_environment_preview_for_request,
    resolve_environment_preview_for_request_with_selection,
};
#[cfg(any(test, feature = "test-utils"))]
pub use execution::MockHttpExecutor;
pub use execution::{
    DEFAULT_MAX_MULTIPART_FILE_BYTES, HttpError, HttpExecutionOptions, HttpExecutor, HttpResponse,
    PreparedBody, PreparedHeader, PreparedHttpRequest, RedirectHop, ResponseTimings, TlsInfo,
    ValidationIssue, prepare_request, prepare_request_with_options,
    resolve_execution_options_for_chain, validate_request_with_options,
};
pub use model::{
    ApiKeyLocation, ApiRequest, AuthConfig, AuthValue, COLLECTION_SCHEMA_VERSION, Collection,
    CollectionId, DomainError, Folder, FolderId, HttpMethod, KeyValueEntry, MultipartField,
    MultipartFieldValue, OAuth2ClientAuthMethod, OAuth2ClientCredentialsConfig, OptionValue,
    ProxyConfig, RequestBody, RequestId, RequestOptionsOverrides, SecretClearCounts,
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
    resolve_collection_proxy, resolve_manual_proxy, resolve_oauth2_token_proxy,
};
#[cfg(any(test, feature = "test-utils"))]
pub use secrets::InMemorySecretVault;
pub use secrets::{
    EncryptedSecret, KdfParams, SecretText, SecretVault, VAULT_FORMAT_VERSION, VaultError,
    VaultHeader,
};
pub use service::{
    AuthInput, AuthValueInput, ResolvedAuth, ResolvedAuthValue, ServiceError, WorkspaceService,
};
pub use template::{ExpandedText, expand_template};
pub use xml::{format_xml_pretty, is_xml_content_type, validate_xml};
