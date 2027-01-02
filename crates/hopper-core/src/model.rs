//! Domain models for Hopper collections, folders, authentication, and HTTP requests.

use std::collections::HashMap;
use std::fmt;

use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;

use crate::env::{Environment, EnvironmentEntry, EnvironmentId, EnvironmentValue};
use crate::secrets::EncryptedSecret;
use crate::testing::{TestCaseId, TestSuite};
use crate::tree_ops::TreeScope;

/// Current persisted schema version for [`Collection`] documents.
pub const COLLECTION_SCHEMA_VERSION: u32 = 1;

/// Errors raised when enforcing domain invariants on collections, folders, or requests.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum DomainError {
    #[error("{entity} name cannot be empty")]
    EmptyName { entity: &'static str },

    #[error("environment '{0}' does not belong to this collection")]
    EnvironmentNotFound(EnvironmentId),
}

pub(crate) fn validate_non_blank(
    entity: &'static str,
    value: impl Into<String>,
) -> Result<String, DomainError> {
    let value = value.into();
    if value.trim().is_empty() {
        return Err(DomainError::EmptyName { entity });
    }
    Ok(value)
}

macro_rules! define_id {
    ($(#[$meta:meta])* $name:ident) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
        #[serde(transparent)]
        pub struct $name(Uuid);

        impl $name {
            /// Generates a new random identifier.
            #[must_use]
            pub fn new() -> Self {
                Self(Uuid::new_v4())
            }

            /// Wraps an existing [`Uuid`].
            #[must_use]
            pub const fn from_uuid(id: Uuid) -> Self {
                Self(id)
            }

            /// Returns the underlying [`Uuid`].
            #[must_use]
            pub const fn as_uuid(&self) -> Uuid {
                self.0
            }
        }

        impl Default for $name {
            fn default() -> Self {
                Self::new()
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                self.0.fmt(f)
            }
        }

        impl std::str::FromStr for $name {
            type Err = uuid::Error;

            fn from_str(s: &str) -> Result<Self, Self::Err> {
                Uuid::parse_str(s).map(Self)
            }
        }
    };
}

define_id!(
    /// Stable unique identifier for a [`Collection`].
    CollectionId
);

define_id!(
    /// Stable unique identifier for a [`Folder`].
    FolderId
);

define_id!(
    /// Stable unique identifier for an [`ApiRequest`].
    RequestId
);

/// Supported HTTP methods for an [`ApiRequest`].
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum HttpMethod {
    Get,
    Post,
    Put,
    Patch,
    Delete,
    Head,
    Options,
    Custom(String),
}

impl HttpMethod {
    /// Returns the canonical uppercase HTTP method token string (or custom raw token).
    #[must_use]
    pub fn as_str(&self) -> &str {
        match self {
            Self::Get => "GET",
            Self::Post => "POST",
            Self::Put => "PUT",
            Self::Patch => "PATCH",
            Self::Delete => "DELETE",
            Self::Head => "HEAD",
            Self::Options => "OPTIONS",
            Self::Custom(raw) => raw.as_str(),
        }
    }
}

impl fmt::Display for HttpMethod {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Key-value pair used for headers and query parameters.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyValueEntry {
    pub name: String,
    pub value: String,
    pub enabled: bool,
}

impl KeyValueEntry {
    /// Creates an enabled key-value entry.
    #[must_use]
    pub fn new(name: impl Into<String>, value: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            value: value.into(),
            enabled: true,
        }
    }
}

/// Placement for an API key credential.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApiKeyLocation {
    Header,
    Query,
}

/// Value inside an [`AuthConfig`] credential field: either a template/plain string or an encrypted secret.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", content = "data", rename_all = "snake_case")]
pub enum AuthValue {
    Plain(String),
    Secret(Option<EncryptedSecret>),
}

/// How OAuth2 client credentials are sent to the token endpoint (RFC 6749 §2.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OAuth2ClientAuthMethod {
    /// HTTP Basic header (`Authorization: Basic base64(urlencode(client_id):urlencode(client_secret))`).
    #[default]
    BasicHeader,
    /// `client_id` and `client_secret` form fields inside the `application/x-www-form-urlencoded` body.
    RequestBody,
}

/// Persisted OAuth2 Client Credentials grant configuration.
///
/// Ephemeral access tokens are never stored here; they live strictly in zeroizing memory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OAuth2ClientCredentialsConfig {
    /// Token endpoint URL (supports `{{env}}` / `{{?env}}` templates).
    pub token_url: String,
    /// OAuth2 client identifier (plain text or `{{env}}` template).
    pub client_id: String,
    /// OAuth2 client secret (plain/template or encrypted vault secret).
    pub client_secret: AuthValue,
    /// Optional space-separated scopes (supports `{{env}}` templates).
    #[serde(default)]
    pub scope: Option<String>,
    /// Client authentication style (`basic_header` or `request_body`).
    #[serde(default)]
    pub client_auth: OAuth2ClientAuthMethod,
}

/// Default lifetime (in seconds) for locally signed HMAC JWT tokens (5 minutes).
pub const DEFAULT_JWT_TTL_SECONDS: u64 = 300;

/// Maximum permitted lifetime (in seconds) for locally signed HMAC JWT tokens (20 minutes).
pub const MAX_JWT_TTL_SECONDS: u64 = 1200;

const fn default_true() -> bool {
    true
}

const fn default_jwt_ttl_seconds() -> u64 {
    DEFAULT_JWT_TTL_SECONDS
}

/// Supported HMAC signing algorithms for local JWT authentication (RFC 7518 §3.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum JwtHmacAlgorithm {
    #[default]
    Hs256,
    Hs384,
    Hs512,
}

impl JwtHmacAlgorithm {
    /// Returns the RFC 7518 `alg` header identifier.
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Hs256 => "HS256",
            Self::Hs384 => "HS384",
            Self::Hs512 => "HS512",
        }
    }
}

impl fmt::Display for JwtHmacAlgorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// How the HMAC JWT signing secret string is decoded into raw key bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JwtSecretEncoding {
    /// Raw UTF-8 bytes of the secret string.
    #[default]
    Utf8,
    /// Standard Base64-decoded bytes of the secret string.
    Base64,
}

/// Value encoding mode for a custom JWT claim row.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JwtClaimValueType {
    /// Always emit the expanded value as a JSON string.
    #[default]
    Text,
    /// Parse the expanded value as JSON (numbers, booleans, arrays, objects, null, or quoted string).
    Json,
}

/// Single custom claim attached to a [`JwtHmacConfig`].
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct JwtCustomClaim {
    pub name: String,
    pub value: String,
    #[serde(default)]
    pub value_type: JwtClaimValueType,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

impl JwtCustomClaim {
    /// Creates an enabled string (`Text`) custom claim.
    #[must_use]
    pub fn text(name: impl Into<String>, value: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            value: value.into(),
            value_type: JwtClaimValueType::Text,
            enabled: true,
        }
    }

    /// Creates an enabled typed (`Json`) custom claim.
    #[must_use]
    pub fn json(name: impl Into<String>, value: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            value: value.into(),
            value_type: JwtClaimValueType::Json,
            enabled: true,
        }
    }
}

/// Persisted local HMAC-signed JWT authentication configuration.
///
/// Generated JWT tokens are never stored here; they live strictly in zeroizing memory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JwtHmacConfig {
    /// HMAC algorithm (`HS256`, `HS384`, or `HS512`).
    #[serde(default)]
    pub algorithm: JwtHmacAlgorithm,
    /// Signing key (plain/template or encrypted vault secret).
    pub secret: AuthValue,
    /// Whether `secret` is interpreted as raw UTF-8 bytes or Base64-encoded bytes.
    #[serde(default)]
    pub secret_encoding: JwtSecretEncoding,
    /// Optional `iss` (issuer) claim (supports `{{env}}` templates).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuer: Option<String>,
    /// Optional `sub` (subject) claim (supports `{{env}}` templates).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    /// Optional `aud` (audience) claim; comma-separated entries emit a JSON array.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audience: Option<String>,
    /// When `true`, even a single `aud` value is serialized as a 1-element JSON array.
    #[serde(default)]
    pub audience_as_array: bool,
    /// Token lifetime in seconds (`1..=1200`, max 20 minutes).
    #[serde(default = "default_jwt_ttl_seconds")]
    pub ttl_seconds: u64,
    /// When `true`, includes `nbf` equal to `iat`.
    #[serde(default)]
    pub include_nbf: bool,
    /// When `true`, includes a freshly generated UUID v4 `jti` claim.
    #[serde(default)]
    pub include_jti: bool,
    /// When `true`, bypasses in-memory token reuse and signs a fresh JWT on every request.
    #[serde(default)]
    pub fresh_token_per_request: bool,
    /// Optional custom payload claims.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub custom_claims: Vec<JwtCustomClaim>,
}

/// Authentication configuration supporting cascading inheritance across collection, folders, and requests.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum AuthConfig {
    #[default]
    Inherit,
    None,
    Bearer {
        token: AuthValue,
    },
    Basic {
        username: String,
        password: AuthValue,
    },
    ApiKey {
        key: String,
        value: AuthValue,
        location: ApiKeyLocation,
        /// Optional header value prefix (e.g. `"ApiKey"` -> `Authorization: ApiKey <value>`).
        /// Applied only when `location` is [`ApiKeyLocation::Header`].
        #[serde(default, skip_serializing_if = "Option::is_none")]
        prefix: Option<String>,
    },
    OAuth2ClientCredentials(OAuth2ClientCredentialsConfig),
    JwtHmac(JwtHmacConfig),
}

impl AuthConfig {
    /// Returns a reference to the stored encrypted secret payload, if this auth mode holds one.
    #[must_use]
    pub const fn encrypted_secret(&self) -> Option<&EncryptedSecret> {
        match self {
            Self::Bearer {
                token: AuthValue::Secret(Some(enc)),
            }
            | Self::Basic {
                password: AuthValue::Secret(Some(enc)),
                ..
            }
            | Self::ApiKey {
                value: AuthValue::Secret(Some(enc)),
                ..
            }
            | Self::OAuth2ClientCredentials(OAuth2ClientCredentialsConfig {
                client_secret: AuthValue::Secret(Some(enc)),
                ..
            })
            | Self::JwtHmac(JwtHmacConfig {
                secret: AuthValue::Secret(Some(enc)),
                ..
            }) => Some(enc),
            _ => None,
        }
    }

    /// Replaces the credential slot of a secret-capable auth mode with `encrypted`, leaving
    /// non-credential modes (`Inherit`, `None`) unchanged.
    #[must_use]
    pub fn with_encrypted_secret(self, encrypted: EncryptedSecret) -> Self {
        match self {
            Self::Bearer { .. } => Self::Bearer {
                token: AuthValue::Secret(Some(encrypted)),
            },
            Self::Basic { username, .. } => Self::Basic {
                username,
                password: AuthValue::Secret(Some(encrypted)),
            },
            Self::ApiKey {
                key,
                location,
                prefix,
                ..
            } => Self::ApiKey {
                key,
                value: AuthValue::Secret(Some(encrypted)),
                location,
                prefix,
            },
            Self::OAuth2ClientCredentials(mut cfg) => {
                cfg.client_secret = AuthValue::Secret(Some(encrypted));
                Self::OAuth2ClientCredentials(cfg)
            }
            Self::JwtHmac(mut cfg) => {
                cfg.secret = AuthValue::Secret(Some(encrypted));
                Self::JwtHmac(cfg)
            }
            other => other,
        }
    }

    /// Resets any encrypted secret credential payload to unset (`None`) while keeping the field
    /// configured as a secret. Returns `true` if a secret ciphertext was cleared.
    pub fn clear_encrypted_secret(&mut self) -> bool {
        match self {
            Self::Bearer {
                token: token @ AuthValue::Secret(Some(_)),
            } => {
                *token = AuthValue::Secret(None);
                true
            }
            Self::Basic {
                password: password @ AuthValue::Secret(Some(_)),
                ..
            } => {
                *password = AuthValue::Secret(None);
                true
            }
            Self::ApiKey {
                value: value @ AuthValue::Secret(Some(_)),
                ..
            } => {
                *value = AuthValue::Secret(None);
                true
            }
            Self::OAuth2ClientCredentials(OAuth2ClientCredentialsConfig {
                client_secret: client_secret @ AuthValue::Secret(Some(_)),
                ..
            }) => {
                *client_secret = AuthValue::Secret(None);
                true
            }
            Self::JwtHmac(JwtHmacConfig {
                secret: secret @ AuthValue::Secret(Some(_)),
                ..
            }) => {
                *secret = AuthValue::Secret(None);
                true
            }
            _ => false,
        }
    }
}

/// Counts of encrypted environment and authentication secrets cleared in place.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SecretClearCounts {
    pub env_secrets_cleared: usize,
    pub auth_secrets_cleared: usize,
}

/// Option value that may be a typed literal or a `{{var}}` / `{{?var}}` template string.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum OptionValue<T> {
    Literal(T),
    Template(String),
}

impl<T> OptionValue<T> {
    /// Creates an environment-templated option value (e.g., `"{{?verify_tls}}"`).
    #[must_use]
    pub fn template(value: impl Into<String>) -> Self {
        Self::Template(value.into())
    }
}

impl<T> From<T> for OptionValue<T> {
    fn from(value: T) -> Self {
        Self::Literal(value)
    }
}

/// Optional per-level HTTP execution overrides cascading across collection, folders, and requests.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequestOptionsOverrides {
    #[serde(default)]
    pub timeout_ms: Option<OptionValue<u64>>,
    #[serde(default)]
    pub follow_redirects: Option<OptionValue<bool>>,
    #[serde(default)]
    pub max_redirects: Option<OptionValue<usize>>,
    #[serde(default)]
    pub verify_tls: Option<OptionValue<bool>>,
}

impl RequestOptionsOverrides {
    /// Applies every set field from `other` on top of `self` (child overrides parent).
    pub fn merge_from(&mut self, other: &Self) {
        if other.timeout_ms.is_some() {
            self.timeout_ms = other.timeout_ms.clone();
        }
        if other.follow_redirects.is_some() {
            self.follow_redirects = other.follow_redirects.clone();
        }
        if other.max_redirects.is_some() {
            self.max_redirects = other.max_redirects.clone();
        }
        if other.verify_tls.is_some() {
            self.verify_tls = other.verify_tls.clone();
        }
    }
}

/// Value of a single field inside a [`RequestBody::MultipartForm`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum MultipartFieldValue {
    Text {
        value: String,
    },
    File {
        /// Local file path (supports `{{env}}` templates).
        path: String,
        /// Optional explicit MIME type (guessed from extension when omitted).
        #[serde(default)]
        content_type: Option<String>,
    },
}

/// A single form field inside a [`RequestBody::MultipartForm`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MultipartField {
    pub name: String,
    pub value: MultipartFieldValue,
    pub enabled: bool,
}

impl MultipartField {
    /// Creates an enabled text multipart field.
    #[must_use]
    pub fn text(name: impl Into<String>, value: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            value: MultipartFieldValue::Text {
                value: value.into(),
            },
            enabled: true,
        }
    }

    /// Creates an enabled file upload multipart field.
    #[must_use]
    pub fn file(
        name: impl Into<String>,
        path: impl Into<String>,
        content_type: Option<String>,
    ) -> Self {
        Self {
            name: name.into(),
            value: MultipartFieldValue::File {
                path: path.into(),
                content_type,
            },
            enabled: true,
        }
    }
}

/// Body payload configured on an [`ApiRequest`].
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RequestBody {
    #[default]
    None,
    Text {
        content: String,
        content_type: Option<String>,
    },
    FormUrlEncoded {
        #[serde(default)]
        fields: Vec<KeyValueEntry>,
    },
    MultipartForm {
        #[serde(default)]
        fields: Vec<MultipartField>,
    },
}

/// A saved HTTP request definition inside a collection or folder.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiRequest {
    id: RequestId,
    name: String,
    #[serde(default)]
    description: Option<String>,
    method: HttpMethod,
    url: String,
    #[serde(default)]
    query_params: Vec<KeyValueEntry>,
    #[serde(default)]
    headers: Vec<KeyValueEntry>,
    #[serde(default)]
    body: RequestBody,
    #[serde(default)]
    auth: AuthConfig,
    #[serde(default)]
    request_options: RequestOptionsOverrides,
    #[serde(default, skip_serializing_if = "TestSuite::is_empty")]
    tests: TestSuite,
}

impl ApiRequest {
    /// Creates a new request with a generated [`RequestId`].
    pub fn new(
        name: impl Into<String>,
        method: HttpMethod,
        url: impl Into<String>,
    ) -> Result<Self, DomainError> {
        Ok(Self {
            id: RequestId::new(),
            name: validate_non_blank("request", name)?,
            description: None,
            method,
            url: url.into(),
            query_params: Vec::new(),
            headers: Vec::new(),
            body: RequestBody::None,
            auth: AuthConfig::Inherit,
            request_options: RequestOptionsOverrides::default(),
            tests: TestSuite::default(),
        })
    }

    /// Returns the request's unique identifier.
    #[must_use]
    pub const fn id(&self) -> RequestId {
        self.id
    }

    /// Returns the display name of the request.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Renames the request after validating that the new name is non-blank.
    pub fn rename(&mut self, name: impl Into<String>) -> Result<(), DomainError> {
        self.name = validate_non_blank("request", name)?;
        Ok(())
    }

    /// Returns the optional request description.
    #[must_use]
    pub fn description(&self) -> Option<&str> {
        self.description.as_deref()
    }

    /// Updates the optional request description.
    pub fn set_description(&mut self, description: Option<String>) {
        self.description = description;
    }

    /// Returns the HTTP method.
    #[must_use]
    pub const fn method(&self) -> &HttpMethod {
        &self.method
    }

    /// Updates the HTTP method.
    pub fn set_method(&mut self, method: HttpMethod) {
        self.method = method;
    }

    /// Returns the configured URL template.
    #[must_use]
    pub fn url(&self) -> &str {
        &self.url
    }

    /// Updates the URL template.
    pub fn set_url(&mut self, url: impl Into<String>) {
        self.url = url.into();
    }

    /// Returns configured query parameters.
    #[must_use]
    pub fn query_params(&self) -> &[KeyValueEntry] {
        &self.query_params
    }

    /// Appends a query parameter entry.
    pub fn add_query_param(&mut self, param: KeyValueEntry) {
        self.query_params.push(param);
    }

    /// Replaces all query parameters.
    pub fn set_query_params(&mut self, query_params: Vec<KeyValueEntry>) {
        self.query_params = query_params;
    }

    /// Returns configured headers.
    #[must_use]
    pub fn headers(&self) -> &[KeyValueEntry] {
        &self.headers
    }

    /// Appends a header entry.
    pub fn add_header(&mut self, header: KeyValueEntry) {
        self.headers.push(header);
    }

    /// Replaces all headers.
    pub fn set_headers(&mut self, headers: Vec<KeyValueEntry>) {
        self.headers = headers;
    }

    /// Returns the configured request body.
    #[must_use]
    pub const fn body(&self) -> &RequestBody {
        &self.body
    }

    /// Updates the request body.
    pub fn set_body(&mut self, body: RequestBody) {
        self.body = body;
    }

    /// Returns the request authentication configuration.
    #[must_use]
    pub const fn auth(&self) -> &AuthConfig {
        &self.auth
    }

    /// Updates the request authentication configuration.
    pub fn set_auth(&mut self, auth: AuthConfig) {
        self.auth = auth;
    }

    /// Returns request-level HTTP execution option overrides.
    #[must_use]
    pub const fn request_options(&self) -> &RequestOptionsOverrides {
        &self.request_options
    }

    /// Updates request-level HTTP execution option overrides.
    pub fn set_request_options(&mut self, options: RequestOptionsOverrides) {
        self.request_options = options;
    }

    /// Returns assertions, extractions, and named test cases attached to this request.
    #[must_use]
    pub const fn tests(&self) -> &TestSuite {
        &self.tests
    }

    /// Replaces the test suite attached to this request.
    pub fn set_tests(&mut self, tests: TestSuite) {
        self.tests = tests;
    }

    pub(crate) fn tests_mut(&mut self) -> &mut TestSuite {
        &mut self.tests
    }

    /// Returns `true` when this request has at least one runnable assertion or test case.
    #[must_use]
    pub fn has_any_tests(&self) -> bool {
        self.tests.has_tests()
    }

    /// Creates a deep copy of this request with a fresh [`RequestId`] and `"<name> (Copy)"`.
    #[must_use]
    pub fn duplicate(&self) -> Self {
        let mut req_map = HashMap::new();
        let mut case_map = HashMap::new();
        self.duplicate_with_name(format!("{} (Copy)", self.name), &mut req_map, &mut case_map)
    }

    fn duplicate_with_name(
        &self,
        name: String,
        req_map: &mut HashMap<RequestId, RequestId>,
        case_map: &mut HashMap<TestCaseId, TestCaseId>,
    ) -> Self {
        let fresh_id = RequestId::new();
        req_map.insert(self.id, fresh_id);
        let tests = self.tests.clone_with_remapped_ids(req_map, case_map);
        Self {
            id: fresh_id,
            name,
            description: self.description.clone(),
            method: self.method.clone(),
            url: self.url.clone(),
            query_params: self.query_params.clone(),
            headers: self.headers.clone(),
            body: self.body.clone(),
            auth: self.auth.clone(),
            request_options: self.request_options.clone(),
            tests,
        }
    }
}

/// A hierarchical folder grouping requests, nested subfolders, and environment overrides.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Folder {
    id: FolderId,
    name: String,
    #[serde(default)]
    folders: Vec<Folder>,
    #[serde(default)]
    requests: Vec<ApiRequest>,
    #[serde(default)]
    environment_overrides: Vec<EnvironmentEntry>,
    #[serde(default)]
    auth: AuthConfig,
    #[serde(default)]
    request_options: RequestOptionsOverrides,
    #[serde(default, skip_serializing_if = "TestSuite::is_empty")]
    tests: TestSuite,
}

impl Folder {
    /// Creates an empty folder with a generated [`FolderId`].
    pub fn new(name: impl Into<String>) -> Result<Self, DomainError> {
        Ok(Self {
            id: FolderId::new(),
            name: validate_non_blank("folder", name)?,
            folders: Vec::new(),
            requests: Vec::new(),
            environment_overrides: Vec::new(),
            auth: AuthConfig::Inherit,
            request_options: RequestOptionsOverrides::default(),
            tests: TestSuite::default(),
        })
    }

    /// Returns the folder's unique identifier.
    #[must_use]
    pub const fn id(&self) -> FolderId {
        self.id
    }

    /// Returns the display name of the folder.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Renames the folder after validating that the new name is non-blank.
    pub fn rename(&mut self, name: impl Into<String>) -> Result<(), DomainError> {
        self.name = validate_non_blank("folder", name)?;
        Ok(())
    }

    /// Returns direct child folders.
    #[must_use]
    pub fn folders(&self) -> &[Folder] {
        &self.folders
    }

    /// Returns direct child requests.
    #[must_use]
    pub fn requests(&self) -> &[ApiRequest] {
        &self.requests
    }

    /// Creates a deep copy of this folder (and all nested subfolders/requests) with fresh
    /// [`FolderId`]s, [`RequestId`]s, and [`TestCaseId`]s (remapping downward test references)
    /// and `"<name> (Copy)"` on the duplicated root folder.
    #[must_use]
    pub fn duplicate(&self) -> Self {
        let mut req_map = HashMap::new();
        let mut case_map = HashMap::new();
        self.duplicate_with_name(format!("{} (Copy)", self.name), &mut req_map, &mut case_map)
    }

    fn duplicate_with_name(
        &self,
        name: String,
        req_map: &mut HashMap<RequestId, RequestId>,
        case_map: &mut HashMap<TestCaseId, TestCaseId>,
    ) -> Self {
        let folders = self
            .folders
            .iter()
            .map(|child| child.duplicate_with_name(child.name.clone(), req_map, case_map))
            .collect();
        let requests = self
            .requests
            .iter()
            .map(|req| req.duplicate_with_name(req.name.clone(), req_map, case_map))
            .collect();
        let tests = self.tests.clone_with_remapped_ids(req_map, case_map);
        Self {
            id: FolderId::new(),
            name,
            folders,
            requests,
            environment_overrides: self.environment_overrides.clone(),
            auth: self.auth.clone(),
            request_options: self.request_options.clone(),
            tests,
        }
    }

    /// Returns folder-level named test cases attached to this folder.
    #[must_use]
    pub const fn tests(&self) -> &TestSuite {
        &self.tests
    }

    /// Replaces the test suite attached to this folder.
    pub fn set_tests(&mut self, tests: TestSuite) {
        self.tests = tests;
    }

    pub(crate) fn tests_mut(&mut self) -> &mut TestSuite {
        &mut self.tests
    }

    pub(crate) fn folders_mut(&mut self) -> &mut [Folder] {
        &mut self.folders
    }

    pub(crate) fn requests_mut(&mut self) -> &mut [ApiRequest] {
        &mut self.requests
    }

    /// Returns `true` when this folder or any descendant folder/request defines at least one test.
    #[must_use]
    pub fn has_any_tests(&self) -> bool {
        self.tests.has_tests()
            || self.requests.iter().any(ApiRequest::has_any_tests)
            || self.folders.iter().any(Self::has_any_tests)
    }

    /// Returns environment override entries configured on this folder.
    #[must_use]
    pub fn environment_overrides(&self) -> &[EnvironmentEntry] {
        &self.environment_overrides
    }

    /// Replaces all environment override entries on this folder.
    pub fn set_environment_overrides(&mut self, entries: Vec<EnvironmentEntry>) {
        self.environment_overrides = entries;
    }

    /// Inserts or replaces an environment override entry by key.
    pub fn upsert_environment_override(&mut self, entry: EnvironmentEntry) {
        if let Some(existing) = self
            .environment_overrides
            .iter_mut()
            .find(|item| item.key() == entry.key())
        {
            *existing = entry;
        } else {
            self.environment_overrides.push(entry);
        }
    }

    /// Removes an environment override entry by key.
    pub fn remove_environment_override(&mut self, key: &str) -> Option<EnvironmentEntry> {
        let pos = self
            .environment_overrides
            .iter()
            .position(|item| item.key() == key)?;
        Some(self.environment_overrides.remove(pos))
    }

    /// Returns the folder authentication configuration.
    #[must_use]
    pub const fn auth(&self) -> &AuthConfig {
        &self.auth
    }

    /// Updates the folder authentication configuration.
    pub fn set_auth(&mut self, auth: AuthConfig) {
        self.auth = auth;
    }

    /// Returns folder-level HTTP execution option overrides.
    #[must_use]
    pub const fn request_options(&self) -> &RequestOptionsOverrides {
        &self.request_options
    }

    /// Updates folder-level HTTP execution option overrides.
    pub fn set_request_options(&mut self, options: RequestOptionsOverrides) {
        self.request_options = options;
    }

    /// Adds a request directly inside this folder.
    pub fn add_request(&mut self, request: ApiRequest) {
        self.requests.push(request);
    }

    /// Inserts a request directly inside this folder at `index` (clamped to `0..=len`, or appended
    /// when `index` is `None`).
    pub fn insert_request(&mut self, index: Option<usize>, request: ApiRequest) {
        match index {
            Some(i) => self.requests.insert(i.min(self.requests.len()), request),
            None => self.requests.push(request),
        }
    }

    /// Adds a nested subfolder inside this folder.
    pub fn add_folder(&mut self, folder: Folder) {
        self.folders.push(folder);
    }

    /// Inserts a nested subfolder directly inside this folder at `index` (clamped to `0..=len`, or
    /// appended when `index` is `None`).
    pub fn insert_folder(&mut self, index: Option<usize>, folder: Folder) {
        match index {
            Some(i) => self.folders.insert(i.min(self.folders.len()), folder),
            None => self.folders.push(folder),
        }
    }

    /// Removes a request by ID from this folder or any nested subfolder.
    pub fn remove_request(&mut self, id: RequestId) -> Option<ApiRequest> {
        remove_request_from(&mut self.requests, &mut self.folders, id)
    }

    /// Removes a subfolder by ID from this folder or any nested subfolder.
    pub fn remove_folder(&mut self, id: FolderId) -> Option<Folder> {
        remove_folder_from(&mut self.folders, id)
    }

    /// Finds a request by ID inside this folder or any nested subfolder.
    #[must_use]
    pub fn find_request(&self, id: RequestId) -> Option<&ApiRequest> {
        find_request_in(&self.requests, &self.folders, id)
    }

    /// Finds a mutable request by ID inside this folder or any nested subfolder.
    pub fn find_request_mut(&mut self, id: RequestId) -> Option<&mut ApiRequest> {
        find_request_mut_in(&mut self.requests, &mut self.folders, id)
    }

    /// Finds a subfolder by ID inside this folder or any nested subfolder.
    #[must_use]
    pub fn find_folder(&self, id: FolderId) -> Option<&Folder> {
        find_folder_in(&self.folders, id)
    }

    /// Finds a mutable subfolder by ID inside this folder or any nested subfolder.
    pub fn find_folder_mut(&mut self, id: FolderId) -> Option<&mut Folder> {
        find_folder_mut_in(&mut self.folders, id)
    }
}

/// Per-collection outbound HTTP/SOCKS5 proxy setting (with optional vault-encrypted password).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum ProxyConfig {
    /// Inherit the global non-secret proxy setting from app settings (Direct / System Env / Manual).
    #[default]
    Inherit,
    /// Always connect directly, bypassing any global or system proxy.
    Direct,
    /// Use an explicit HTTP or SOCKS5 proxy for this collection (supports `{{env}}` templates).
    Manual {
        url: String,
        #[serde(default)]
        username: String,
        #[serde(default)]
        password: Option<AuthValue>,
        #[serde(default)]
        no_proxy: String,
    },
}

impl ProxyConfig {
    /// Returns a reference to any stored encrypted proxy password.
    #[must_use]
    pub const fn encrypted_secret(&self) -> Option<&EncryptedSecret> {
        match self {
            Self::Manual {
                password: Some(AuthValue::Secret(Some(enc))),
                ..
            } => Some(enc),
            _ => None,
        }
    }

    /// Resets any stored encrypted proxy password to unset (`None`). Returns `true` if cleared.
    pub fn clear_encrypted_secret(&mut self) -> bool {
        if let Self::Manual {
            password: Some(pw @ AuthValue::Secret(Some(_))),
            ..
        } = self
        {
            *pw = AuthValue::Secret(None);
            true
        } else {
            false
        }
    }
}

/// Top-level collection of folders, API requests, and named environments.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Collection {
    schema_version: u32,
    #[serde(default)]
    revision: u64,
    id: CollectionId,
    name: String,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    folders: Vec<Folder>,
    #[serde(default)]
    requests: Vec<ApiRequest>,
    #[serde(default)]
    base_environment: Vec<EnvironmentEntry>,
    #[serde(default)]
    environments: Vec<Environment>,
    #[serde(default)]
    default_environment_id: Option<EnvironmentId>,
    #[serde(default)]
    auth: AuthConfig,
    #[serde(default)]
    request_options: RequestOptionsOverrides,
    /// Opt-in per-collection in-memory RFC 6265 Cookie Jar.
    #[serde(default)]
    cookie_jar_enabled: bool,
    /// Per-collection proxy override (with optional vault-encrypted password).
    #[serde(default)]
    proxy: ProxyConfig,
    /// Collection-level declarative test cases.
    #[serde(default, skip_serializing_if = "TestSuite::is_empty")]
    tests: TestSuite,
}

impl Collection {
    /// Creates a new empty collection stamped with [`COLLECTION_SCHEMA_VERSION`].
    pub fn new(name: impl Into<String>) -> Result<Self, DomainError> {
        Ok(Self {
            schema_version: COLLECTION_SCHEMA_VERSION,
            revision: 0,
            id: CollectionId::new(),
            name: validate_non_blank("collection", name)?,
            description: None,
            folders: Vec::new(),
            requests: Vec::new(),
            base_environment: Vec::new(),
            environments: Vec::new(),
            default_environment_id: None,
            auth: AuthConfig::None,
            request_options: RequestOptionsOverrides::default(),
            cookie_jar_enabled: false,
            proxy: ProxyConfig::Inherit,
            tests: TestSuite::default(),
        })
    }

    /// Returns collection-level declarative test cases.
    #[must_use]
    pub const fn tests(&self) -> &TestSuite {
        &self.tests
    }

    /// Replaces the collection-level test suite.
    pub fn set_tests(&mut self, tests: TestSuite) {
        self.tests = tests;
    }

    /// Returns the [`TestSuite`] owned directly by `scope`, if that scope exists in this collection.
    #[must_use]
    pub fn suite_for_scope(&self, scope: TreeScope) -> Option<&TestSuite> {
        match scope {
            TreeScope::Collection => Some(self.tests()),
            TreeScope::Folder(fid) => self.find_folder(fid).map(Folder::tests),
            TreeScope::Request(rid) => self.find_request(rid).map(ApiRequest::tests),
        }
    }

    /// Replaces the [`TestSuite`] owned directly by `scope`, returning `true` if `scope` existed.
    pub fn set_suite_for_scope(&mut self, scope: TreeScope, suite: TestSuite) -> bool {
        match scope {
            TreeScope::Collection => {
                self.set_tests(suite);
                true
            }
            TreeScope::Folder(fid) => {
                if let Some(folder) = self.find_folder_mut(fid) {
                    folder.set_tests(suite);
                    true
                } else {
                    false
                }
            }
            TreeScope::Request(rid) => {
                if let Some(req) = self.find_request_mut(rid) {
                    req.set_tests(suite);
                    true
                } else {
                    false
                }
            }
        }
    }

    /// Returns the total number of folders in this collection (including nested subfolders).
    #[must_use]
    pub fn total_folder_count(&self) -> usize {
        fn count_in(folder: &Folder) -> usize {
            1 + folder.folders().iter().map(count_in).sum::<usize>()
        }
        self.folders.iter().map(count_in).sum()
    }

    /// Returns the total number of requests in this collection (at root and in all nested folders).
    #[must_use]
    pub fn total_request_count(&self) -> usize {
        fn count_in(folder: &Folder) -> usize {
            folder.requests().len() + folder.folders().iter().map(count_in).sum::<usize>()
        }
        self.requests.len() + self.folders.iter().map(count_in).sum::<usize>()
    }

    pub(crate) fn tests_mut(&mut self) -> &mut TestSuite {
        &mut self.tests
    }

    pub(crate) fn folders_mut(&mut self) -> &mut [Folder] {
        &mut self.folders
    }

    pub(crate) fn requests_mut(&mut self) -> &mut [ApiRequest] {
        &mut self.requests
    }

    /// Returns `true` when this collection or any contained folder/request defines at least one test.
    #[must_use]
    pub fn has_any_tests(&self) -> bool {
        self.tests.has_tests()
            || self.requests.iter().any(ApiRequest::has_any_tests)
            || self.folders.iter().any(Folder::has_any_tests)
    }

    /// Returns whether the in-memory Cookie Jar is enabled for requests in this collection.
    #[must_use]
    pub const fn cookie_jar_enabled(&self) -> bool {
        self.cookie_jar_enabled
    }

    /// Enables or disables the in-memory Cookie Jar for this collection.
    pub fn set_cookie_jar_enabled(&mut self, enabled: bool) {
        self.cookie_jar_enabled = enabled;
    }

    /// Returns this collection's proxy configuration.
    #[must_use]
    pub const fn proxy(&self) -> &ProxyConfig {
        &self.proxy
    }

    /// Updates this collection's proxy configuration.
    pub fn set_proxy(&mut self, proxy: ProxyConfig) {
        self.proxy = proxy;
    }

    /// Returns the persisted schema version.
    #[must_use]
    pub const fn schema_version(&self) -> u32 {
        self.schema_version
    }

    /// Returns the monotonically incremented revision counter for optimistic concurrency.
    #[must_use]
    pub const fn revision(&self) -> u64 {
        self.revision
    }

    /// Increments the collection revision counter after a mutation.
    pub fn bump_revision(&mut self) {
        self.revision = self.revision.saturating_add(1);
    }

    /// Returns the collection's unique identifier.
    #[must_use]
    pub const fn id(&self) -> CollectionId {
        self.id
    }

    /// Returns the display name of the collection.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Renames the collection after validating that the new name is non-blank.
    pub fn rename(&mut self, name: impl Into<String>) -> Result<(), DomainError> {
        self.name = validate_non_blank("collection", name)?;
        Ok(())
    }

    /// Returns the optional collection description.
    #[must_use]
    pub fn description(&self) -> Option<&str> {
        self.description.as_deref()
    }

    /// Updates the collection description.
    pub fn set_description(&mut self, description: Option<String>) {
        self.description = description;
    }

    /// Returns root-level folders in the collection.
    #[must_use]
    pub fn folders(&self) -> &[Folder] {
        &self.folders
    }

    /// Returns root-level requests in the collection.
    #[must_use]
    pub fn requests(&self) -> &[ApiRequest] {
        &self.requests
    }

    /// Returns shared base environment entries applied underneath all named environments.
    #[must_use]
    pub fn base_environment(&self) -> &[EnvironmentEntry] {
        &self.base_environment
    }

    /// Replaces all shared base environment entries.
    pub fn set_base_environment(&mut self, entries: Vec<EnvironmentEntry>) {
        self.base_environment = entries;
    }

    /// Inserts or replaces a collection base environment entry by key.
    pub fn upsert_base_environment_entry(&mut self, entry: EnvironmentEntry) {
        if let Some(existing) = self
            .base_environment
            .iter_mut()
            .find(|item| item.key() == entry.key())
        {
            *existing = entry;
        } else {
            self.base_environment.push(entry);
        }
    }

    /// Removes a collection base environment entry by key.
    pub fn remove_base_environment_entry(&mut self, key: &str) -> Option<EnvironmentEntry> {
        let pos = self
            .base_environment
            .iter()
            .position(|item| item.key() == key)?;
        Some(self.base_environment.remove(pos))
    }

    /// Returns named environments attached to this collection.
    #[must_use]
    pub fn environments(&self) -> &[Environment] {
        &self.environments
    }

    /// Adds a named environment to the collection.
    pub fn add_environment(&mut self, environment: Environment) {
        self.environments.push(environment);
    }

    /// Removes a named environment by ID, clearing `default_environment_id` if it matched.
    pub fn remove_environment(&mut self, id: EnvironmentId) -> Option<Environment> {
        let pos = self.environments.iter().position(|env| env.id() == id)?;
        if self.default_environment_id == Some(id) {
            self.default_environment_id = None;
        }
        Some(self.environments.remove(pos))
    }

    /// Finds an environment by ID.
    #[must_use]
    pub fn find_environment(&self, id: EnvironmentId) -> Option<&Environment> {
        self.environments.iter().find(|env| env.id() == id)
    }

    /// Finds a mutable environment by ID.
    pub fn find_environment_mut(&mut self, id: EnvironmentId) -> Option<&mut Environment> {
        self.environments.iter_mut().find(|env| env.id() == id)
    }

    /// Returns the default active environment ID, if configured.
    #[must_use]
    pub const fn default_environment_id(&self) -> Option<EnvironmentId> {
        self.default_environment_id
    }

    /// Sets the default active environment ID, rejecting IDs not present in this collection.
    pub fn set_default_environment(
        &mut self,
        id: Option<EnvironmentId>,
    ) -> Result<(), DomainError> {
        if let Some(env_id) = id
            && self.find_environment(env_id).is_none()
        {
            return Err(DomainError::EnvironmentNotFound(env_id));
        }
        self.default_environment_id = id;
        Ok(())
    }

    /// Returns the collection-level authentication configuration.
    #[must_use]
    pub const fn auth(&self) -> &AuthConfig {
        &self.auth
    }

    /// Updates the collection-level authentication configuration.
    pub fn set_auth(&mut self, auth: AuthConfig) {
        self.auth = auth;
    }

    /// Returns collection-level HTTP execution option overrides.
    #[must_use]
    pub const fn request_options(&self) -> &RequestOptionsOverrides {
        &self.request_options
    }

    /// Updates collection-level HTTP execution option overrides.
    pub fn set_request_options(&mut self, options: RequestOptionsOverrides) {
        self.request_options = options;
    }

    /// Adds a root-level request to the collection.
    pub fn add_request(&mut self, request: ApiRequest) {
        self.requests.push(request);
    }

    /// Inserts a root-level request at `index` (clamped to `0..=len`, or appended when `None`).
    pub fn insert_request(&mut self, index: Option<usize>, request: ApiRequest) {
        match index {
            Some(i) => self.requests.insert(i.min(self.requests.len()), request),
            None => self.requests.push(request),
        }
    }

    /// Adds a root-level folder to the collection.
    pub fn add_folder(&mut self, folder: Folder) {
        self.folders.push(folder);
    }

    /// Inserts a root-level folder at `index` (clamped to `0..=len`, or appended when `None`).
    pub fn insert_folder(&mut self, index: Option<usize>, folder: Folder) {
        match index {
            Some(i) => self.folders.insert(i.min(self.folders.len()), folder),
            None => self.folders.push(folder),
        }
    }

    /// Removes a request by ID from the collection root or any nested folder.
    pub fn remove_request(&mut self, id: RequestId) -> Option<ApiRequest> {
        remove_request_from(&mut self.requests, &mut self.folders, id)
    }

    /// Removes a folder by ID from the collection root or any nested subfolder.
    pub fn remove_folder(&mut self, id: FolderId) -> Option<Folder> {
        remove_folder_from(&mut self.folders, id)
    }

    /// Finds a request by ID anywhere in the collection.
    #[must_use]
    pub fn find_request(&self, id: RequestId) -> Option<&ApiRequest> {
        find_request_in(&self.requests, &self.folders, id)
    }

    /// Finds a mutable request by ID anywhere in the collection.
    pub fn find_request_mut(&mut self, id: RequestId) -> Option<&mut ApiRequest> {
        find_request_mut_in(&mut self.requests, &mut self.folders, id)
    }

    /// Finds a folder by ID anywhere in the collection.
    #[must_use]
    pub fn find_folder(&self, id: FolderId) -> Option<&Folder> {
        find_folder_in(&self.folders, id)
    }

    /// Counts encrypted secrets stored anywhere in this collection (base env, named envs,
    /// recursive folder overrides, and auth configurations).
    #[must_use]
    pub fn count_encrypted_secrets(&self) -> usize {
        let mut count = count_env_encrypted_secrets(&self.base_environment);
        for env in &self.environments {
            count += count_env_encrypted_secrets(env.entries());
        }
        if self.auth.encrypted_secret().is_some() {
            count += 1;
        }
        if self.proxy.encrypted_secret().is_some() {
            count += 1;
        }
        for req in &self.requests {
            if req.auth().encrypted_secret().is_some() {
                count += 1;
            }
        }
        count += count_folders_encrypted_secrets(&self.folders);
        count
    }

    /// Clears all encrypted env and auth secret values in place to unset (`None`) while
    /// preserving all IDs, structure, variable key names, and secret auth slots.
    pub fn clear_encrypted_secrets(&mut self) -> SecretClearCounts {
        let mut counts = SecretClearCounts::default();
        counts.env_secrets_cleared += clear_env_encrypted_secrets(&mut self.base_environment);
        for env in &mut self.environments {
            let mut entries = env.entries().to_vec();
            let cleared = clear_env_encrypted_secrets(&mut entries);
            if cleared > 0 {
                env.set_entries(entries);
                counts.env_secrets_cleared += cleared;
            }
        }
        if self.auth.clear_encrypted_secret() {
            counts.auth_secrets_cleared += 1;
        }
        if self.proxy.clear_encrypted_secret() {
            counts.auth_secrets_cleared += 1;
        }
        for req in &mut self.requests {
            if req.auth.clear_encrypted_secret() {
                counts.auth_secrets_cleared += 1;
            }
        }
        clear_folders_encrypted_secrets(&mut self.folders, &mut counts);
        counts
    }

    /// Blanks all local filesystem paths stored in `RequestBody::MultipartForm` file fields across
    /// the collection (returning the number of paths cleared) so exported/imported collections
    /// never leak machine-local paths or silently read arbitrary local files.
    pub fn strip_local_file_paths(&mut self) -> usize {
        let mut stripped = 0;
        for req in &mut self.requests {
            stripped += strip_request_local_file_paths(req);
        }
        stripped += strip_folders_local_file_paths(&mut self.folders);
        stripped
    }

    /// Finds a mutable folder by ID anywhere in the collection.
    pub fn find_folder_mut(&mut self, id: FolderId) -> Option<&mut Folder> {
        find_folder_mut_in(&mut self.folders, id)
    }

    /// Resolves the effective [`AuthConfig`] for `request_id` by walking `Inherit` upward
    /// through ancestor folders to the collection. Returns `None` if the request is not found.
    #[must_use]
    pub fn resolve_auth_for_request(&self, request_id: RequestId) -> Option<AuthConfig> {
        if let Some(req) = self.requests.iter().find(|r| r.id == request_id) {
            return Some(resolve_auth_chain(std::iter::once(&req.auth), &self.auth));
        }
        let path = self.folder_path_for_request(request_id)?;
        let req = path.last()?.find_request(request_id)?;
        let chain = std::iter::once(&req.auth).chain(path.iter().rev().map(|folder| &folder.auth));
        Some(resolve_auth_chain(chain, &self.auth))
    }

    /// Returns the cascading [`RequestOptionsOverrides`] layers from collection → folders → request.
    #[must_use]
    pub fn request_options_chain(
        &self,
        request_id: RequestId,
    ) -> Option<Vec<&RequestOptionsOverrides>> {
        let path = self.folder_path_for_request(request_id)?;
        let req = self.find_request(request_id)?;
        let mut chain = Vec::with_capacity(path.len() + 2);
        chain.push(&self.request_options);
        for folder in path {
            chain.push(&folder.request_options);
        }
        chain.push(&req.request_options);
        Some(chain)
    }

    /// Returns the ancestor chain of folders from root down to `folder_id`, if present.
    pub(crate) fn folder_path(&self, folder_id: FolderId) -> Option<Vec<&Folder>> {
        let mut path = Vec::new();
        if collect_folder_path(&self.folders, folder_id, &mut path) {
            Some(path)
        } else {
            None
        }
    }

    /// Returns the ancestor chain of folders containing `request_id` (empty if at root, `None` if missing).
    pub(crate) fn folder_path_for_request(&self, request_id: RequestId) -> Option<Vec<&Folder>> {
        if self.requests.iter().any(|r| r.id == request_id) {
            return Some(Vec::new());
        }
        let mut path = Vec::new();
        if collect_folder_path_for_request(&self.folders, request_id, &mut path) {
            Some(path)
        } else {
            None
        }
    }
}

fn resolve_auth_chain<'a>(
    chain: impl Iterator<Item = &'a AuthConfig>,
    collection_auth: &AuthConfig,
) -> AuthConfig {
    for cfg in chain {
        if !matches!(cfg, AuthConfig::Inherit) {
            return cfg.clone();
        }
    }
    match collection_auth {
        AuthConfig::Inherit => AuthConfig::None,
        other => other.clone(),
    }
}

fn collect_folder_path<'a>(
    folders: &'a [Folder],
    target: FolderId,
    path: &mut Vec<&'a Folder>,
) -> bool {
    for folder in folders {
        path.push(folder);
        if folder.id == target || collect_folder_path(&folder.folders, target, path) {
            return true;
        }
        path.pop();
    }
    false
}

fn collect_folder_path_for_request<'a>(
    folders: &'a [Folder],
    target: RequestId,
    path: &mut Vec<&'a Folder>,
) -> bool {
    for folder in folders {
        path.push(folder);
        if folder.requests.iter().any(|r| r.id == target)
            || collect_folder_path_for_request(&folder.folders, target, path)
        {
            return true;
        }
        path.pop();
    }
    false
}

fn count_env_encrypted_secrets(entries: &[EnvironmentEntry]) -> usize {
    entries
        .iter()
        .filter(|e| matches!(e.value(), EnvironmentValue::Secret { value: Some(_) }))
        .count()
}

fn count_folders_encrypted_secrets(folders: &[Folder]) -> usize {
    let mut count = 0;
    for folder in folders {
        count += count_env_encrypted_secrets(&folder.environment_overrides);
        if folder.auth.encrypted_secret().is_some() {
            count += 1;
        }
        for req in &folder.requests {
            if req.auth.encrypted_secret().is_some() {
                count += 1;
            }
        }
        count += count_folders_encrypted_secrets(&folder.folders);
    }
    count
}

fn clear_env_encrypted_secrets(entries: &mut [EnvironmentEntry]) -> usize {
    let mut cleared = 0;
    for entry in entries {
        if matches!(entry.value(), EnvironmentValue::Secret { value: Some(_) })
            && let Ok(mut unset) = EnvironmentEntry::secret(entry.key(), None)
        {
            unset.set_enabled(entry.is_enabled());
            *entry = unset;
            cleared += 1;
        }
    }
    cleared
}

fn clear_folders_encrypted_secrets(folders: &mut [Folder], counts: &mut SecretClearCounts) {
    for folder in folders {
        counts.env_secrets_cleared +=
            clear_env_encrypted_secrets(&mut folder.environment_overrides);
        if folder.auth.clear_encrypted_secret() {
            counts.auth_secrets_cleared += 1;
        }
        for req in &mut folder.requests {
            if req.auth.clear_encrypted_secret() {
                counts.auth_secrets_cleared += 1;
            }
        }
        clear_folders_encrypted_secrets(&mut folder.folders, counts);
    }
}

fn strip_folders_local_file_paths(folders: &mut [Folder]) -> usize {
    let mut stripped = 0;
    for folder in folders {
        for req in &mut folder.requests {
            stripped += strip_request_local_file_paths(req);
        }
        stripped += strip_folders_local_file_paths(&mut folder.folders);
    }
    stripped
}

fn strip_request_local_file_paths(req: &mut ApiRequest) -> usize {
    let RequestBody::MultipartForm { fields } = &mut req.body else {
        return 0;
    };
    let mut stripped = 0;
    for field in fields {
        if let MultipartFieldValue::File { path, .. } = &mut field.value
            && !path.is_empty()
        {
            path.clear();
            stripped += 1;
        }
    }
    stripped
}

fn remove_request_from(
    requests: &mut Vec<ApiRequest>,
    folders: &mut [Folder],
    id: RequestId,
) -> Option<ApiRequest> {
    if let Some(pos) = requests.iter().position(|req| req.id == id) {
        return Some(requests.remove(pos));
    }
    for folder in folders {
        if let Some(removed) = folder.remove_request(id) {
            return Some(removed);
        }
    }
    None
}

fn remove_folder_from(folders: &mut Vec<Folder>, id: FolderId) -> Option<Folder> {
    if let Some(pos) = folders.iter().position(|folder| folder.id == id) {
        return Some(folders.remove(pos));
    }
    for folder in folders {
        if let Some(removed) = folder.remove_folder(id) {
            return Some(removed);
        }
    }
    None
}

fn find_request_in<'a>(
    requests: &'a [ApiRequest],
    folders: &'a [Folder],
    id: RequestId,
) -> Option<&'a ApiRequest> {
    if let Some(req) = requests.iter().find(|req| req.id == id) {
        return Some(req);
    }
    folders.iter().find_map(|folder| folder.find_request(id))
}

fn find_request_mut_in<'a>(
    requests: &'a mut [ApiRequest],
    folders: &'a mut [Folder],
    id: RequestId,
) -> Option<&'a mut ApiRequest> {
    if let Some(req) = requests.iter_mut().find(|req| req.id == id) {
        return Some(req);
    }
    folders
        .iter_mut()
        .find_map(|folder| folder.find_request_mut(id))
}

fn find_folder_in(folders: &[Folder], id: FolderId) -> Option<&Folder> {
    for folder in folders {
        if folder.id == id {
            return Some(folder);
        }
        if let Some(found) = folder.find_folder(id) {
            return Some(found);
        }
    }
    None
}

fn find_folder_mut_in(folders: &mut [Folder], id: FolderId) -> Option<&mut Folder> {
    for folder in folders {
        if folder.id == id {
            return Some(folder);
        }
        if let Some(found) = folder.find_folder_mut(id) {
            return Some(found);
        }
    }
    None
}
