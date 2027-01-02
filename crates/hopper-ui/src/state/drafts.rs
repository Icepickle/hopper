//! In-memory editable drafts for requests, collections, folders, auth, and request options.

use std::fmt;

use hopper_core::{
    ApiKeyLocation, ApiRequest, AssertionRule, AuthConfig, AuthInput, AuthValue, AuthValueInput,
    Collection, CollectionId, DomainError, EncryptedSecret, Environment, EnvironmentEntry,
    EnvironmentId, EnvironmentValue, ExtractBlock, Folder, FolderId, HttpMethod, JwtCustomClaim,
    JwtHmacAlgorithm, JwtHmacConfig, JwtSecretEncoding, KeyValueEntry, MultipartField,
    OAuth2ClientAuthMethod, OAuth2ClientCredentialsConfig, OptionValue, ProxyConfig, RequestBody,
    RequestId, RequestOptionsOverrides, SecretText, TestCase, TestInvocation, TestSuite,
};
use hopper_scripting::{ScriptScope, format_cases_and_entrypoints, format_suite};

use super::assertions::AssertionRowDraft;

/// Editable value for an environment variable row inside a draft, preserving existing
/// ciphertext on disk until explicitly replaced.
#[derive(Clone, PartialEq, Eq)]
pub enum EnvValueDraft {
    Plain(String),
    ExistingSecret(Option<EncryptedSecret>),
    NewSecret(SecretText),
}

impl EnvValueDraft {
    #[must_use]
    pub fn from_env_value(value: &EnvironmentValue) -> Self {
        match value {
            EnvironmentValue::Plain { value } => Self::Plain(value.clone().unwrap_or_default()),
            EnvironmentValue::Secret { value } => Self::ExistingSecret(value.clone()),
        }
    }

    #[must_use]
    pub const fn is_secret(&self) -> bool {
        matches!(self, Self::ExistingSecret(_) | Self::NewSecret(_))
    }

    #[must_use]
    pub const fn requires_encryption(&self) -> bool {
        matches!(self, Self::NewSecret(_))
    }
}

impl fmt::Debug for EnvValueDraft {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Plain(value) => f.debug_tuple("Plain").field(value).finish(),
            Self::ExistingSecret(Some(_)) => f.write_str("ExistingSecret([REDACTED])"),
            Self::ExistingSecret(None) => f.write_str("ExistingSecret(None)"),
            Self::NewSecret(_) => f.write_str("NewSecret([REDACTED])"),
        }
    }
}

/// Editable environment variable row inside a [`CollectionDraft`] or [`FolderDraft`].
#[derive(Debug, Clone, Eq)]
pub struct EnvEntryDraft {
    pub key: String,
    /// Persisted key name when loaded from disk, so renaming a secret row inline keeps
    /// Reveal working against the saved ciphertext until the user saves.
    pub persisted_key: Option<String>,
    pub value: EnvValueDraft,
    pub enabled: bool,
}

impl PartialEq for EnvEntryDraft {
    fn eq(&self, other: &Self) -> bool {
        self.key == other.key && self.value == other.value && self.enabled == other.enabled
    }
}

impl EnvEntryDraft {
    #[must_use]
    pub fn new_plain(key: impl Into<String>, value: impl Into<String>) -> Self {
        Self {
            key: key.into(),
            persisted_key: None,
            value: EnvValueDraft::Plain(value.into()),
            enabled: true,
        }
    }

    #[must_use]
    pub fn from_entry(entry: &EnvironmentEntry) -> Self {
        Self {
            key: entry.key().to_owned(),
            persisted_key: Some(entry.key().to_owned()),
            value: EnvValueDraft::from_env_value(entry.value()),
            enabled: entry.is_enabled(),
        }
    }

    /// Returns the key under which an `ExistingSecret` is currently stored on disk.
    #[must_use]
    pub fn lookup_key(&self) -> &str {
        self.persisted_key.as_deref().unwrap_or(self.key.as_str())
    }
}

/// Editable named environment (e.g., `Dev`, `QA`, `Prod`) inside a [`CollectionDraft`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NamedEnvDraft {
    pub id: EnvironmentId,
    pub name: String,
    pub entries: Vec<EnvEntryDraft>,
}

impl NamedEnvDraft {
    #[must_use]
    pub fn from_environment(env: &Environment) -> Self {
        Self {
            id: env.id(),
            name: env.name().to_owned(),
            entries: env
                .entries()
                .iter()
                .map(EnvEntryDraft::from_entry)
                .collect(),
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
pub enum AuthValueDraft {
    Plain(String),
    /// Existing encrypted value on disk (`None` when unset/cleared after vault reset);
    /// untouched unless replaced by the user.
    ExistingSecret(Option<EncryptedSecret>),
    /// Newly entered plaintext secret held in zeroizing memory until encrypted on Save.
    NewSecret(SecretText),
}

impl AuthValueDraft {
    #[must_use]
    pub fn from_auth_value(value: &AuthValue) -> Self {
        match value {
            AuthValue::Plain(plain) => Self::Plain(plain.clone()),
            AuthValue::Secret(enc) => Self::ExistingSecret(enc.clone()),
        }
    }

    #[must_use]
    pub const fn is_secret(&self) -> bool {
        matches!(self, Self::ExistingSecret(_) | Self::NewSecret(_))
    }

    #[must_use]
    pub const fn requires_encryption(&self) -> bool {
        matches!(self, Self::NewSecret(_))
    }

    #[must_use]
    pub fn has_existing_secret(&self) -> Option<&EncryptedSecret> {
        match self {
            Self::ExistingSecret(Some(enc)) => Some(enc),
            _ => None,
        }
    }
}

impl fmt::Debug for AuthValueDraft {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Plain(value) => f.debug_tuple("Plain").field(value).finish(),
            Self::ExistingSecret(Some(_)) => f.write_str("ExistingSecret([REDACTED])"),
            Self::ExistingSecret(None) => f.write_str("ExistingSecret(None)"),
            Self::NewSecret(_) => f.write_str("NewSecret([REDACTED])"),
        }
    }
}

/// Editable authentication draft attached to a collection, folder, or request editor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthDraft {
    Inherit,
    None,
    Bearer {
        token: AuthValueDraft,
    },
    Basic {
        username: String,
        password: AuthValueDraft,
    },
    ApiKey {
        key: String,
        value: AuthValueDraft,
        location: ApiKeyLocation,
        prefix: String,
    },
    OAuth2ClientCredentials {
        token_url: String,
        client_id: String,
        client_secret: AuthValueDraft,
        scope: String,
        client_auth: OAuth2ClientAuthMethod,
    },
    JwtHmac {
        algorithm: JwtHmacAlgorithm,
        secret: AuthValueDraft,
        secret_encoding: JwtSecretEncoding,
        issuer: String,
        subject: String,
        audience: String,
        audience_as_array: bool,
        ttl_seconds: u64,
        include_nbf: bool,
        include_jti: bool,
        fresh_token_per_request: bool,
        custom_claims: Vec<JwtCustomClaim>,
    },
}

impl AuthDraft {
    #[must_use]
    pub fn from_auth_config(config: &AuthConfig) -> Self {
        match config {
            AuthConfig::Inherit => Self::Inherit,
            AuthConfig::None => Self::None,
            AuthConfig::Bearer { token } => Self::Bearer {
                token: AuthValueDraft::from_auth_value(token),
            },
            AuthConfig::Basic { username, password } => Self::Basic {
                username: username.clone(),
                password: AuthValueDraft::from_auth_value(password),
            },
            AuthConfig::ApiKey {
                key,
                value,
                location,
                prefix,
            } => Self::ApiKey {
                key: key.clone(),
                value: AuthValueDraft::from_auth_value(value),
                location: *location,
                prefix: prefix.clone().unwrap_or_default(),
            },
            AuthConfig::OAuth2ClientCredentials(cfg) => Self::OAuth2ClientCredentials {
                token_url: cfg.token_url.clone(),
                client_id: cfg.client_id.clone(),
                client_secret: AuthValueDraft::from_auth_value(&cfg.client_secret),
                scope: cfg.scope.clone().unwrap_or_default(),
                client_auth: cfg.client_auth,
            },
            AuthConfig::JwtHmac(cfg) => Self::JwtHmac {
                algorithm: cfg.algorithm,
                secret: AuthValueDraft::from_auth_value(&cfg.secret),
                secret_encoding: cfg.secret_encoding,
                issuer: cfg.issuer.clone().unwrap_or_default(),
                subject: cfg.subject.clone().unwrap_or_default(),
                audience: cfg.audience.clone().unwrap_or_default(),
                audience_as_array: cfg.audience_as_array,
                ttl_seconds: cfg.ttl_seconds,
                include_nbf: cfg.include_nbf,
                include_jti: cfg.include_jti,
                fresh_token_per_request: cfg.fresh_token_per_request,
                custom_claims: cfg.custom_claims.clone(),
            },
        }
    }

    #[must_use]
    pub const fn requires_encryption(&self) -> bool {
        match self {
            Self::Inherit | Self::None => false,
            Self::Bearer { token } => token.requires_encryption(),
            Self::Basic { password, .. } => password.requires_encryption(),
            Self::ApiKey { value, .. } => value.requires_encryption(),
            Self::OAuth2ClientCredentials { client_secret, .. } => {
                client_secret.requires_encryption()
            }
            Self::JwtHmac { secret, .. } => secret.requires_encryption(),
        }
    }

    /// Converts the draft into an [`AuthInput`] when a new secret must be encrypted,
    /// or returns `None` when existing encrypted ciphertext can be preserved directly.
    #[must_use]
    pub fn to_auth_input_if_needed(&self) -> Option<AuthInput> {
        if !self.requires_encryption() {
            return None;
        }
        Some(match self {
            Self::Inherit => AuthInput::Inherit,
            Self::None => AuthInput::None,
            Self::Bearer { token } => AuthInput::Bearer {
                token: draft_value_to_input(token),
            },
            Self::Basic { username, password } => AuthInput::Basic {
                username: username.clone(),
                password: draft_value_to_input(password),
            },
            Self::ApiKey {
                key,
                value,
                location,
                prefix,
            } => AuthInput::ApiKey {
                key: key.clone(),
                value: draft_value_to_input(value),
                location: *location,
                prefix: non_empty_trimmed(prefix),
            },
            Self::OAuth2ClientCredentials {
                token_url,
                client_id,
                client_secret,
                scope,
                client_auth,
            } => AuthInput::OAuth2ClientCredentials {
                token_url: token_url.clone(),
                client_id: client_id.clone(),
                client_secret: draft_value_to_input(client_secret),
                scope: non_empty_trimmed(scope),
                client_auth: *client_auth,
            },
            Self::JwtHmac {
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
            } => AuthInput::JwtHmac {
                algorithm: *algorithm,
                secret: draft_value_to_input(secret),
                secret_encoding: *secret_encoding,
                issuer: non_empty_trimmed(issuer),
                subject: non_empty_trimmed(subject),
                audience: non_empty_trimmed(audience),
                audience_as_array: *audience_as_array,
                ttl_seconds: *ttl_seconds,
                include_nbf: *include_nbf,
                include_jti: *include_jti,
                fresh_token_per_request: *fresh_token_per_request,
                custom_claims: custom_claims.clone(),
            },
        })
    }

    /// Converts a non-encrypting draft back into an [`AuthConfig`] (preserving existing ciphertext).
    #[must_use]
    pub fn to_auth_config_preserving_existing(&self) -> Option<AuthConfig> {
        if self.requires_encryption() {
            return None;
        }
        Some(match self {
            Self::Inherit => AuthConfig::Inherit,
            Self::None => AuthConfig::None,
            Self::Bearer { token } => AuthConfig::Bearer {
                token: draft_value_to_existing(token)?,
            },
            Self::Basic { username, password } => AuthConfig::Basic {
                username: username.clone(),
                password: draft_value_to_existing(password)?,
            },
            Self::ApiKey {
                key,
                value,
                location,
                prefix,
            } => AuthConfig::ApiKey {
                key: key.clone(),
                value: draft_value_to_existing(value)?,
                location: *location,
                prefix: non_empty_trimmed(prefix),
            },
            Self::OAuth2ClientCredentials {
                token_url,
                client_id,
                client_secret,
                scope,
                client_auth,
            } => AuthConfig::OAuth2ClientCredentials(OAuth2ClientCredentialsConfig {
                token_url: token_url.clone(),
                client_id: client_id.clone(),
                client_secret: draft_value_to_existing(client_secret)?,
                scope: non_empty_trimmed(scope),
                client_auth: *client_auth,
            }),
            Self::JwtHmac {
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
            } => AuthConfig::JwtHmac(JwtHmacConfig {
                algorithm: *algorithm,
                secret: draft_value_to_existing(secret)?,
                secret_encoding: *secret_encoding,
                issuer: non_empty_trimmed(issuer),
                subject: non_empty_trimmed(subject),
                audience: non_empty_trimmed(audience),
                audience_as_array: *audience_as_array,
                ttl_seconds: *ttl_seconds,
                include_nbf: *include_nbf,
                include_jti: *include_jti,
                fresh_token_per_request: *fresh_token_per_request,
                custom_claims: custom_claims.clone(),
            }),
        })
    }

    /// Converts any draft (including unsaved `NewSecret`) into a secret-redacted [`AuthConfig`]
    /// where `NewSecret` maps to `AuthValue::Secret(None)` for safe cURL/trace export.
    #[must_use]
    pub fn to_redacted_auth_config(&self) -> AuthConfig {
        match self {
            Self::Inherit => AuthConfig::Inherit,
            Self::None => AuthConfig::None,
            Self::Bearer { token } => AuthConfig::Bearer {
                token: draft_value_to_redacted(token),
            },
            Self::Basic { username, password } => AuthConfig::Basic {
                username: username.clone(),
                password: draft_value_to_redacted(password),
            },
            Self::ApiKey {
                key,
                value,
                location,
                prefix,
            } => AuthConfig::ApiKey {
                key: key.clone(),
                value: draft_value_to_redacted(value),
                location: *location,
                prefix: non_empty_trimmed(prefix),
            },
            Self::OAuth2ClientCredentials {
                token_url,
                client_id,
                client_secret,
                scope,
                client_auth,
            } => AuthConfig::OAuth2ClientCredentials(OAuth2ClientCredentialsConfig {
                token_url: token_url.clone(),
                client_id: client_id.clone(),
                client_secret: draft_value_to_redacted(client_secret),
                scope: non_empty_trimmed(scope),
                client_auth: *client_auth,
            }),
            Self::JwtHmac {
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
            } => AuthConfig::JwtHmac(JwtHmacConfig {
                algorithm: *algorithm,
                secret: draft_value_to_redacted(secret),
                secret_encoding: *secret_encoding,
                issuer: non_empty_trimmed(issuer),
                subject: non_empty_trimmed(subject),
                audience: non_empty_trimmed(audience),
                audience_as_array: *audience_as_array,
                ttl_seconds: *ttl_seconds,
                include_nbf: *include_nbf,
                include_jti: *include_jti,
                fresh_token_per_request: *fresh_token_per_request,
                custom_claims: custom_claims.clone(),
            }),
        }
    }
}

fn non_empty_trimmed(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_owned())
    }
}

fn draft_value_to_redacted(draft: &AuthValueDraft) -> AuthValue {
    match draft {
        AuthValueDraft::Plain(s) => AuthValue::Plain(s.clone()),
        AuthValueDraft::ExistingSecret(_) | AuthValueDraft::NewSecret(_) => AuthValue::Secret(None),
    }
}

fn draft_value_to_input(draft: &AuthValueDraft) -> AuthValueInput {
    match draft {
        AuthValueDraft::Plain(s) => AuthValueInput::Plain(s.clone()),
        AuthValueDraft::NewSecret(secret) => AuthValueInput::Secret(secret.clone()),
        AuthValueDraft::ExistingSecret(_) => AuthValueInput::Plain(String::new()),
    }
}

fn draft_value_to_existing(draft: &AuthValueDraft) -> Option<AuthValue> {
    match draft {
        AuthValueDraft::Plain(s) => Some(AuthValue::Plain(s.clone())),
        AuthValueDraft::ExistingSecret(enc) => Some(AuthValue::Secret(enc.clone())),
        AuthValueDraft::NewSecret(_) => None,
    }
}

/// Editable text representation of [`RequestOptionsOverrides`] supporting both literals
/// (e.g. `5000`, `false`) and environment templates (e.g. `{{?verify_tls}}`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OptionsDraft {
    pub timeout_ms: String,
    pub follow_redirects: String,
    pub max_redirects: String,
    pub verify_tls: String,
}

impl OptionsDraft {
    #[must_use]
    pub fn from_overrides(opts: &RequestOptionsOverrides) -> Self {
        Self {
            timeout_ms: option_value_to_string(&opts.timeout_ms),
            follow_redirects: option_value_to_string(&opts.follow_redirects),
            max_redirects: option_value_to_string(&opts.max_redirects),
            verify_tls: option_value_to_string(&opts.verify_tls),
        }
    }

    #[must_use]
    pub fn to_overrides(&self) -> RequestOptionsOverrides {
        RequestOptionsOverrides {
            timeout_ms: parse_u64_option(&self.timeout_ms),
            follow_redirects: parse_bool_option(&self.follow_redirects),
            max_redirects: parse_usize_option(&self.max_redirects),
            verify_tls: parse_bool_option(&self.verify_tls),
        }
    }
}

fn option_value_to_string<T: ToString>(value: &Option<OptionValue<T>>) -> String {
    match value {
        None => String::new(),
        Some(OptionValue::Literal(v)) => v.to_string(),
        Some(OptionValue::Template(t)) => t.clone(),
    }
}

fn parse_u64_option(raw: &str) -> Option<OptionValue<u64>> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    match trimmed.parse::<u64>() {
        Ok(num) => Some(OptionValue::Literal(num)),
        Err(_) => Some(OptionValue::Template(trimmed.to_owned())),
    }
}

fn parse_usize_option(raw: &str) -> Option<OptionValue<usize>> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    match trimmed.parse::<usize>() {
        Ok(num) => Some(OptionValue::Literal(num)),
        Err(_) => Some(OptionValue::Template(trimmed.to_owned())),
    }
}

fn parse_bool_option(raw: &str) -> Option<OptionValue<bool>> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    match trimmed {
        "true" => Some(OptionValue::Literal(true)),
        "false" => Some(OptionValue::Literal(false)),
        _ => Some(OptionValue::Template(trimmed.to_owned())),
    }
}

/// Editable body kind for [`RequestDraft`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BodyKind {
    None,
    Json,
    Xml,
    Text,
    FormUrlEncoded,
    MultipartForm,
}

/// In-memory editable draft for an [`ApiRequest`] (explicit save model).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestDraft {
    pub collection_id: CollectionId,
    pub request_id: RequestId,
    pub name: String,
    pub description: String,
    pub method: HttpMethod,
    pub custom_method: String,
    pub url: String,
    pub query_params: Vec<KeyValueEntry>,
    pub headers: Vec<KeyValueEntry>,
    pub body_kind: BodyKind,
    pub body_content: String,
    pub body_content_type: String,
    pub body_form_fields: Vec<KeyValueEntry>,
    pub body_multipart_fields: Vec<MultipartField>,
    pub auth: AuthDraft,
    pub options: OptionsDraft,
    pub assertions: Vec<AssertionRowDraft>,
    pub test_script: String,
    preserved_extractions: Vec<ExtractBlock>,
    preserved_cases: Vec<TestCase>,
    preserved_entrypoints: Vec<TestInvocation>,
}

impl RequestDraft {
    #[must_use]
    pub fn from_request(collection: &Collection, req: &ApiRequest) -> Self {
        let collection_id = collection.id();
        let custom_method = match req.method() {
            HttpMethod::Custom(raw) => raw.clone(),
            _ => String::new(),
        };
        let (body_kind, body_content, body_content_type, body_form_fields, body_multipart_fields) =
            match req.body() {
                RequestBody::None => (
                    BodyKind::None,
                    String::new(),
                    String::new(),
                    Vec::new(),
                    Vec::new(),
                ),
                RequestBody::Text {
                    content,
                    content_type,
                } => {
                    let ct = content_type.clone().unwrap_or_default();
                    let lower = ct.to_ascii_lowercase();
                    let kind = if lower.contains("json") {
                        BodyKind::Json
                    } else if lower.contains("xml") {
                        BodyKind::Xml
                    } else {
                        BodyKind::Text
                    };
                    (kind, content.clone(), ct, Vec::new(), Vec::new())
                }
                RequestBody::FormUrlEncoded { fields } => (
                    BodyKind::FormUrlEncoded,
                    String::new(),
                    "application/x-www-form-urlencoded".to_owned(),
                    fields.clone(),
                    Vec::new(),
                ),
                RequestBody::MultipartForm { fields } => (
                    BodyKind::MultipartForm,
                    String::new(),
                    "multipart/form-data".to_owned(),
                    Vec::new(),
                    fields.clone(),
                ),
            };

        Self {
            collection_id,
            request_id: req.id(),
            name: req.name().to_owned(),
            description: req.description().unwrap_or_default().to_owned(),
            method: req.method().clone(),
            custom_method,
            url: req.url().to_owned(),
            query_params: req.query_params().to_vec(),
            headers: req.headers().to_vec(),
            body_kind,
            body_content,
            body_content_type,
            body_form_fields,
            body_multipart_fields,
            auth: AuthDraft::from_auth_config(req.auth()),
            options: OptionsDraft::from_overrides(req.request_options()),
            assertions: req
                .tests()
                .inline_assertions
                .iter()
                .map(AssertionRowDraft::from_rule)
                .collect(),
            test_script: format_cases_and_entrypoints(
                collection,
                ScriptScope::Request(req.id()),
                req.tests(),
            ),
            preserved_extractions: req.tests().inline_extractions.clone(),
            preserved_cases: req.tests().cases.clone(),
            preserved_entrypoints: req.tests().entrypoints.clone(),
        }
    }

    /// Returns preserved `inline_extractions` so saving compiled DSL cases/entrypoints never drops
    /// existing inline extractions.
    #[must_use]
    pub fn preserved_extractions(&self) -> &[ExtractBlock] {
        &self.preserved_extractions
    }

    /// Validates and compiles all inline assertion rows in this draft into canonical
    /// [`AssertionRule`]s, reporting the 1-based row number on the first invalid entry.
    pub fn validated_inline_assertions(&self) -> Result<Vec<AssertionRule>, String> {
        let mut rules = Vec::with_capacity(self.assertions.len());
        for (idx, row) in self.assertions.iter().enumerate() {
            let rule = row
                .to_rule()
                .map_err(|err| format!("Assertion row #{}: {err}", idx + 1))?;
            rules.push(rule);
        }
        Ok(rules)
    }

    /// Computes dirtiness by comparing this draft against the persisted [`ApiRequest`].
    #[must_use]
    pub fn is_dirty(&self, collection: &Collection, saved: &ApiRequest) -> bool {
        Self::from_request(collection, saved) != *self
    }

    #[must_use]
    pub fn effective_method(&self) -> HttpMethod {
        match &self.method {
            HttpMethod::Custom(_) => HttpMethod::Custom(self.custom_method.clone()),
            other => other.clone(),
        }
    }

    #[must_use]
    pub fn to_request_body(&self) -> RequestBody {
        match self.body_kind {
            BodyKind::None => RequestBody::None,
            BodyKind::Json => RequestBody::Text {
                content: self.body_content.clone(),
                content_type: Some(if self.body_content_type.trim().is_empty() {
                    "application/json".to_owned()
                } else {
                    self.body_content_type.trim().to_owned()
                }),
            },
            BodyKind::Xml => RequestBody::Text {
                content: self.body_content.clone(),
                content_type: Some(if self.body_content_type.trim().is_empty() {
                    "application/xml".to_owned()
                } else {
                    self.body_content_type.trim().to_owned()
                }),
            },
            BodyKind::Text => RequestBody::Text {
                content: self.body_content.clone(),
                content_type: if self.body_content_type.trim().is_empty() {
                    None
                } else {
                    Some(self.body_content_type.trim().to_owned())
                },
            },
            BodyKind::FormUrlEncoded => RequestBody::FormUrlEncoded {
                fields: self.body_form_fields.clone(),
            },
            BodyKind::MultipartForm => RequestBody::MultipartForm {
                fields: self.body_multipart_fields.clone(),
            },
        }
    }

    /// Applies execution/runtime fields infallibly (independent of `name` validation).
    pub fn apply_runtime_fields(&self, target: &mut ApiRequest) {
        let desc = if self.description.trim().is_empty() {
            None
        } else {
            Some(self.description.clone())
        };
        target.set_description(desc);
        target.set_method(self.effective_method());
        target.set_url(self.url.clone());
        target.set_query_params(self.query_params.clone());
        target.set_headers(self.headers.clone());
        target.set_body(self.to_request_body());
        target.set_request_options(self.options.to_overrides());
        let valid_assertions: Vec<AssertionRule> = self
            .assertions
            .iter()
            .filter_map(|row| row.to_rule().ok())
            .collect();
        target.set_tests(TestSuite {
            inline_assertions: valid_assertions,
            inline_extractions: self.preserved_extractions.clone(),
            cases: self.preserved_cases.clone(),
            entrypoints: self.preserved_entrypoints.clone(),
        });
        if let Some(auth_cfg) = self.auth.to_auth_config_preserving_existing() {
            target.set_auth(auth_cfg);
        }
    }

    /// Validates non-blank name and applies all non-secret fields from this draft.
    pub fn apply_non_secret_fields(&self, target: &mut ApiRequest) -> Result<(), DomainError> {
        target.rename(self.name.clone())?;
        self.apply_runtime_fields(target);
        Ok(())
    }
}

/// Editable collection-level outbound proxy override (with optional vault-encrypted password).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum ProxyDraft {
    #[default]
    Inherit,
    Direct,
    Manual {
        url: String,
        username: String,
        password: AuthValueDraft,
        no_proxy: String,
    },
}

impl ProxyDraft {
    #[must_use]
    pub fn from_proxy_config(config: &ProxyConfig) -> Self {
        match config {
            ProxyConfig::Inherit => Self::Inherit,
            ProxyConfig::Direct => Self::Direct,
            ProxyConfig::Manual {
                url,
                username,
                password,
                no_proxy,
            } => Self::Manual {
                url: url.clone(),
                username: username.clone(),
                password: password
                    .as_ref()
                    .map(AuthValueDraft::from_auth_value)
                    .unwrap_or_else(|| AuthValueDraft::Plain(String::new())),
                no_proxy: no_proxy.clone(),
            },
        }
    }

    #[must_use]
    pub const fn requires_encryption(&self) -> bool {
        matches!(self, Self::Manual { password, .. } if password.requires_encryption())
    }

    /// Converts a non-encrypting draft back into a [`ProxyConfig`] (preserving existing ciphertext).
    #[must_use]
    pub fn to_proxy_config_preserving_existing(&self) -> Option<ProxyConfig> {
        if self.requires_encryption() {
            return None;
        }
        Some(match self {
            Self::Inherit => ProxyConfig::Inherit,
            Self::Direct => ProxyConfig::Direct,
            Self::Manual {
                url,
                username,
                password,
                no_proxy,
            } => {
                let pw = match password {
                    AuthValueDraft::Plain(s) if s.is_empty() => None,
                    other => Some(draft_value_to_existing(other)?),
                };
                ProxyConfig::Manual {
                    url: url.clone(),
                    username: username.clone(),
                    password: pw,
                    no_proxy: no_proxy.clone(),
                }
            }
        })
    }

    /// Converts any draft (including unsaved `NewSecret`) into a secret-redacted [`ProxyConfig`]
    /// where secret passwords map to `AuthValue::Secret(None)` while preserving plain template fields.
    #[must_use]
    pub fn to_redacted_proxy_config(&self) -> ProxyConfig {
        match self {
            Self::Inherit => ProxyConfig::Inherit,
            Self::Direct => ProxyConfig::Direct,
            Self::Manual {
                url,
                username,
                password,
                no_proxy,
            } => {
                let pw = match password {
                    AuthValueDraft::Plain(s) if s.is_empty() => None,
                    other => Some(draft_value_to_redacted(other)),
                };
                ProxyConfig::Manual {
                    url: url.clone(),
                    username: username.clone(),
                    password: pw,
                    no_proxy: no_proxy.clone(),
                }
            }
        }
    }
}

/// In-memory editable draft for a [`Collection`]'s metadata, environments, auth, proxy, and options.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CollectionDraft {
    pub collection_id: CollectionId,
    pub name: String,
    pub description: String,
    pub base_environment: Vec<EnvEntryDraft>,
    pub environments: Vec<NamedEnvDraft>,
    pub auth: AuthDraft,
    pub options: OptionsDraft,
    pub cookie_jar_enabled: bool,
    pub proxy: ProxyDraft,
    pub test_script: String,
}

impl CollectionDraft {
    #[must_use]
    pub fn from_collection(collection: &Collection) -> Self {
        Self {
            collection_id: collection.id(),
            name: collection.name().to_owned(),
            description: collection.description().unwrap_or_default().to_owned(),
            base_environment: collection
                .base_environment()
                .iter()
                .map(EnvEntryDraft::from_entry)
                .collect(),
            environments: collection
                .environments()
                .iter()
                .map(NamedEnvDraft::from_environment)
                .collect(),
            auth: AuthDraft::from_auth_config(collection.auth()),
            options: OptionsDraft::from_overrides(collection.request_options()),
            cookie_jar_enabled: collection.cookie_jar_enabled(),
            proxy: ProxyDraft::from_proxy_config(collection.proxy()),
            test_script: format_suite(collection, ScriptScope::Collection, collection.tests()),
        }
    }

    /// Computes dirtiness by comparing this draft against the persisted [`Collection`].
    #[must_use]
    pub fn is_dirty(&self, saved: &Collection) -> bool {
        Self::from_collection(saved) != *self
    }

    /// Returns `true` if any base or named environment entry holds an unencrypted `NewSecret`.
    #[must_use]
    pub fn has_new_env_secrets(&self) -> bool {
        self.base_environment
            .iter()
            .any(|e| e.value.requires_encryption())
            || self
                .environments
                .iter()
                .any(|env| env.entries.iter().any(|e| e.value.requires_encryption()))
    }

    /// Applies runtime/cascading fields infallibly (independent of `name` validation).
    pub fn apply_runtime_fields(&self, target: &mut Collection) {
        let desc = if self.description.trim().is_empty() {
            None
        } else {
            Some(self.description.clone())
        };
        target.set_description(desc);
        target.set_request_options(self.options.to_overrides());
        target.set_cookie_jar_enabled(self.cookie_jar_enabled);
        if let Some(auth_cfg) = self.auth.to_auth_config_preserving_existing() {
            target.set_auth(auth_cfg);
        }
        if let Some(proxy_cfg) = self.proxy.to_proxy_config_preserving_existing() {
            target.set_proxy(proxy_cfg);
        }
    }

    pub fn apply_non_secret_fields(&self, target: &mut Collection) -> Result<(), DomainError> {
        target.rename(self.name.clone())?;
        self.apply_runtime_fields(target);
        Ok(())
    }
}

/// In-memory editable draft for a [`Folder`]'s metadata, environment overrides, auth, and options.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FolderDraft {
    pub collection_id: CollectionId,
    pub folder_id: FolderId,
    pub name: String,
    pub environment_overrides: Vec<EnvEntryDraft>,
    pub auth: AuthDraft,
    pub options: OptionsDraft,
    pub test_script: String,
}

impl FolderDraft {
    #[must_use]
    pub fn from_folder(collection: &Collection, folder: &Folder) -> Self {
        Self {
            collection_id: collection.id(),
            folder_id: folder.id(),
            name: folder.name().to_owned(),
            environment_overrides: folder
                .environment_overrides()
                .iter()
                .map(EnvEntryDraft::from_entry)
                .collect(),
            auth: AuthDraft::from_auth_config(folder.auth()),
            options: OptionsDraft::from_overrides(folder.request_options()),
            test_script: format_suite(collection, ScriptScope::Folder(folder.id()), folder.tests()),
        }
    }

    /// Computes dirtiness by comparing this draft against the persisted [`Folder`].
    #[must_use]
    pub fn is_dirty(&self, collection: &Collection, saved: &Folder) -> bool {
        Self::from_folder(collection, saved) != *self
    }

    /// Returns `true` if any folder override entry holds an unencrypted `NewSecret`.
    #[must_use]
    pub fn has_new_env_secrets(&self) -> bool {
        self.environment_overrides
            .iter()
            .any(|e| e.value.requires_encryption())
    }

    /// Applies runtime/cascading fields infallibly (independent of `name` validation).
    pub fn apply_runtime_fields(&self, target: &mut Folder) {
        target.set_request_options(self.options.to_overrides());
        if let Some(auth_cfg) = self.auth.to_auth_config_preserving_existing() {
            target.set_auth(auth_cfg);
        }
    }

    pub fn apply_non_secret_fields(&self, target: &mut Folder) -> Result<(), DomainError> {
        target.rename(self.name.clone())?;
        self.apply_runtime_fields(target);
        Ok(())
    }
}
