//! OAuth2 Client Credentials token acquisition, OIDC discovery, and zeroizing in-memory cache.
//!
//! Access tokens are held strictly in memory inside [`SecretText`] wrappers and are never
//! persisted to collection JSON or disk.

use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use serde::Deserialize;
use thiserror::Error;
use url::{Url, form_urlencoded};
use zeroize::{Zeroize, Zeroizing};

use crate::env::ResolvedEnvironment;
use crate::execution::{
    HttpError, HttpExecutionOptions, HttpExecutor, PreparedBody, PreparedHeader,
    PreparedHttpRequest, ValidationIssue,
};
use crate::model::{HttpMethod, OAuth2ClientAuthMethod};
use crate::secrets::SecretText;
use crate::service::{ResolvedAuth, ResolvedAuthValue};
use crate::template::expand_template;

/// Default clock-skew safety margin before an access token is considered expired.
pub const DEFAULT_TOKEN_EXPIRY_SKEW: Duration = Duration::from_secs(30);

/// Errors returned during OAuth2 token acquisition or OIDC discovery.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum OAuth2Error {
    #[error("invalid OAuth2/OIDC endpoint URL '{url}': {reason}")]
    InvalidEndpoint { url: String, reason: String },

    #[error(transparent)]
    Http(#[from] HttpError),

    #[error("token endpoint rejected request (HTTP {status}): {detail}")]
    TokenEndpointRejected { status: u16, detail: String },

    #[error("invalid OAuth2/OIDC response: {0}")]
    InvalidResponse(String),
}

/// Cache key identifying an in-memory OAuth2 access token without storing plaintext secrets.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct OAuth2CacheKey {
    pub token_url: String,
    pub client_id: String,
    pub scope: Option<String>,
    pub client_auth: OAuth2ClientAuthMethod,
    /// Non-reversible fingerprint of `client_secret` so secret rotation invalidates cached tokens.
    secret_fingerprint: u64,
    token_url_sensitive: bool,
    client_id_sensitive: bool,
}

impl Drop for OAuth2CacheKey {
    fn drop(&mut self) {
        if self.token_url_sensitive {
            self.token_url.zeroize();
        }
        if self.client_id_sensitive {
            self.client_id.zeroize();
        }
    }
}

impl fmt::Debug for OAuth2CacheKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let display_url = if self.token_url_sensitive {
            "[REDACTED]".to_owned()
        } else {
            redact_url_credentials(&self.token_url)
        };
        let display_id = if self.client_id_sensitive {
            "[REDACTED]"
        } else {
            self.client_id.as_str()
        };
        f.debug_struct("OAuth2CacheKey")
            .field("token_url", &display_url)
            .field("client_id", &display_id)
            .field("scope", &self.scope)
            .field("client_auth", &self.client_auth)
            .finish()
    }
}

fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    hash
}

/// Expanded, validated OAuth2 Client Credentials parameters ready for token exchange.
#[derive(Clone, PartialEq, Eq)]
pub struct ResolvedOAuth2ClientCredentials {
    pub token_url: String,
    pub client_id: String,
    pub client_secret: SecretText,
    pub scope: Option<String>,
    pub client_auth: OAuth2ClientAuthMethod,
    pub options: HttpExecutionOptions,
    pub proxy: Option<crate::proxy::ResolvedProxy>,
    /// Optional secret-redacted representation of `token_url` when expanded from secret variables.
    pub redacted_token_url: Option<String>,
    /// True when `token_url` expanded at least one secret variable (zeroized on drop).
    pub token_url_sensitive: bool,
    /// True when `client_id` expanded at least one secret variable (redacted in Debug & zeroized on drop).
    pub client_id_sensitive: bool,
}

impl Drop for ResolvedOAuth2ClientCredentials {
    fn drop(&mut self) {
        if self.token_url_sensitive {
            self.token_url.zeroize();
        }
        if self.client_id_sensitive {
            self.client_id.zeroize();
        }
    }
}

impl ResolvedOAuth2ClientCredentials {
    /// Returns a display/trace-safe `token_url` with secret template spans, URL userinfo, and
    /// query strings redacted.
    #[must_use]
    pub fn safe_token_url(&self) -> String {
        if let Some(pre) = &self.redacted_token_url {
            return redact_pre_masked_url(pre);
        }
        if self.token_url_sensitive {
            return "[REDACTED]".to_owned();
        }
        redact_url_credentials(&self.token_url)
    }

    /// Returns `true` when `token_url` contains any secret variable or embedded credential/query.
    #[must_use]
    pub fn is_token_url_sensitive(&self) -> bool {
        self.token_url_sensitive || redact_url_credentials(&self.token_url) != self.token_url
    }

    /// Builds the corresponding [`OAuth2CacheKey`] for in-memory token lookup.
    #[must_use]
    pub fn cache_key(&self) -> OAuth2CacheKey {
        OAuth2CacheKey {
            token_url: self.token_url.clone(),
            client_id: self.client_id.clone(),
            scope: self.scope.clone(),
            client_auth: self.client_auth,
            secret_fingerprint: fnv1a_64(self.client_secret.expose().as_bytes()),
            token_url_sensitive: self.is_token_url_sensitive(),
            client_id_sensitive: self.client_id_sensitive,
        }
    }

    /// Builds a cache key with an unknown/preview secret fingerprint (for UI cache lookup).
    #[must_use]
    pub fn preview_cache_key_matches(&self, key: &OAuth2CacheKey) -> bool {
        key.token_url == self.token_url
            && key.client_id == self.client_id
            && key.scope == self.scope
            && key.client_auth == self.client_auth
    }
}

impl fmt::Debug for ResolvedOAuth2ClientCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let display_id = if self.client_id_sensitive {
            "[REDACTED]"
        } else {
            self.client_id.as_str()
        };
        f.debug_struct("ResolvedOAuth2ClientCredentials")
            .field("token_url", &self.safe_token_url())
            .field("client_id", &display_id)
            .field("client_secret", &"[REDACTED]")
            .field("scope", &self.scope)
            .field("client_auth", &self.client_auth)
            .field("options", &self.options)
            .field("proxy", &self.proxy)
            .finish()
    }
}

fn redact_pre_masked_url(pre_masked: &str) -> String {
    let base = match pre_masked.split_once('?') {
        Some((before, _)) => format!("{before}?[REDACTED]"),
        None => pre_masked.to_owned(),
    };
    if let Some((scheme, after)) = base.split_once("://") {
        let auth_end = after.find(['/', '?', '#']).unwrap_or(after.len());
        let authority = &after[..auth_end];
        if let Some((_, host)) = authority.rsplit_once('@') {
            return format!("{scheme}://[REDACTED]@{host}{}", &after[auth_end..]);
        }
    }
    base
}

fn redact_url_credentials(raw: &str) -> String {
    let Ok(mut parsed) = Url::parse(raw) else {
        return "[REDACTED]".to_owned();
    };
    let had_userinfo = !parsed.username().is_empty() || parsed.password().is_some();
    if had_userinfo {
        let _ = parsed.set_username("[REDACTED]");
        let _ = parsed.set_password(Some("[REDACTED]"));
    }
    if parsed.query().is_some() {
        parsed.set_query(None);
        return format!("{parsed}?[REDACTED]");
    }
    parsed.to_string()
}

/// Ephemeral OAuth2 access token held strictly in zeroizing memory.
#[derive(Clone, PartialEq, Eq)]
pub struct OAuth2Token {
    access_token: SecretText,
    token_type: String,
    scope: Option<String>,
    obtained_at: Instant,
    expires_at: Option<Instant>,
}

impl OAuth2Token {
    /// Creates an [`OAuth2Token`] from a token response payload.
    #[must_use]
    pub fn new(
        access_token: SecretText,
        token_type: impl Into<String>,
        scope: Option<String>,
        expires_in_secs: Option<u64>,
    ) -> Self {
        let obtained_at = Instant::now();
        let expires_at =
            expires_in_secs.and_then(|secs| obtained_at.checked_add(Duration::from_secs(secs)));
        let raw_type = token_type.into();
        let normalized_type =
            if raw_type.trim().is_empty() || raw_type.eq_ignore_ascii_case("bearer") {
                "Bearer".to_owned()
            } else {
                raw_type.trim().to_owned()
            };
        Self {
            access_token,
            token_type: normalized_type,
            scope,
            obtained_at,
            expires_at,
        }
    }

    /// Returns the zeroizing [`SecretText`] access token.
    #[must_use]
    pub const fn access_token(&self) -> &SecretText {
        &self.access_token
    }

    /// Returns the normalized HTTP Authorization scheme (e.g., `"Bearer"`).
    #[must_use]
    pub fn token_type(&self) -> &str {
        &self.token_type
    }

    /// Returns any granted scope returned by the authorization server.
    #[must_use]
    pub fn scope(&self) -> Option<&str> {
        self.scope.as_deref()
    }

    /// Returns when the token was obtained.
    #[must_use]
    pub const fn obtained_at(&self) -> Instant {
        self.obtained_at
    }

    /// Returns `true` if the token is expired (or within `skew` of expiry).
    #[must_use]
    pub fn is_expired_with_skew(&self, skew: Duration) -> bool {
        match self.expires_at {
            Some(deadline) => deadline.saturating_duration_since(Instant::now()) <= skew,
            None => false,
        }
    }

    /// Returns remaining lifetime until expiry, or `None` if the server did not report `expires_in`.
    #[must_use]
    pub fn remaining_ttl(&self) -> Option<Duration> {
        self.expires_at
            .map(|deadline| deadline.saturating_duration_since(Instant::now()))
    }
}

impl fmt::Debug for OAuth2Token {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OAuth2Token")
            .field("access_token", &"[REDACTED]")
            .field("token_type", &self.token_type)
            .field("scope", &self.scope)
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

#[derive(Debug, Default)]
struct OAuth2CacheState {
    epoch: u64,
    entries: HashMap<OAuth2CacheKey, OAuth2Token>,
}

/// Thread-safe, in-memory-only OAuth2 token cache that wipes every token on `clear_all` and `Drop`.
#[derive(Debug, Default, Clone)]
pub struct OAuth2TokenCache {
    state: Arc<Mutex<OAuth2CacheState>>,
}

impl OAuth2TokenCache {
    /// Creates an empty in-memory token cache.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns the monotonic generation epoch incremented on every [`Self::clear_all`].
    #[must_use]
    pub fn epoch(&self) -> u64 {
        self.state.lock().map(|g| g.epoch).unwrap_or(0)
    }

    /// Returns a cached token if present and not within [`DEFAULT_TOKEN_EXPIRY_SKEW`] of expiry.
    #[must_use]
    pub fn get_valid(&self, key: &OAuth2CacheKey) -> Option<OAuth2Token> {
        self.get_valid_with_skew(key, DEFAULT_TOKEN_EXPIRY_SKEW)
    }

    /// Returns a cached token if present and not within `skew` of expiry.
    #[must_use]
    pub fn get_valid_with_skew(&self, key: &OAuth2CacheKey, skew: Duration) -> Option<OAuth2Token> {
        let mut guard = self.state.lock().ok()?;
        match guard.entries.get(key) {
            Some(token) if !token.is_expired_with_skew(skew) => Some(token.clone()),
            Some(_) => {
                guard.entries.remove(key);
                None
            }
            None => None,
        }
    }

    /// Returns a cached token matching the non-secret key metadata (`token_url`, `client_id`,
    /// `scope`, `client_auth`) without requiring plaintext secret decryption (for UI status badges).
    #[must_use]
    pub fn get_valid_by_metadata(
        &self,
        token_url: &str,
        client_id: &str,
        scope: Option<&str>,
        client_auth: OAuth2ClientAuthMethod,
    ) -> Option<OAuth2Token> {
        let mut guard = self.state.lock().ok()?;
        let matching_keys: Vec<OAuth2CacheKey> = guard
            .entries
            .keys()
            .filter(|k| {
                k.token_url == token_url
                    && k.client_id == client_id
                    && k.scope.as_deref() == scope
                    && k.client_auth == client_auth
            })
            .cloned()
            .collect();
        let mut found = None;
        for key in matching_keys {
            if let Some(token) = guard.entries.get(&key) {
                if token.is_expired_with_skew(DEFAULT_TOKEN_EXPIRY_SKEW) {
                    guard.entries.remove(&key);
                } else if found.is_none() {
                    found = Some(token.clone());
                }
            }
        }
        found
    }

    /// Removes all cached tokens matching the non-secret key metadata (`token_url`, `client_id`,
    /// `scope`, `client_auth`), returning the number of removed entries.
    pub fn remove_by_metadata(
        &self,
        token_url: &str,
        client_id: &str,
        scope: Option<&str>,
        client_auth: OAuth2ClientAuthMethod,
    ) -> usize {
        let Ok(mut guard) = self.state.lock() else {
            return 0;
        };
        let before = guard.entries.len();
        guard.entries.retain(|k, _| {
            !(k.token_url == token_url
                && k.client_id == client_id
                && k.scope.as_deref() == scope
                && k.client_auth == client_auth)
        });
        before.saturating_sub(guard.entries.len())
    }

    /// Inserts or replaces a cached token in memory.
    pub fn insert(&self, key: OAuth2CacheKey, token: OAuth2Token) {
        if let Ok(mut guard) = self.state.lock() {
            guard.entries.insert(key, token);
        }
    }

    /// Inserts `token` only if [`Self::epoch`] still equals `expected_epoch`, preventing stale
    /// in-flight tasks from repopulating the cache after a vault lock or clear.
    pub fn insert_if_epoch(
        &self,
        expected_epoch: u64,
        key: OAuth2CacheKey,
        token: OAuth2Token,
    ) -> bool {
        if let Ok(mut guard) = self.state.lock()
            && guard.epoch == expected_epoch
        {
            guard.entries.insert(key, token);
            return true;
        }
        false
    }

    /// Removes a specific cached token.
    pub fn remove(&self, key: &OAuth2CacheKey) -> bool {
        self.state
            .lock()
            .map(|mut guard| guard.entries.remove(key).is_some())
            .unwrap_or(false)
    }

    /// Removes and drops (zeroizing) every cached token from memory and advances the epoch.
    pub fn clear_all(&self) {
        if let Ok(mut guard) = self.state.lock() {
            guard.epoch = guard.epoch.wrapping_add(1);
            guard.entries.clear();
        }
    }

    /// Returns the number of cached entries currently held in memory.
    #[must_use]
    pub fn len(&self) -> usize {
        self.state
            .lock()
            .map(|guard| guard.entries.len())
            .unwrap_or(0)
    }

    /// Returns `true` when no tokens are cached.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Subset of an OpenID Connect Discovery document (`/.well-known/openid-configuration`).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct OidcDiscoveryDocument {
    pub issuer: String,
    pub token_endpoint: String,
    #[serde(default)]
    pub authorization_endpoint: Option<String>,
    #[serde(default)]
    pub jwks_uri: Option<String>,
    #[serde(default)]
    pub grant_types_supported: Vec<String>,
    #[serde(default)]
    pub token_endpoint_auth_methods_supported: Vec<String>,
}

impl OidcDiscoveryDocument {
    /// Suggests the best matching [`OAuth2ClientAuthMethod`] advertised by the provider.
    #[must_use]
    pub fn preferred_client_auth_method(&self) -> OAuth2ClientAuthMethod {
        if self.token_endpoint_auth_methods_supported.is_empty() {
            return OAuth2ClientAuthMethod::BasicHeader;
        }
        if self
            .token_endpoint_auth_methods_supported
            .iter()
            .any(|m| m == "client_secret_basic")
        {
            OAuth2ClientAuthMethod::BasicHeader
        } else if self
            .token_endpoint_auth_methods_supported
            .iter()
            .any(|m| m == "client_secret_post")
        {
            OAuth2ClientAuthMethod::RequestBody
        } else {
            OAuth2ClientAuthMethod::BasicHeader
        }
    }
}

/// Normalizes an issuer URL or full discovery URL into `.../.well-known/openid-configuration`.
pub fn build_oidc_discovery_url(issuer_or_url: &str) -> Result<String, OAuth2Error> {
    let trimmed = issuer_or_url.trim();
    if trimmed.is_empty() {
        return Err(OAuth2Error::InvalidEndpoint {
            url: String::new(),
            reason: "OIDC issuer URL cannot be empty".to_owned(),
        });
    }
    let parsed = Url::parse(trimmed).map_err(|err| OAuth2Error::InvalidEndpoint {
        url: trimmed.to_owned(),
        reason: err.to_string(),
    })?;
    if !matches!(parsed.scheme(), "http" | "https") || parsed.host_str().is_none() {
        return Err(OAuth2Error::InvalidEndpoint {
            url: trimmed.to_owned(),
            reason: "OIDC issuer URL must use http:// or https:// with a host".to_owned(),
        });
    }

    if trimmed.ends_with("/.well-known/openid-configuration") {
        return Ok(trimmed.to_owned());
    }

    let base = trimmed.trim_end_matches('/');
    Ok(format!("{base}/.well-known/openid-configuration"))
}

/// Fetches and parses an OpenID Connect Discovery document via `executor`.
pub async fn discover_oidc_configuration<E: HttpExecutor>(
    issuer_or_url: &str,
    options: HttpExecutionOptions,
    executor: &E,
) -> Result<OidcDiscoveryDocument, OAuth2Error> {
    discover_oidc_configuration_with_proxy(issuer_or_url, options, None, executor).await
}

/// Fetches and parses an OpenID Connect Discovery document via `executor`, honoring an optional
/// outbound [`crate::ResolvedProxy`].
pub async fn discover_oidc_configuration_with_proxy<E: HttpExecutor>(
    issuer_or_url: &str,
    options: HttpExecutionOptions,
    proxy: Option<crate::proxy::ResolvedProxy>,
    executor: &E,
) -> Result<OidcDiscoveryDocument, OAuth2Error> {
    let discovery_url = build_oidc_discovery_url(issuer_or_url)?;
    let mut discovery_options = options;
    discovery_options.follow_redirects = true;

    let mut request = PreparedHttpRequest::new_internal(
        HttpMethod::Get,
        discovery_url.clone(),
        discovery_url,
        false,
        vec![PreparedHeader::new("Accept", "application/json", false)],
        None,
        discovery_options,
    );
    request.set_proxy(proxy);

    let response = executor.execute(&request).await?;
    if !(200..300).contains(&response.status) {
        return Err(OAuth2Error::TokenEndpointRejected {
            status: response.status,
            detail: format!("OIDC discovery failed with HTTP {}", response.status),
        });
    }

    let doc: OidcDiscoveryDocument = serde_json::from_slice(&response.body).map_err(|err| {
        OAuth2Error::InvalidResponse(format!("failed to parse OIDC discovery JSON: {err}"))
    })?;

    if doc.token_endpoint.trim().is_empty() {
        return Err(OAuth2Error::InvalidResponse(
            "OIDC discovery document is missing 'token_endpoint'".to_owned(),
        ));
    }
    Ok(doc)
}

/// Expands and validates an [`ResolvedAuth::OAuth2ClientCredentials`] against `env`.
///
/// Returns `Ok(None)` for non-OAuth2 auth variants, `Ok(Some(resolved))` when valid, or
/// `Err(issues)` collecting all template and field validation issues.
pub fn expand_oauth2_client_credentials(
    auth: &ResolvedAuth,
    env: &ResolvedEnvironment,
    options: HttpExecutionOptions,
) -> Result<Option<ResolvedOAuth2ClientCredentials>, Vec<ValidationIssue>> {
    let ResolvedAuth::OAuth2ClientCredentials {
        token_url,
        client_id,
        client_secret,
        scope,
        client_auth,
    } = auth
    else {
        return Ok(None);
    };

    let mut issues = Vec::new();
    let resolved = expand_oauth2_fields(
        token_url,
        client_id,
        client_secret,
        scope.as_deref(),
        *client_auth,
        options,
        env,
        &mut issues,
    );

    if !issues.is_empty() {
        return Err(issues);
    }
    Ok(Some(resolved))
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn expand_oauth2_fields(
    token_url: &str,
    client_id: &str,
    client_secret: &ResolvedAuthValue,
    scope: Option<&str>,
    client_auth: OAuth2ClientAuthMethod,
    options: HttpExecutionOptions,
    env: &ResolvedEnvironment,
    issues: &mut Vec<ValidationIssue>,
) -> ResolvedOAuth2ClientCredentials {
    let url_issues_before = issues.len();
    let expanded_url = expand_template(token_url, "auth:oauth2.token_url", env, issues);
    if issues.len() == url_issues_before {
        let trimmed = expanded_url.value.trim();
        let display = if expanded_url.contains_secret || crate::execution::url_has_userinfo(trimmed)
        {
            "[REDACTED]".to_owned()
        } else {
            trimmed.to_owned()
        };
        match Url::parse(trimmed) {
            Ok(parsed)
                if matches!(parsed.scheme(), "http" | "https") && parsed.host_str().is_some() => {}
            Ok(_) => issues.push(ValidationIssue::InvalidUrl {
                url: display,
                reason: "OAuth2 token_url must use http:// or https:// with a host".to_owned(),
            }),
            Err(err) => issues.push(ValidationIssue::InvalidUrl {
                url: display,
                reason: format!("invalid OAuth2 token_url: {err}"),
            }),
        }
    }

    let id_issues_before = issues.len();
    let expanded_id = expand_template(client_id, "auth:oauth2.client_id", env, issues);
    if issues.len() == id_issues_before && expanded_id.value.trim().is_empty() {
        issues.push(ValidationIssue::InvalidOption {
            option: "auth:oauth2.client_id".to_owned(),
            value: String::new(),
            reason: "OAuth2 client_id cannot be empty".to_owned(),
        });
    }

    let expanded_secret = match client_secret {
        ResolvedAuthValue::Plain(raw) => {
            let before = issues.len();
            let expanded = expand_template(raw, "auth:oauth2.client_secret", env, issues);
            if issues.len() == before && expanded.value.is_empty() {
                issues.push(ValidationIssue::MissingSecretCredential {
                    field: "auth:oauth2.client_secret".to_owned(),
                });
            }
            SecretText::new(expanded.value.as_str())
        }
        ResolvedAuthValue::Secret(Some(secret)) => {
            if secret.expose().is_empty() {
                issues.push(ValidationIssue::MissingSecretCredential {
                    field: "auth:oauth2.client_secret".to_owned(),
                });
            }
            secret.clone()
        }
        ResolvedAuthValue::Secret(None) => {
            issues.push(ValidationIssue::MissingSecretCredential {
                field: "auth:oauth2.client_secret".to_owned(),
            });
            SecretText::new(String::new())
        }
    };

    let expanded_scope = scope.and_then(|raw| {
        if raw.trim().is_empty() {
            return None;
        }
        let expanded = expand_template(raw, "auth:oauth2.scope", env, issues);
        let trimmed = expanded.value.trim();
        if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.to_owned())
        }
    });

    ResolvedOAuth2ClientCredentials {
        token_url: expanded_url.value.trim().to_owned(),
        client_id: expanded_id.value.trim().to_owned(),
        client_secret: expanded_secret,
        scope: expanded_scope,
        client_auth,
        options,
        proxy: None,
        redacted_token_url: expanded_url
            .contains_secret
            .then(|| expanded_url.redacted_value.trim().to_owned()),
        token_url_sensitive: expanded_url.contains_secret
            || crate::execution::url_has_userinfo(expanded_url.value.trim()),
        client_id_sensitive: expanded_id.contains_secret,
    }
}

/// Acquires an OAuth2 access token using `cache` when available, or fetches a fresh token
/// via `executor` when missing, expired, or `force_refresh` is `true`.
pub async fn acquire_client_credentials_token<E: HttpExecutor>(
    creds: &ResolvedOAuth2ClientCredentials,
    cache: &OAuth2TokenCache,
    executor: &E,
    force_refresh: bool,
) -> Result<OAuth2Token, OAuth2Error> {
    let key = creds.cache_key();
    let epoch = cache.epoch();
    if !force_refresh && let Some(cached) = cache.get_valid(&key) {
        return Ok(cached);
    }

    let fresh = fetch_client_credentials_token(creds, executor).await?;
    cache.insert_if_epoch(epoch, key, fresh.clone());
    Ok(fresh)
}

/// Performs an OAuth2 Client Credentials (`grant_type=client_credentials`) token request.
pub async fn fetch_client_credentials_token<E: HttpExecutor>(
    creds: &ResolvedOAuth2ClientCredentials,
    executor: &E,
) -> Result<OAuth2Token, OAuth2Error> {
    let request = build_client_credentials_request(creds)?;
    let mut response = executor.execute(&request).await?;
    if !(200..300).contains(&response.status) {
        let detail = parse_oauth2_error_detail(&response.body)
            .unwrap_or_else(|| format!("HTTP {}", response.status));
        response.body.zeroize();
        return Err(OAuth2Error::TokenEndpointRejected {
            status: response.status,
            detail,
        });
    }

    let parsed = serde_json::from_slice::<RawTokenResponse>(&response.body);
    response.body.zeroize();
    let payload = parsed.map_err(|err| {
        OAuth2Error::InvalidResponse(format!("failed to parse token response JSON: {err}"))
    })?;

    if payload.access_token.trim().is_empty() {
        return Err(OAuth2Error::InvalidResponse(
            "token response contained an empty 'access_token'".to_owned(),
        ));
    }

    Ok(OAuth2Token::new(
        SecretText::new(payload.access_token),
        payload.token_type.unwrap_or_else(|| "Bearer".to_owned()),
        payload.scope,
        payload.expires_in,
    ))
}

fn build_client_credentials_request(
    creds: &ResolvedOAuth2ClientCredentials,
) -> Result<PreparedHttpRequest, OAuth2Error> {
    let safe_url = creds.safe_token_url();
    let parsed_url = Url::parse(&creds.token_url).map_err(|err| OAuth2Error::InvalidEndpoint {
        url: safe_url.clone(),
        reason: err.to_string(),
    })?;
    if !matches!(parsed_url.scheme(), "http" | "https") || parsed_url.host_str().is_none() {
        return Err(OAuth2Error::InvalidEndpoint {
            url: safe_url,
            reason: "token endpoint must use http:// or https:// with a host".to_owned(),
        });
    }

    let mut headers = vec![
        PreparedHeader::new("Content-Type", "application/x-www-form-urlencoded", false),
        PreparedHeader::new("Accept", "application/json", false),
    ];

    let mut form = form_urlencoded::Serializer::new(String::new());
    form.append_pair("grant_type", "client_credentials");
    if let Some(scope) = &creds.scope
        && !scope.is_empty()
    {
        form.append_pair("scope", scope);
    }

    let body_sensitive = match creds.client_auth {
        OAuth2ClientAuthMethod::BasicHeader => {
            // RFC 6749 §2.3.1: URL-encode client_id and client_secret before Base64 Basic encoding.
            let enc_id: Zeroizing<String> = Zeroizing::new(
                form_urlencoded::byte_serialize(creds.client_id.as_bytes()).collect(),
            );
            let enc_secret: Zeroizing<String> = Zeroizing::new(
                form_urlencoded::byte_serialize(creds.client_secret.expose().as_bytes()).collect(),
            );
            let raw = Zeroizing::new(format!("{}:{}", enc_id.as_str(), enc_secret.as_str()));
            let encoded = Zeroizing::new(BASE64.encode(raw.as_bytes()));
            headers.push(PreparedHeader::new(
                "Authorization",
                format!("Basic {}", encoded.as_str()),
                true,
            ));
            false
        }
        OAuth2ClientAuthMethod::RequestBody => {
            form.append_pair("client_id", &creds.client_id);
            form.append_pair("client_secret", creds.client_secret.expose());
            true
        }
    };

    let form_body = Zeroizing::new(form.finish());
    let body = PreparedBody::new_internal(
        form_body.as_bytes().to_vec(),
        Some("application/x-www-form-urlencoded".to_owned()),
        body_sensitive,
    );

    // Token POSTs should never silently follow redirects (prevents credential leakage).
    let mut token_options = creds.options;
    token_options.follow_redirects = false;

    let url_sensitive = creds.is_token_url_sensitive();

    let mut request = PreparedHttpRequest::new_internal(
        HttpMethod::Post,
        creds.token_url.clone(),
        safe_url,
        url_sensitive,
        headers,
        Some(body),
        token_options,
    );
    request.set_proxy(creds.proxy.clone());
    Ok(request)
}

#[derive(Deserialize)]
struct RawTokenResponse {
    access_token: String,
    #[serde(default)]
    token_type: Option<String>,
    #[serde(default)]
    expires_in: Option<u64>,
    #[serde(default)]
    scope: Option<String>,
}

#[derive(Deserialize)]
struct RawOAuth2Error {
    #[serde(default)]
    error: Option<String>,
    #[serde(default)]
    error_description: Option<String>,
}

fn parse_oauth2_error_detail(body: &[u8]) -> Option<String> {
    let parsed: RawOAuth2Error = serde_json::from_slice(body).ok()?;
    match (parsed.error, parsed.error_description) {
        (Some(code), Some(desc)) if !desc.trim().is_empty() => Some(format!("{code}: {desc}")),
        (Some(code), _) => Some(code),
        (None, Some(desc)) if !desc.trim().is_empty() => Some(desc),
        _ => None,
    }
}
