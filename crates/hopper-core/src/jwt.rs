//! Local HMAC-signed JWT generation (`HS256`, `HS384`, `HS512`) and zeroizing in-memory cache.
//!
//! Generated JWTs are held strictly in memory inside [`SecretText`] wrappers and are never
//! persisted to collection JSON or disk.

use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD as BASE64_STD, URL_SAFE_NO_PAD as BASE64_URL};
use hmac::{Hmac, KeyInit, Mac};
use serde::Serialize;
use sha2::{Digest, Sha256, Sha384, Sha512};
use thiserror::Error;
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

use crate::env::ResolvedEnvironment;
use crate::execution::ValidationIssue;
use crate::model::{
    JwtClaimValueType, JwtCustomClaim, JwtHmacAlgorithm, JwtHmacConfig, JwtSecretEncoding,
    MAX_JWT_TTL_SECONDS,
};
use crate::secrets::SecretText;
use crate::service::{ResolvedAuth, ResolvedAuthValue};
use crate::template::expand_template;

/// Default maximum clock-skew safety margin before a cached JWT is auto-refreshed.
pub const DEFAULT_JWT_EXPIRY_SKEW: Duration = Duration::from_secs(30);

/// Errors returned when validating or signing a local HMAC JWT.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum JwtError {
    #[error("JWT signing secret is not valid Base64")]
    InvalidBase64Secret,

    #[error("JWT lifetime {ttl_seconds}s is out of range (must be 1..={max_seconds}s)")]
    InvalidTtl { ttl_seconds: u64, max_seconds: u64 },

    #[error("invalid JSON value for JWT claim '{name}': {reason}")]
    InvalidJsonClaim { name: String, reason: String },

    #[error("failed to serialize JWT payload: {0}")]
    Serialization(String),

    #[error("failed to initialize HMAC signer: {0}")]
    Signing(String),
}

/// Non-reversible SHA-256 fingerprint identifying a resolved JWT signing configuration in memory.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct JwtCacheKey([u8; 32]);

impl fmt::Debug for JwtCacheKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("JwtCacheKey([REDACTED])")
    }
}

/// Non-secret SHA-256 metadata fingerprint used for synchronous UI cache status lookup/clearing
/// without decrypting vault secrets on the UI render thread.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct JwtMetadataKey([u8; 32]);

impl fmt::Debug for JwtMetadataKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("JwtMetadataKey([REDACTED])")
    }
}

/// Expanded, validated custom claim ready for JWT payload serialization.
#[derive(Clone, PartialEq, Eq)]
pub struct ResolvedJwtClaim {
    pub name: String,
    pub value: serde_json::Value,
    name_sensitive: bool,
    sensitive: bool,
}

impl ResolvedJwtClaim {
    /// Creates a non-sensitive resolved claim.
    #[must_use]
    pub fn new(name: impl Into<String>, value: serde_json::Value) -> Self {
        Self {
            name: name.into(),
            value,
            name_sensitive: false,
            sensitive: false,
        }
    }

    pub(crate) fn new_with_sensitivity(
        name: impl Into<String>,
        value: serde_json::Value,
        name_sensitive: bool,
        sensitive: bool,
    ) -> Self {
        Self {
            name: name.into(),
            value,
            name_sensitive,
            sensitive,
        }
    }
}

impl Drop for ResolvedJwtClaim {
    fn drop(&mut self) {
        if self.name_sensitive {
            self.name.zeroize();
        }
        if self.sensitive {
            zeroize_json_value(&mut self.value);
        }
    }
}

fn zeroize_json_value(value: &mut serde_json::Value) {
    match value {
        serde_json::Value::String(s) => s.zeroize(),
        serde_json::Value::Array(items) => {
            for item in items {
                zeroize_json_value(item);
            }
        }
        serde_json::Value::Object(map) => {
            for (_, v) in map.iter_mut() {
                zeroize_json_value(v);
            }
        }
        serde_json::Value::Null | serde_json::Value::Bool(_) | serde_json::Value::Number(_) => {}
    }
}

impl fmt::Debug for ResolvedJwtClaim {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut s = f.debug_struct("ResolvedJwtClaim");
        if self.name_sensitive {
            s.field("name", &"[REDACTED]");
        } else {
            s.field("name", &self.name);
        }
        if self.sensitive {
            s.field("value", &"[REDACTED]");
        } else {
            s.field("value", &self.value);
        }
        s.finish()
    }
}

/// Expanded, validated HMAC JWT parameters ready for local signing.
#[derive(Clone, PartialEq, Eq)]
pub struct ResolvedJwtHmacConfig {
    pub algorithm: JwtHmacAlgorithm,
    pub secret: SecretText,
    pub secret_encoding: JwtSecretEncoding,
    pub issuer: Option<String>,
    pub subject: Option<String>,
    pub audience: Vec<String>,
    pub audience_as_array: bool,
    pub ttl_seconds: u64,
    pub include_nbf: bool,
    pub include_jti: bool,
    pub fresh_token_per_request: bool,
    pub custom_claims: Vec<ResolvedJwtClaim>,
    pub(crate) issuer_sensitive: bool,
    pub(crate) subject_sensitive: bool,
    pub(crate) audience_sensitive: bool,
}

impl Drop for ResolvedJwtHmacConfig {
    fn drop(&mut self) {
        if self.issuer_sensitive
            && let Some(iss) = &mut self.issuer
        {
            iss.zeroize();
        }
        if self.subject_sensitive
            && let Some(sub) = &mut self.subject
        {
            sub.zeroize();
        }
        if self.audience_sensitive {
            for aud in &mut self.audience {
                aud.zeroize();
            }
        }
    }
}

impl fmt::Debug for ResolvedJwtHmacConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let display_iss = if self.issuer_sensitive {
            Some("[REDACTED]")
        } else {
            self.issuer.as_deref()
        };
        let display_sub = if self.subject_sensitive {
            Some("[REDACTED]")
        } else {
            self.subject.as_deref()
        };
        let display_aud: Vec<&str> = if self.audience_sensitive {
            vec!["[REDACTED]"; self.audience.len()]
        } else {
            self.audience.iter().map(String::as_str).collect()
        };
        f.debug_struct("ResolvedJwtHmacConfig")
            .field("algorithm", &self.algorithm)
            .field("secret", &"[REDACTED]")
            .field("secret_encoding", &self.secret_encoding)
            .field("issuer", &display_iss)
            .field("subject", &display_sub)
            .field("audience", &display_aud)
            .field("audience_as_array", &self.audience_as_array)
            .field("ttl_seconds", &self.ttl_seconds)
            .field("include_nbf", &self.include_nbf)
            .field("include_jti", &self.include_jti)
            .field("fresh_token_per_request", &self.fresh_token_per_request)
            .field("custom_claims", &self.custom_claims)
            .finish()
    }
}

impl ResolvedJwtHmacConfig {
    /// Creates a new [`ResolvedJwtHmacConfig`] with non-sensitive optional claim defaults.
    #[must_use]
    pub fn new(
        algorithm: JwtHmacAlgorithm,
        secret: SecretText,
        secret_encoding: JwtSecretEncoding,
        ttl_seconds: u64,
    ) -> Self {
        Self {
            algorithm,
            secret,
            secret_encoding,
            issuer: None,
            subject: None,
            audience: Vec::new(),
            audience_as_array: false,
            ttl_seconds,
            include_nbf: false,
            include_jti: false,
            fresh_token_per_request: false,
            custom_claims: Vec::new(),
            issuer_sensitive: false,
            subject_sensitive: false,
            audience_sensitive: false,
        }
    }

    /// Builds a non-reversible [`JwtCacheKey`] fingerprinting every signing input.
    #[must_use]
    pub fn cache_key(&self) -> JwtCacheKey {
        let mut hasher = Sha256::new();
        hash_jwt_metadata_fields(
            &mut hasher,
            self.algorithm,
            self.secret_encoding,
            self.issuer.as_deref(),
            self.subject.as_deref(),
            &self.audience,
            self.audience_as_array,
            self.ttl_seconds,
            self.include_nbf,
            self.include_jti,
            self.fresh_token_per_request,
            &self.custom_claims,
        );
        hash_len_prefixed(&mut hasher, self.secret.expose().as_bytes());
        JwtCacheKey(hasher.finalize().into())
    }

    /// Builds a non-secret [`JwtMetadataKey`] matching [`compute_jwt_metadata_key`] for UI status.
    #[must_use]
    pub fn metadata_key(&self) -> JwtMetadataKey {
        compute_jwt_metadata_key(
            self.algorithm,
            self.secret_encoding,
            self.issuer.as_deref(),
            self.subject.as_deref(),
            &self.audience,
            self.audience_as_array,
            self.ttl_seconds,
            self.include_nbf,
            self.include_jti,
            self.fresh_token_per_request,
            &self.custom_claims,
        )
    }

    /// Computes the clock-skew refresh margin for this configuration's TTL.
    #[must_use]
    pub fn expiry_skew_secs(&self) -> u64 {
        jwt_expiry_skew_secs(self.ttl_seconds)
    }
}

/// Computes the clock-skew refresh margin for a JWT lifetime (`min(30s, ttl / 4)`).
#[must_use]
pub fn jwt_expiry_skew_secs(ttl_seconds: u64) -> u64 {
    (ttl_seconds / 4).min(DEFAULT_JWT_EXPIRY_SKEW.as_secs())
}

/// Computes `(JwtMetadataKey, skew_secs)` for synchronous UI cache status inspection and clearing.
///
/// Returns `None` when `fresh_token_per_request` is enabled, when any claim template fails
/// validation, or when any non-secret claim depends on a secret environment variable (allowing
/// callers such as cache clearing to fall back safely to `clear_all()`).
#[must_use]
pub fn preview_jwt_metadata_key(
    config: &JwtHmacConfig,
    env: &ResolvedEnvironment,
) -> Option<(JwtMetadataKey, u64)> {
    if config.fresh_token_per_request {
        return None;
    }

    let mut issues = Vec::new();
    let (issuer, issuer_sensitive) = expand_optional_claim(
        config.issuer.as_deref(),
        "auth:jwt_hmac.issuer",
        env,
        &mut issues,
    );
    let (subject, subject_sensitive) = expand_optional_claim(
        config.subject.as_deref(),
        "auth:jwt_hmac.subject",
        env,
        &mut issues,
    );
    let (audience_raw, audience_sensitive) = expand_optional_claim(
        config.audience.as_deref(),
        "auth:jwt_hmac.audience",
        env,
        &mut issues,
    );
    let audience = audience_raw
        .map(|raw| parse_audience_list(&raw))
        .unwrap_or_default();
    let custom_claims = expand_jwt_custom_claims(&config.custom_claims, env, &mut issues);

    let any_secret_claim = issuer_sensitive
        || subject_sensitive
        || audience_sensitive
        || custom_claims
            .iter()
            .any(|c| c.name_sensitive || c.sensitive);
    if !issues.is_empty() || any_secret_claim {
        return None;
    }

    let meta = compute_jwt_metadata_key(
        config.algorithm,
        config.secret_encoding,
        issuer.as_deref(),
        subject.as_deref(),
        &audience,
        config.audience_as_array,
        config.ttl_seconds,
        config.include_nbf,
        config.include_jti,
        config.fresh_token_per_request,
        &custom_claims,
    );
    Some((meta, jwt_expiry_skew_secs(config.ttl_seconds)))
}

/// Computes a non-secret [`JwtMetadataKey`] for synchronous UI cache status inspection.
#[allow(clippy::too_many_arguments)]
#[must_use]
pub fn compute_jwt_metadata_key(
    algorithm: JwtHmacAlgorithm,
    secret_encoding: JwtSecretEncoding,
    issuer: Option<&str>,
    subject: Option<&str>,
    audience: &[String],
    audience_as_array: bool,
    ttl_seconds: u64,
    include_nbf: bool,
    include_jti: bool,
    fresh_token_per_request: bool,
    custom_claims: &[ResolvedJwtClaim],
) -> JwtMetadataKey {
    let mut hasher = Sha256::new();
    hash_jwt_metadata_fields(
        &mut hasher,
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
    );
    JwtMetadataKey(hasher.finalize().into())
}

#[allow(clippy::too_many_arguments)]
fn hash_jwt_metadata_fields(
    hasher: &mut Sha256,
    algorithm: JwtHmacAlgorithm,
    secret_encoding: JwtSecretEncoding,
    issuer: Option<&str>,
    subject: Option<&str>,
    audience: &[String],
    audience_as_array: bool,
    ttl_seconds: u64,
    include_nbf: bool,
    include_jti: bool,
    fresh_token_per_request: bool,
    custom_claims: &[ResolvedJwtClaim],
) {
    hasher.update(algorithm.as_str().as_bytes());
    hasher.update([0u8]);
    hasher.update([match secret_encoding {
        JwtSecretEncoding::Utf8 => 0u8,
        JwtSecretEncoding::Base64 => 1u8,
    }]);
    hash_opt_str(hasher, issuer);
    hash_opt_str(hasher, subject);
    hasher.update((audience.len() as u64).to_le_bytes());
    for aud in audience {
        hash_len_prefixed(hasher, aud.as_bytes());
    }
    hasher.update([
        u8::from(audience_as_array),
        u8::from(include_nbf),
        u8::from(include_jti),
        u8::from(fresh_token_per_request),
    ]);
    hasher.update(ttl_seconds.to_le_bytes());
    hasher.update((custom_claims.len() as u64).to_le_bytes());
    for claim in custom_claims {
        hash_len_prefixed(hasher, claim.name.as_bytes());
        let encoded = serde_json::to_string(&claim.value).unwrap_or_default();
        hash_len_prefixed(hasher, encoded.as_bytes());
    }
}

fn hash_len_prefixed(hasher: &mut Sha256, bytes: &[u8]) {
    hasher.update((bytes.len() as u64).to_le_bytes());
    hasher.update(bytes);
}

fn hash_opt_str(hasher: &mut Sha256, value: Option<&str>) {
    match value {
        Some(s) => {
            hasher.update([1u8]);
            hash_len_prefixed(hasher, s.as_bytes());
        }
        None => hasher.update([0u8]),
    }
}

/// Ephemeral signed JWT held strictly in zeroizing memory.
#[derive(Clone)]
pub struct SignedJwtToken {
    token: SecretText,
    issued_at_unix: u64,
    expires_at_unix: u64,
}

impl SignedJwtToken {
    /// Returns the underlying zeroizing [`SecretText`] token wrapper.
    #[must_use]
    pub const fn access_token(&self) -> &SecretText {
        &self.token
    }

    /// Exposes the raw compact JWT string for inspection or `Authorization` injection.
    #[must_use]
    pub fn token(&self) -> &str {
        self.token.expose()
    }

    /// Unix timestamp (seconds) when the token was issued (`iat`).
    #[must_use]
    pub const fn issued_at_unix(&self) -> u64 {
        self.issued_at_unix
    }

    /// Unix timestamp (seconds) when the token expires (`exp`).
    #[must_use]
    pub const fn expires_at_unix(&self) -> u64 {
        self.expires_at_unix
    }

    /// Remaining lifetime at `now_unix`, or `None` if already expired.
    #[must_use]
    pub const fn remaining_ttl_at(&self, now_unix: u64) -> Option<Duration> {
        if self.expires_at_unix > now_unix {
            Some(Duration::from_secs(self.expires_at_unix - now_unix))
        } else {
            None
        }
    }

    /// Returns `true` when the token is still valid beyond `skew_secs` at `now_unix`.
    #[must_use]
    pub const fn is_valid_at(&self, now_unix: u64, skew_secs: u64) -> bool {
        self.expires_at_unix > now_unix.saturating_add(skew_secs)
    }
}

impl fmt::Debug for SignedJwtToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SignedJwtToken")
            .field("token", &"[REDACTED]")
            .field("issued_at_unix", &self.issued_at_unix)
            .field("expires_at_unix", &self.expires_at_unix)
            .finish()
    }
}

#[derive(Clone)]
struct JwtCacheEntry {
    metadata: Option<JwtMetadataKey>,
    token: SignedJwtToken,
}

/// Thread-safe, memory-only cache of signed HMAC JWT tokens keyed by [`JwtCacheKey`].
#[derive(Clone, Default)]
pub struct JwtTokenCache {
    inner: Arc<Mutex<HashMap<JwtCacheKey, JwtCacheEntry>>>,
}

impl fmt::Debug for JwtTokenCache {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let count = self.inner.lock().map(|m| m.len()).unwrap_or(0);
        f.debug_struct("JwtTokenCache")
            .field("entries", &count)
            .finish()
    }
}

impl JwtTokenCache {
    /// Creates an empty in-memory JWT cache.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns a valid cached token at `now_unix` if still outside `skew_secs`.
    #[must_use]
    pub fn get_valid_at(
        &self,
        key: &JwtCacheKey,
        now_unix: u64,
        skew_secs: u64,
    ) -> Option<SignedJwtToken> {
        let mut guard = self.inner.lock().ok()?;
        match guard.get(key) {
            Some(entry) if entry.token.is_valid_at(now_unix, skew_secs) => {
                Some(entry.token.clone())
            }
            Some(_) => {
                guard.remove(key);
                None
            }
            None => None,
        }
    }

    /// Returns the remaining TTL of a valid cached token for UI status display.
    #[must_use]
    pub fn remaining_ttl(&self, key: &JwtCacheKey, skew_secs: u64) -> Option<Duration> {
        let now = current_unix_timestamp();
        self.get_valid_at(key, now, skew_secs)
            .and_then(|tok| tok.remaining_ttl_at(now))
    }

    /// Returns the remaining TTL of a valid cached token matching `meta` without requiring
    /// plaintext secret access (for synchronous UI status display).
    #[must_use]
    pub fn remaining_ttl_by_metadata(
        &self,
        meta: &JwtMetadataKey,
        skew_secs: u64,
    ) -> Option<Duration> {
        let now = current_unix_timestamp();
        let guard = self.inner.lock().ok()?;
        guard.values().find_map(|entry| {
            if entry.metadata.as_ref() == Some(meta) && entry.token.is_valid_at(now, skew_secs) {
                entry.token.remaining_ttl_at(now)
            } else {
                None
            }
        })
    }

    /// Inserts or replaces a cached signed JWT.
    pub fn insert(&self, key: JwtCacheKey, token: SignedJwtToken) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.insert(
                key,
                JwtCacheEntry {
                    metadata: None,
                    token,
                },
            );
        }
    }

    /// Inserts or replaces a cached signed JWT along with its non-secret [`JwtMetadataKey`].
    pub fn insert_with_metadata(
        &self,
        key: JwtCacheKey,
        metadata: JwtMetadataKey,
        token: SignedJwtToken,
    ) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.insert(
                key,
                JwtCacheEntry {
                    metadata: Some(metadata),
                    token,
                },
            );
        }
    }

    /// Removes a specific cached JWT entry (dropping and zeroizing it).
    pub fn remove(&self, key: &JwtCacheKey) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.remove(key);
        }
    }

    /// Removes all cached JWT entries matching `meta`.
    pub fn remove_by_metadata(&self, meta: &JwtMetadataKey) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.retain(|_, entry| entry.metadata.as_ref() != Some(meta));
        }
    }

    /// Wipes every cached JWT from memory (e.g., on vault lock, workspace switch, or exit).
    pub fn clear_all(&self) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.clear();
        }
    }

    /// Returns the number of entries currently held in memory.
    #[must_use]
    pub fn len(&self) -> usize {
        self.inner.lock().map(|g| g.len()).unwrap_or(0)
    }

    /// Returns `true` when no JWTs are cached.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

#[derive(Serialize)]
struct JwtHeader {
    alg: &'static str,
    typ: &'static str,
}

fn current_unix_timestamp() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Decodes the signing secret according to `encoding` into zeroizing bytes.
pub fn decode_signing_secret(
    secret: &str,
    encoding: JwtSecretEncoding,
) -> Result<Zeroizing<Vec<u8>>, JwtError> {
    match encoding {
        JwtSecretEncoding::Utf8 => Ok(Zeroizing::new(secret.as_bytes().to_vec())),
        JwtSecretEncoding::Base64 => BASE64_STD
            .decode(secret.trim())
            .map(Zeroizing::new)
            .map_err(|_| JwtError::InvalidBase64Secret),
    }
}

/// Signs an RFC 7519 HMAC JWT using the current system Unix timestamp.
pub fn sign_jwt_hmac(config: &ResolvedJwtHmacConfig) -> Result<SignedJwtToken, JwtError> {
    sign_jwt_hmac_at(config, current_unix_timestamp())
}

/// Signs an RFC 7519 HMAC JWT deterministically at `now_unix` (seconds since Unix epoch).
pub fn sign_jwt_hmac_at(
    config: &ResolvedJwtHmacConfig,
    now_unix: u64,
) -> Result<SignedJwtToken, JwtError> {
    if config.ttl_seconds == 0 || config.ttl_seconds > MAX_JWT_TTL_SECONDS {
        return Err(JwtError::InvalidTtl {
            ttl_seconds: config.ttl_seconds,
            max_seconds: MAX_JWT_TTL_SECONDS,
        });
    }

    let key_bytes = decode_signing_secret(config.secret.expose(), config.secret_encoding)?;
    let header_json = serde_json::to_vec(&JwtHeader {
        alg: config.algorithm.as_str(),
        typ: "JWT",
    })
    .map_err(|err| JwtError::Serialization(err.to_string()))?;

    let exp = now_unix.saturating_add(config.ttl_seconds);
    let mut payload = serde_json::Map::new();
    for claim in &config.custom_claims {
        payload.insert(claim.name.clone(), claim.value.clone());
    }
    if let Some(iss) = config
        .issuer
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        payload.insert("iss".to_owned(), serde_json::Value::String(iss.to_owned()));
    }
    if let Some(sub) = config
        .subject
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        payload.insert("sub".to_owned(), serde_json::Value::String(sub.to_owned()));
    }
    if !config.audience.is_empty() {
        let aud_val = if config.audience.len() == 1 && !config.audience_as_array {
            serde_json::Value::String(config.audience[0].clone())
        } else {
            serde_json::Value::Array(
                config
                    .audience
                    .iter()
                    .cloned()
                    .map(serde_json::Value::String)
                    .collect(),
            )
        };
        payload.insert("aud".to_owned(), aud_val);
    }
    payload.insert("iat".to_owned(), serde_json::Value::from(now_unix));
    if config.include_nbf {
        payload.insert("nbf".to_owned(), serde_json::Value::from(now_unix));
    }
    payload.insert("exp".to_owned(), serde_json::Value::from(exp));
    if config.include_jti {
        payload.insert(
            "jti".to_owned(),
            serde_json::Value::String(Uuid::new_v4().to_string()),
        );
    }

    let payload_json = Zeroizing::new(
        serde_json::to_vec(&payload).map_err(|err| JwtError::Serialization(err.to_string()))?,
    );

    let header_b64 = BASE64_URL.encode(&header_json);
    let payload_b64 = Zeroizing::new(BASE64_URL.encode(payload_json.as_slice()));
    let signing_input = Zeroizing::new(format!("{header_b64}.{}", payload_b64.as_str()));
    let signature = compute_hmac(config.algorithm, &key_bytes, signing_input.as_bytes())?;
    let sig_b64 = Zeroizing::new(BASE64_URL.encode(signature.as_slice()));
    let compact = format!("{}.{}", signing_input.as_str(), sig_b64.as_str());

    Ok(SignedJwtToken {
        token: SecretText::new(compact),
        issued_at_unix: now_unix,
        expires_at_unix: exp,
    })
}

fn compute_hmac(
    algorithm: JwtHmacAlgorithm,
    key: &[u8],
    data: &[u8],
) -> Result<Zeroizing<Vec<u8>>, JwtError> {
    match algorithm {
        JwtHmacAlgorithm::Hs256 => {
            let mut mac = Hmac::<Sha256>::new_from_slice(key)
                .map_err(|err| JwtError::Signing(err.to_string()))?;
            mac.update(data);
            Ok(Zeroizing::new(mac.finalize().into_bytes().to_vec()))
        }
        JwtHmacAlgorithm::Hs384 => {
            let mut mac = Hmac::<Sha384>::new_from_slice(key)
                .map_err(|err| JwtError::Signing(err.to_string()))?;
            mac.update(data);
            Ok(Zeroizing::new(mac.finalize().into_bytes().to_vec()))
        }
        JwtHmacAlgorithm::Hs512 => {
            let mut mac = Hmac::<Sha512>::new_from_slice(key)
                .map_err(|err| JwtError::Signing(err.to_string()))?;
            mac.update(data);
            Ok(Zeroizing::new(mac.finalize().into_bytes().to_vec()))
        }
    }
}

/// Acquires a valid signed JWT using the current system clock, reusing `cache` unless
/// `force_refresh` or `config.fresh_token_per_request` is set.
pub fn acquire_jwt_hmac_token(
    config: &ResolvedJwtHmacConfig,
    cache: &JwtTokenCache,
    force_refresh: bool,
) -> Result<SignedJwtToken, JwtError> {
    acquire_jwt_hmac_token_at(config, cache, force_refresh, current_unix_timestamp())
}

/// Deterministic variant of [`acquire_jwt_hmac_token`] evaluated at `now_unix`.
pub fn acquire_jwt_hmac_token_at(
    config: &ResolvedJwtHmacConfig,
    cache: &JwtTokenCache,
    force_refresh: bool,
    now_unix: u64,
) -> Result<SignedJwtToken, JwtError> {
    if config.fresh_token_per_request {
        return sign_jwt_hmac_at(config, now_unix);
    }

    let key = config.cache_key();
    let skew = config.expiry_skew_secs();
    if !force_refresh && let Some(cached) = cache.get_valid_at(&key, now_unix, skew) {
        return Ok(cached);
    }

    let signed = sign_jwt_hmac_at(config, now_unix)?;
    cache.insert_with_metadata(key, config.metadata_key(), signed.clone());
    Ok(signed)
}

/// Expands and validates a [`ResolvedAuth::JwtHmac`] against `env`.
///
/// Returns `Ok(None)` when `auth` is not [`ResolvedAuth::JwtHmac`].
pub fn expand_jwt_hmac_config(
    auth: &ResolvedAuth,
    env: &ResolvedEnvironment,
) -> Result<Option<ResolvedJwtHmacConfig>, Vec<ValidationIssue>> {
    let ResolvedAuth::JwtHmac {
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
    } = auth
    else {
        return Ok(None);
    };

    let mut issues = Vec::new();
    let resolved = expand_jwt_hmac_fields(
        JwtExpandInput {
            algorithm: *algorithm,
            secret,
            secret_encoding: *secret_encoding,
            issuer: issuer.as_deref(),
            subject: subject.as_deref(),
            audience: audience.as_deref(),
            audience_as_array: *audience_as_array,
            ttl_seconds: *ttl_seconds,
            include_nbf: *include_nbf,
            include_jti: *include_jti,
            fresh_token_per_request: *fresh_token_per_request,
            custom_claims,
        },
        env,
        &mut issues,
    );
    if issues.is_empty() {
        Ok(Some(resolved))
    } else {
        Err(issues)
    }
}

pub(crate) struct JwtExpandInput<'a> {
    pub algorithm: JwtHmacAlgorithm,
    pub secret: &'a ResolvedAuthValue,
    pub secret_encoding: JwtSecretEncoding,
    pub issuer: Option<&'a str>,
    pub subject: Option<&'a str>,
    pub audience: Option<&'a str>,
    pub audience_as_array: bool,
    pub ttl_seconds: u64,
    pub include_nbf: bool,
    pub include_jti: bool,
    pub fresh_token_per_request: bool,
    pub custom_claims: &'a [JwtCustomClaim],
}

pub(crate) fn expand_jwt_hmac_fields(
    input: JwtExpandInput<'_>,
    env: &ResolvedEnvironment,
    issues: &mut Vec<ValidationIssue>,
) -> ResolvedJwtHmacConfig {
    let secret_before = issues.len();
    let secret_text = match input.secret {
        ResolvedAuthValue::Plain(raw) => {
            let expanded = expand_template(raw, "auth:jwt_hmac.secret", env, issues);
            SecretText::new(expanded.value.as_str())
        }
        ResolvedAuthValue::Secret(Some(sec)) => sec.clone(),
        ResolvedAuthValue::Secret(None) => {
            issues.push(ValidationIssue::MissingSecretCredential {
                field: "auth:jwt_hmac.secret".to_owned(),
            });
            SecretText::new("")
        }
    };

    if issues.len() == secret_before {
        if secret_text.expose().is_empty() {
            issues.push(ValidationIssue::InvalidOption {
                option: "auth:jwt_hmac.secret".to_owned(),
                value: "[REDACTED]".to_owned(),
                reason: "JWT signing secret cannot be empty".to_owned(),
            });
        } else if decode_signing_secret(secret_text.expose(), input.secret_encoding).is_err() {
            issues.push(ValidationIssue::InvalidOption {
                option: "auth:jwt_hmac.secret".to_owned(),
                value: "[REDACTED]".to_owned(),
                reason: "JWT signing secret is not valid Base64".to_owned(),
            });
        }
    }

    if input.ttl_seconds == 0 || input.ttl_seconds > MAX_JWT_TTL_SECONDS {
        issues.push(ValidationIssue::InvalidOption {
            option: "auth:jwt_hmac.ttl_seconds".to_owned(),
            value: input.ttl_seconds.to_string(),
            reason: format!(
                "JWT lifetime must be between 1 and {MAX_JWT_TTL_SECONDS} seconds (20 minutes)"
            ),
        });
    }

    let (issuer, issuer_sensitive) =
        expand_optional_claim(input.issuer, "auth:jwt_hmac.issuer", env, issues);
    let (subject, subject_sensitive) =
        expand_optional_claim(input.subject, "auth:jwt_hmac.subject", env, issues);
    let (audience_raw, audience_sensitive) =
        expand_optional_claim(input.audience, "auth:jwt_hmac.audience", env, issues);
    let audience = audience_raw
        .map(|raw| parse_audience_list(&raw))
        .unwrap_or_default();

    let resolved_claims = expand_jwt_custom_claims(input.custom_claims, env, issues);

    ResolvedJwtHmacConfig {
        algorithm: input.algorithm,
        secret: secret_text,
        secret_encoding: input.secret_encoding,
        issuer,
        subject,
        audience,
        audience_as_array: input.audience_as_array,
        ttl_seconds: input.ttl_seconds,
        include_nbf: input.include_nbf,
        include_jti: input.include_jti,
        fresh_token_per_request: input.fresh_token_per_request,
        custom_claims: resolved_claims,
        issuer_sensitive,
        subject_sensitive,
        audience_sensitive,
    }
}

fn expand_jwt_custom_claims(
    custom_claims: &[JwtCustomClaim],
    env: &ResolvedEnvironment,
    issues: &mut Vec<ValidationIssue>,
) -> Vec<ResolvedJwtClaim> {
    let mut resolved_claims = Vec::new();
    for (idx, claim) in custom_claims.iter().enumerate() {
        if !claim.enabled {
            continue;
        }
        let name_field = format!("auth:jwt_hmac.custom_claims[{idx}].name");
        let name_before = issues.len();
        let expanded_name = expand_template(&claim.name, &name_field, env, issues);
        let trimmed_name = expanded_name.value.trim().to_owned();
        if issues.len() == name_before && trimmed_name.is_empty() {
            issues.push(ValidationIssue::InvalidOption {
                option: name_field,
                value: String::new(),
                reason: "JWT custom claim name cannot be empty".to_owned(),
            });
            continue;
        }

        let val_field = format!("auth:jwt_hmac.custom_claims[{idx}].value");
        let val_before = issues.len();
        let expanded_val = expand_template(&claim.value, &val_field, env, issues);
        if issues.len() > val_before {
            continue;
        }

        let json_val = match claim.value_type {
            JwtClaimValueType::Text => serde_json::Value::String(expanded_val.value.clone()),
            JwtClaimValueType::Json => match serde_json::from_str(&expanded_val.value) {
                Ok(parsed) => parsed,
                Err(err) => {
                    let display_name = if expanded_name.contains_secret {
                        "[REDACTED]"
                    } else {
                        trimmed_name.as_str()
                    };
                    let display_val = if expanded_val.contains_secret {
                        "[REDACTED]".to_owned()
                    } else {
                        expanded_val.value.clone()
                    };
                    issues.push(ValidationIssue::InvalidOption {
                        option: val_field,
                        value: display_val,
                        reason: format!("invalid JSON for JWT claim '{display_name}': {err}"),
                    });
                    continue;
                }
            },
        };
        resolved_claims.push(ResolvedJwtClaim::new_with_sensitivity(
            trimmed_name,
            json_val,
            expanded_name.contains_secret,
            expanded_val.contains_secret,
        ));
    }
    resolved_claims
}

fn expand_optional_claim(
    raw: Option<&str>,
    field: &str,
    env: &ResolvedEnvironment,
    issues: &mut Vec<ValidationIssue>,
) -> (Option<String>, bool) {
    let Some(raw) = raw else {
        return (None, false);
    };
    if raw.trim().is_empty() {
        return (None, false);
    }
    let expanded = expand_template(raw, field, env, issues);
    let trimmed = expanded.value.trim();
    if trimmed.is_empty() {
        (None, expanded.contains_secret)
    } else {
        (Some(trimmed.to_owned()), expanded.contains_secret)
    }
}

fn parse_audience_list(raw: &str) -> Vec<String> {
    raw.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_audience_list_splits_trims_and_skips_empty_entries() {
        // Arrange
        let raw = " api-a , , api-b ,api-c ";

        // Act
        let list = parse_audience_list(raw);

        // Assert
        assert_eq!(list, vec!["api-a", "api-b", "api-c"]);
    }

    #[test]
    fn cache_key_changes_when_secret_or_claims_change() {
        // Arrange
        let base = ResolvedJwtHmacConfig {
            algorithm: JwtHmacAlgorithm::Hs256,
            secret: SecretText::new("secret-1"),
            secret_encoding: JwtSecretEncoding::Utf8,
            issuer: Some("hopper".to_owned()),
            subject: Some("user-1".to_owned()),
            audience: vec!["api".to_owned()],
            audience_as_array: false,
            ttl_seconds: 300,
            include_nbf: false,
            include_jti: false,
            fresh_token_per_request: false,
            custom_claims: Vec::new(),
            issuer_sensitive: false,
            subject_sensitive: false,
            audience_sensitive: false,
        };
        let mut rotated = base.clone();
        rotated.secret = SecretText::new("secret-2");
        let mut different_claim = base.clone();
        different_claim
            .custom_claims
            .push(ResolvedJwtClaim::new("role", serde_json::json!("admin")));

        // Act
        let k_base = base.cache_key();
        let k_rotated = rotated.cache_key();
        let k_claim = different_claim.cache_key();

        // Assert
        assert_ne!(k_base, k_rotated);
        assert_ne!(k_base, k_claim);
        assert_eq!(format!("{k_base:?}"), "JwtCacheKey([REDACTED])");
    }

    #[test]
    fn secret_custom_claim_name_is_redacted_in_errors_and_debug() {
        // Arrange
        let mut env = ResolvedEnvironment::default();
        env.insert(
            "secret_key_name",
            crate::env::ResolvedValue::Secret(Some(SecretText::new("internal-secret-claim-name"))),
        );
        let invalid_json_auth = ResolvedAuth::JwtHmac {
            algorithm: JwtHmacAlgorithm::Hs256,
            secret: ResolvedAuthValue::Plain("signing-secret".to_owned()),
            secret_encoding: JwtSecretEncoding::Utf8,
            issuer: None,
            subject: None,
            audience: None,
            audience_as_array: false,
            ttl_seconds: 300,
            include_nbf: false,
            include_jti: false,
            fresh_token_per_request: false,
            custom_claims: vec![JwtCustomClaim::json("{{secret_key_name}}", "{invalid")],
        };
        let valid_auth = ResolvedAuth::JwtHmac {
            algorithm: JwtHmacAlgorithm::Hs256,
            secret: ResolvedAuthValue::Plain("signing-secret".to_owned()),
            secret_encoding: JwtSecretEncoding::Utf8,
            issuer: None,
            subject: None,
            audience: None,
            audience_as_array: false,
            ttl_seconds: 300,
            include_nbf: false,
            include_jti: false,
            fresh_token_per_request: false,
            custom_claims: vec![JwtCustomClaim::text("{{secret_key_name}}", "val")],
        };

        // Act
        let issues = expand_jwt_hmac_config(&invalid_json_auth, &env).unwrap_err();
        let resolved = expand_jwt_hmac_config(&valid_auth, &env)
            .expect("valid")
            .expect("jwt");
        let issues_dbg = format!("{issues:?}");
        let resolved_dbg = format!("{resolved:?}");

        // Assert
        assert!(!issues_dbg.contains("internal-secret-claim-name"));
        assert!(issues_dbg.contains("[REDACTED]"));
        assert!(!resolved_dbg.contains("internal-secret-claim-name"));
        assert!(resolved_dbg.contains("[REDACTED]"));
    }

    #[test]
    fn preview_jwt_metadata_key_returns_none_when_claims_depend_on_secrets() {
        // Arrange
        let mut env = ResolvedEnvironment::default();
        env.insert(
            "secret_iss",
            crate::env::ResolvedValue::Secret(Some(SecretText::new("[SECRET]"))),
        );
        env.insert(
            "plain_iss",
            crate::env::ResolvedValue::Plain(Some("hopper-local".to_owned())),
        );
        let secret_claim_cfg = JwtHmacConfig {
            algorithm: JwtHmacAlgorithm::Hs256,
            secret: crate::model::AuthValue::Secret(None),
            secret_encoding: JwtSecretEncoding::Utf8,
            issuer: Some("{{secret_iss}}".to_owned()),
            subject: None,
            audience: None,
            audience_as_array: false,
            ttl_seconds: 300,
            include_nbf: false,
            include_jti: false,
            fresh_token_per_request: false,
            custom_claims: Vec::new(),
        };
        let plain_claim_cfg = JwtHmacConfig {
            issuer: Some("{{plain_iss}}".to_owned()),
            ..secret_claim_cfg.clone()
        };

        // Act
        let secret_meta = preview_jwt_metadata_key(&secret_claim_cfg, &env);
        let plain_meta = preview_jwt_metadata_key(&plain_claim_cfg, &env);

        // Assert
        assert!(secret_meta.is_none());
        assert!(plain_meta.is_some());
    }
}
