//! Application services coordinating domain rules, persistence, and secret encryption.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::sync::{Arc, Mutex};

use thiserror::Error;
use tokio::sync::Mutex as AsyncMutex;

use crate::diagnostics::{ExecutionOutcome, collect_request_execution_template_references};
use crate::env::{
    EnvironmentEntry, EnvironmentError, EnvironmentId, EnvironmentSelection, ResolvedEnvironment,
    resolve_environment_for_request_with_selection, resolve_environment_for_scope_selective,
};
use crate::execution::{
    HttpError, HttpExecutor, HttpResponse, PreparedHttpRequest, ValidationIssue,
    prepare_request_with_options,
};
use crate::jwt::{expand_jwt_hmac_config, sign_jwt_hmac};
use crate::model::{
    ApiKeyLocation, AuthConfig, AuthValue, CollectionId, DomainError, FolderId, JwtCustomClaim,
    JwtHmacAlgorithm, JwtHmacConfig, JwtSecretEncoding, OAuth2ClientAuthMethod,
    OAuth2ClientCredentialsConfig, RequestId,
};
use crate::oauth2::{
    OAuth2Error, OAuth2TokenCache, acquire_client_credentials_token,
    expand_oauth2_client_credentials,
};
use crate::ports::{CollectionStore, StoreError};
use crate::proxy::ProxyResolutionError;
use crate::runner::{ExecutionContext, execute_collection_request};
use crate::secrets::{SecretText, SecretVault, VaultError};
use crate::tree_ops::TreeScope;

/// Errors returned by [`WorkspaceService`] operations.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ServiceError {
    #[error(transparent)]
    Store(#[from] StoreError),

    #[error(transparent)]
    Domain(#[from] DomainError),

    #[error(transparent)]
    Environment(#[from] EnvironmentError),

    #[error(transparent)]
    Vault(#[from] VaultError),

    #[error("request validation failed with {} issue(s)", .0.len())]
    Validation(Vec<ValidationIssue>),

    #[error("proxy configuration error: {0}")]
    Proxy(String),

    #[error(transparent)]
    Http(#[from] HttpError),

    #[error(transparent)]
    OAuth2(#[from] OAuth2Error),
}

impl ServiceError {
    /// Returns `true` when this error indicates the workspace secret vault is currently locked.
    #[must_use]
    pub const fn is_vault_locked(&self) -> bool {
        matches!(
            self,
            Self::Vault(VaultError::Locked)
                | Self::Environment(EnvironmentError::Vault(VaultError::Locked))
        )
    }
}

impl From<ProxyResolutionError> for ServiceError {
    fn from(err: ProxyResolutionError) -> Self {
        match err {
            ProxyResolutionError::Vault(v) => Self::Vault(v),
            ProxyResolutionError::Validation(issues) => Self::Validation(issues),
            ProxyResolutionError::InvalidProxy(msg) => Self::Proxy(msg),
        }
    }
}

/// Credential input supplied by UI/CLI callers when configuring authentication.
#[derive(Clone, PartialEq, Eq)]
pub enum AuthValueInput {
    /// Stored as plaintext (typically for template references such as `{{api_token}}`).
    Plain(String),
    /// Held in zeroizing [`SecretText`] memory and encrypted via [`SecretVault`] before persistence.
    Secret(SecretText),
}

impl AuthValueInput {
    /// Convenience constructor wrapping a plaintext credential in zeroizing [`SecretText`].
    #[must_use]
    pub fn secret(value: impl Into<String>) -> Self {
        Self::Secret(SecretText::new(value))
    }
}

impl fmt::Debug for AuthValueInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Plain(value) => f.debug_tuple("Plain").field(value).finish(),
            Self::Secret(_) => f.write_str("Secret([REDACTED])"),
        }
    }
}

/// Authentication configuration input passed to [`WorkspaceService`] before encryption.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthInput {
    Inherit,
    None,
    Bearer {
        token: AuthValueInput,
    },
    Basic {
        username: String,
        password: AuthValueInput,
    },
    ApiKey {
        key: String,
        value: AuthValueInput,
        location: ApiKeyLocation,
        prefix: Option<String>,
    },
    OAuth2ClientCredentials {
        token_url: String,
        client_id: String,
        client_secret: AuthValueInput,
        scope: Option<String>,
        client_auth: OAuth2ClientAuthMethod,
    },
    JwtHmac {
        algorithm: JwtHmacAlgorithm,
        secret: AuthValueInput,
        secret_encoding: JwtSecretEncoding,
        issuer: Option<String>,
        subject: Option<String>,
        audience: Option<String>,
        audience_as_array: bool,
        ttl_seconds: u64,
        include_nbf: bool,
        include_jti: bool,
        fresh_token_per_request: bool,
        custom_claims: Vec<JwtCustomClaim>,
    },
}

/// Decrypted or plain credential value produced when resolving [`AuthConfig`].
#[derive(Clone, PartialEq, Eq)]
pub enum ResolvedAuthValue {
    Plain(String),
    Secret(Option<SecretText>),
}

impl ResolvedAuthValue {
    /// Returns the credential string slice for request execution (empty if secret is unset).
    #[must_use]
    pub fn as_str(&self) -> &str {
        match self {
            Self::Plain(value) => value.as_str(),
            Self::Secret(Some(secret)) => secret.expose(),
            Self::Secret(None) => "",
        }
    }

    /// Returns `true` when this credential is configured as a secret (even if currently unset).
    #[must_use]
    pub const fn is_secret(&self) -> bool {
        matches!(self, Self::Secret(_))
    }

    /// Returns `true` when this credential is a secret whose ciphertext was cleared/unset.
    #[must_use]
    pub const fn is_unset(&self) -> bool {
        matches!(self, Self::Secret(None))
    }
}

impl fmt::Debug for ResolvedAuthValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Plain(value) => f.debug_tuple("Plain").field(value).finish(),
            Self::Secret(Some(_)) => f.write_str("Secret([REDACTED])"),
            Self::Secret(None) => f.write_str("Secret(None)"),
        }
    }
}

/// Effective authentication ready for request execution (with `Inherit` resolved and secrets decrypted).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResolvedAuth {
    None,
    Bearer {
        token: ResolvedAuthValue,
    },
    Basic {
        username: String,
        password: ResolvedAuthValue,
    },
    ApiKey {
        key: String,
        value: ResolvedAuthValue,
        location: ApiKeyLocation,
        prefix: Option<String>,
    },
    OAuth2ClientCredentials {
        token_url: String,
        client_id: String,
        client_secret: ResolvedAuthValue,
        scope: Option<String>,
        client_auth: OAuth2ClientAuthMethod,
    },
    JwtHmac {
        algorithm: JwtHmacAlgorithm,
        secret: ResolvedAuthValue,
        secret_encoding: JwtSecretEncoding,
        issuer: Option<String>,
        subject: Option<String>,
        audience: Option<String>,
        audience_as_array: bool,
        ttl_seconds: u64,
        include_nbf: bool,
        include_jti: bool,
        fresh_token_per_request: bool,
        custom_claims: Vec<JwtCustomClaim>,
    },
}

/// Shared application service used by UI and CLI frontends to mutate collections,
/// serialize concurrent writes per collection, and encrypt secrets before persistence.
#[derive(Debug, Clone)]
pub struct WorkspaceService<S, V> {
    store: S,
    vault: V,
    collection_locks: Arc<Mutex<HashMap<CollectionId, Arc<AsyncMutex<()>>>>>,
}

impl<S, V> WorkspaceService<S, V>
where
    S: CollectionStore,
    V: SecretVault,
{
    /// Creates a new service wired to a [`CollectionStore`] and [`SecretVault`].
    #[must_use]
    pub fn new(store: S, vault: V) -> Self {
        Self {
            store,
            vault,
            collection_locks: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Returns a reference to the underlying [`CollectionStore`].
    #[must_use]
    pub const fn store(&self) -> &S {
        &self.store
    }

    /// Returns a reference to the underlying [`SecretVault`].
    #[must_use]
    pub const fn vault(&self) -> &V {
        &self.vault
    }

    fn lock_for(&self, id: CollectionId) -> Result<Arc<AsyncMutex<()>>, ServiceError> {
        let mut guard = self
            .collection_locks
            .lock()
            .map_err(|err| StoreError::Backend(format!("collection lock map poisoned: {err}")))?;
        Ok(Arc::clone(
            guard
                .entry(id)
                .or_insert_with(|| Arc::new(AsyncMutex::new(()))),
        ))
    }

    async fn mutate_collection<F>(
        &self,
        collection_id: CollectionId,
        mutate: F,
    ) -> Result<(), ServiceError>
    where
        F: FnOnce(&mut crate::model::Collection) -> Result<(), ServiceError>,
    {
        let mutex = self.lock_for(collection_id)?;
        let _guard = mutex.lock().await;
        let mut collection = self.store.load(collection_id).await?;
        mutate(&mut collection)?;
        collection.bump_revision();
        self.store.save(&collection).await?;
        Ok(())
    }

    /// Sets or updates a plaintext variable in the collection's shared base environment and persists it.
    pub async fn set_collection_base_plain_var(
        &self,
        collection_id: CollectionId,
        key: impl Into<String>,
        value: Option<String>,
    ) -> Result<(), ServiceError> {
        let entry = EnvironmentEntry::plain(key, value)?;
        self.upsert_env_entry(collection_id, EnvEntryTarget::Base, entry)
            .await
    }

    /// Encrypts a secret variable via [`SecretVault`] and persists it in the collection's shared base environment.
    pub async fn set_collection_base_secret_var(
        &self,
        collection_id: CollectionId,
        key: impl Into<String>,
        plaintext: Option<&str>,
    ) -> Result<(), ServiceError> {
        self.set_secret_var(collection_id, EnvEntryTarget::Base, key, plaintext)
            .await
    }

    /// Sets or updates a plaintext variable inside a collection environment and persists it.
    pub async fn set_collection_plain_var(
        &self,
        collection_id: CollectionId,
        environment_id: EnvironmentId,
        key: impl Into<String>,
        value: Option<String>,
    ) -> Result<(), ServiceError> {
        let entry = EnvironmentEntry::plain(key, value)?;
        self.upsert_env_entry(
            collection_id,
            EnvEntryTarget::Environment(environment_id),
            entry,
        )
        .await
    }

    /// Encrypts a secret variable via [`SecretVault`] and persists it inside a collection environment.
    pub async fn set_collection_secret_var(
        &self,
        collection_id: CollectionId,
        environment_id: EnvironmentId,
        key: impl Into<String>,
        plaintext: Option<&str>,
    ) -> Result<(), ServiceError> {
        self.set_secret_var(
            collection_id,
            EnvEntryTarget::Environment(environment_id),
            key,
            plaintext,
        )
        .await
    }

    /// Sets or updates a plaintext override variable inside a folder and persists it.
    pub async fn set_folder_plain_var(
        &self,
        collection_id: CollectionId,
        folder_id: FolderId,
        key: impl Into<String>,
        value: Option<String>,
    ) -> Result<(), ServiceError> {
        let entry = EnvironmentEntry::plain(key, value)?;
        self.upsert_env_entry(collection_id, EnvEntryTarget::Folder(folder_id), entry)
            .await
    }

    /// Encrypts a secret override variable via [`SecretVault`] and persists it inside a folder.
    pub async fn set_folder_secret_var(
        &self,
        collection_id: CollectionId,
        folder_id: FolderId,
        key: impl Into<String>,
        plaintext: Option<&str>,
    ) -> Result<(), ServiceError> {
        self.set_secret_var(
            collection_id,
            EnvEntryTarget::Folder(folder_id),
            key,
            plaintext,
        )
        .await
    }

    /// Configures collection-level authentication, encrypting any secret credentials via [`SecretVault`].
    pub async fn set_collection_auth(
        &self,
        collection_id: CollectionId,
        auth: AuthInput,
    ) -> Result<(), ServiceError> {
        self.set_scope_auth(collection_id, TreeScope::Collection, auth)
            .await
    }

    /// Configures folder-level authentication, encrypting any secret credentials via [`SecretVault`].
    pub async fn set_folder_auth(
        &self,
        collection_id: CollectionId,
        folder_id: FolderId,
        auth: AuthInput,
    ) -> Result<(), ServiceError> {
        self.set_scope_auth(collection_id, TreeScope::Folder(folder_id), auth)
            .await
    }

    /// Configures request-level authentication, encrypting any secret credentials via [`SecretVault`].
    pub async fn set_request_auth(
        &self,
        collection_id: CollectionId,
        request_id: RequestId,
        auth: AuthInput,
    ) -> Result<(), ServiceError> {
        self.set_scope_auth(collection_id, TreeScope::Request(request_id), auth)
            .await
    }

    /// Resolves effective cascading authentication for `request_id` and decrypts any secret credentials.
    pub async fn resolve_request_auth(
        &self,
        collection_id: CollectionId,
        request_id: RequestId,
    ) -> Result<ResolvedAuth, ServiceError> {
        let collection = self.store.load(collection_id).await?;
        let effective = collection
            .resolve_auth_for_request(request_id)
            .ok_or(EnvironmentError::RequestNotFound(request_id))?;
        self.decrypt_auth_config(&effective).await
    }

    /// Loads a collection and resolves the cascading environment (decrypting secrets) for a request.
    pub async fn resolve_request_environment(
        &self,
        collection_id: CollectionId,
        environment_id: Option<EnvironmentId>,
        request_id: RequestId,
    ) -> Result<ResolvedEnvironment, ServiceError> {
        self.resolve_request_environment_with_selection(
            collection_id,
            EnvironmentSelection::from(environment_id),
            request_id,
        )
        .await
    }

    /// Loads a collection and resolves the cascading environment for a request using an explicit
    /// [`EnvironmentSelection`].
    pub async fn resolve_request_environment_with_selection(
        &self,
        collection_id: CollectionId,
        selection: EnvironmentSelection,
        request_id: RequestId,
    ) -> Result<ResolvedEnvironment, ServiceError> {
        let collection = self.store.load(collection_id).await?;
        Ok(resolve_environment_for_request_with_selection(
            &collection,
            selection,
            request_id,
            &self.vault,
        )
        .await?)
    }

    /// Runs pre-flight validation on a request without executing it or reading local upload files
    /// into RAM, returning all validation issues.
    pub async fn validate_request(
        &self,
        collection_id: CollectionId,
        environment_id: Option<EnvironmentId>,
        request_id: RequestId,
    ) -> Result<Vec<ValidationIssue>, ServiceError> {
        self.validate_request_with_selection(
            collection_id,
            EnvironmentSelection::from(environment_id),
            request_id,
        )
        .await
    }

    /// Runs pre-flight validation on a request using an explicit [`EnvironmentSelection`].
    pub async fn validate_request_with_selection(
        &self,
        collection_id: CollectionId,
        selection: EnvironmentSelection,
        request_id: RequestId,
    ) -> Result<Vec<ValidationIssue>, ServiceError> {
        let (collection, env, resolved_auth) = self
            .load_resolved_request_context(collection_id, selection, request_id)
            .await?;
        let request = collection
            .find_request(request_id)
            .ok_or(EnvironmentError::RequestNotFound(request_id))?;
        let options_chain = collection
            .request_options_chain(request_id)
            .ok_or(EnvironmentError::RequestNotFound(request_id))?;

        Ok(crate::execution::validate_request_with_options(
            request,
            &env,
            &resolved_auth,
            &options_chain,
        ))
    }

    /// Loads, resolves environments and auth, validates, and prepares a request for HTTP execution.
    pub async fn prepare_request(
        &self,
        collection_id: CollectionId,
        environment_id: Option<EnvironmentId>,
        request_id: RequestId,
    ) -> Result<PreparedHttpRequest, ServiceError> {
        self.prepare_request_with_selection(
            collection_id,
            EnvironmentSelection::from(environment_id),
            request_id,
        )
        .await
    }

    /// Loads, resolves environments and auth using an explicit [`EnvironmentSelection`], validates,
    /// and prepares a request for HTTP execution.
    pub async fn prepare_request_with_selection(
        &self,
        collection_id: CollectionId,
        selection: EnvironmentSelection,
        request_id: RequestId,
    ) -> Result<PreparedHttpRequest, ServiceError> {
        let (collection, env, resolved_auth) = self
            .load_resolved_request_context(collection_id, selection, request_id)
            .await?;
        let request = collection
            .find_request(request_id)
            .ok_or(EnvironmentError::RequestNotFound(request_id))?;
        let options_chain = collection
            .request_options_chain(request_id)
            .ok_or(EnvironmentError::RequestNotFound(request_id))?;

        prepare_request_with_options(request, &env, &resolved_auth, &options_chain)
            .map_err(ServiceError::Validation)
    }

    /// Validates, prepares, and executes a request through `executor` using the selected named environment.
    pub async fn execute_request<E: HttpExecutor>(
        &self,
        collection_id: CollectionId,
        environment_id: Option<EnvironmentId>,
        request_id: RequestId,
        executor: &E,
    ) -> Result<HttpResponse, ServiceError> {
        let cache = OAuth2TokenCache::new();
        self.execute_request_with_oauth2(
            collection_id,
            environment_id,
            request_id,
            executor,
            &cache,
        )
        .await
    }

    /// Validates, prepares, acquires any required OAuth2 token (reusing `oauth2_cache`), and
    /// executes a request through `executor`.
    pub async fn execute_request_with_oauth2<E: HttpExecutor>(
        &self,
        collection_id: CollectionId,
        environment_id: Option<EnvironmentId>,
        request_id: RequestId,
        executor: &E,
        oauth2_cache: &OAuth2TokenCache,
    ) -> Result<HttpResponse, ServiceError> {
        self.execute_request_with_oauth2_and_selection(
            collection_id,
            EnvironmentSelection::from(environment_id),
            request_id,
            executor,
            oauth2_cache,
        )
        .await
    }

    /// Validates, prepares with an explicit [`EnvironmentSelection`], acquires any required OAuth2
    /// token (reusing `oauth2_cache`), and executes a request through `executor`.
    pub async fn execute_request_with_oauth2_and_selection<E: HttpExecutor>(
        &self,
        collection_id: CollectionId,
        selection: EnvironmentSelection,
        request_id: RequestId,
        executor: &E,
        oauth2_cache: &OAuth2TokenCache,
    ) -> Result<HttpResponse, ServiceError> {
        let (collection, env, resolved_auth) = self
            .load_resolved_request_context(collection_id, selection, request_id)
            .await?;
        let request = collection
            .find_request(request_id)
            .ok_or(EnvironmentError::RequestNotFound(request_id))?;
        let options_chain = collection
            .request_options_chain(request_id)
            .ok_or(EnvironmentError::RequestNotFound(request_id))?;

        let mut prepared =
            prepare_request_with_options(request, &env, &resolved_auth, &options_chain)
                .map_err(ServiceError::Validation)?;

        if !prepared.has_header("Authorization")
            && let Some(oauth2_creds) =
                expand_oauth2_client_credentials(&resolved_auth, &env, *prepared.options())
                    .map_err(ServiceError::Validation)?
        {
            let token =
                acquire_client_credentials_token(&oauth2_creds, oauth2_cache, executor, false)
                    .await?;
            prepared.set_authorization_if_absent(token.token_type(), token.access_token());
        }

        if !prepared.has_header("Authorization")
            && let Some(jwt_cfg) =
                expand_jwt_hmac_config(&resolved_auth, &env).map_err(ServiceError::Validation)?
        {
            let token = sign_jwt_hmac(&jwt_cfg).map_err(|err| {
                ServiceError::Http(HttpError::Transport(format!("JWT signing error: {err}")))
            })?;
            prepared.set_authorization_if_absent("Bearer", token.access_token());
        }

        Ok(executor.execute(&prepared).await?)
    }

    /// Validates, prepares with an explicit [`EnvironmentSelection`], applies collection proxy &
    /// cookie jar from `ctx`, acquires any required OAuth2 token, and executes a request through
    /// `executor`, returning a structured [`ExecutionOutcome`].
    pub async fn execute_request_in_context<E: HttpExecutor>(
        &self,
        collection_id: CollectionId,
        selection: EnvironmentSelection,
        request_id: RequestId,
        ctx: &ExecutionContext,
        executor: &E,
    ) -> Result<ExecutionOutcome, ServiceError> {
        let collection = self.store.load(collection_id).await?;
        execute_collection_request(
            &collection,
            selection,
            request_id,
            &self.vault,
            ctx,
            executor,
        )
        .await
    }

    async fn load_resolved_request_context(
        &self,
        collection_id: CollectionId,
        selection: EnvironmentSelection,
        request_id: RequestId,
    ) -> Result<(crate::Collection, ResolvedEnvironment, ResolvedAuth), ServiceError> {
        let collection = self.store.load(collection_id).await?;
        let request = collection
            .find_request(request_id)
            .ok_or(EnvironmentError::RequestNotFound(request_id))?;
        let effective_auth = collection
            .resolve_auth_for_request(request_id)
            .ok_or(EnvironmentError::RequestNotFound(request_id))?;
        let options_chain = collection
            .request_options_chain(request_id)
            .ok_or(EnvironmentError::RequestNotFound(request_id))?;

        let mut raw_refs = Vec::new();
        collect_request_execution_template_references(
            request,
            Some(&effective_auth),
            &options_chain,
            Some(collection.proxy()),
            &request.tests().inline_assertions,
            &mut raw_refs,
        );
        let referenced_keys: HashSet<String> = raw_refs.into_iter().map(|(k, _)| k).collect();

        let env = resolve_environment_for_scope_selective(
            &collection,
            selection,
            TreeScope::Request(request_id),
            None,
            &referenced_keys,
            &self.vault,
        )
        .await?;
        let resolved_auth = decrypt_auth_config_with_vault(&effective_auth, &self.vault).await?;
        Ok((collection, env, resolved_auth))
    }

    /// Encrypts any secret credential fields inside `input` using [`SecretVault`] without
    /// writing to storage, enabling atomic single-save updates by callers.
    pub async fn encrypt_auth(&self, input: AuthInput) -> Result<AuthConfig, ServiceError> {
        self.prepare_auth_config(input).await
    }

    async fn prepare_auth_value(&self, input: AuthValueInput) -> Result<AuthValue, ServiceError> {
        match input {
            AuthValueInput::Plain(value) => Ok(AuthValue::Plain(value)),
            AuthValueInput::Secret(secret) => Ok(AuthValue::Secret(Some(
                self.vault.encrypt(secret.expose()).await?,
            ))),
        }
    }

    async fn prepare_auth_config(&self, input: AuthInput) -> Result<AuthConfig, ServiceError> {
        match input {
            AuthInput::Inherit => Ok(AuthConfig::Inherit),
            AuthInput::None => Ok(AuthConfig::None),
            AuthInput::Bearer { token } => Ok(AuthConfig::Bearer {
                token: self.prepare_auth_value(token).await?,
            }),
            AuthInput::Basic { username, password } => Ok(AuthConfig::Basic {
                username,
                password: self.prepare_auth_value(password).await?,
            }),
            AuthInput::ApiKey {
                key,
                value,
                location,
                prefix,
            } => Ok(AuthConfig::ApiKey {
                key,
                value: self.prepare_auth_value(value).await?,
                location,
                prefix: prefix
                    .map(|p| p.trim().to_owned())
                    .filter(|p| !p.is_empty()),
            }),
            AuthInput::OAuth2ClientCredentials {
                token_url,
                client_id,
                client_secret,
                scope,
                client_auth,
            } => Ok(AuthConfig::OAuth2ClientCredentials(
                OAuth2ClientCredentialsConfig {
                    token_url,
                    client_id,
                    client_secret: self.prepare_auth_value(client_secret).await?,
                    scope,
                    client_auth,
                },
            )),
            AuthInput::JwtHmac {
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
            } => Ok(AuthConfig::JwtHmac(JwtHmacConfig {
                algorithm,
                secret: self.prepare_auth_value(secret).await?,
                secret_encoding,
                issuer: issuer
                    .map(|s| s.trim().to_owned())
                    .filter(|s| !s.is_empty()),
                subject: subject
                    .map(|s| s.trim().to_owned())
                    .filter(|s| !s.is_empty()),
                audience: audience
                    .map(|s| s.trim().to_owned())
                    .filter(|s| !s.is_empty()),
                audience_as_array,
                ttl_seconds,
                include_nbf,
                include_jti,
                fresh_token_per_request,
                custom_claims,
            })),
        }
    }

    async fn decrypt_auth_config(&self, config: &AuthConfig) -> Result<ResolvedAuth, ServiceError> {
        decrypt_auth_config_with_vault(config, &self.vault).await
    }

    async fn set_secret_var(
        &self,
        collection_id: CollectionId,
        target: EnvEntryTarget,
        key: impl Into<String>,
        plaintext: Option<&str>,
    ) -> Result<(), ServiceError> {
        let encrypted = match plaintext {
            Some(raw) => Some(self.vault.encrypt(raw).await?),
            None => None,
        };
        let entry = EnvironmentEntry::secret(key, encrypted)?;
        self.upsert_env_entry(collection_id, target, entry).await
    }

    async fn upsert_env_entry(
        &self,
        collection_id: CollectionId,
        target: EnvEntryTarget,
        entry: EnvironmentEntry,
    ) -> Result<(), ServiceError> {
        self.mutate_collection(collection_id, |collection| {
            match target {
                EnvEntryTarget::Base => collection.upsert_base_environment_entry(entry),
                EnvEntryTarget::Environment(id) => collection
                    .find_environment_mut(id)
                    .ok_or(EnvironmentError::EnvironmentNotFound(id))?
                    .upsert_entry(entry),
                EnvEntryTarget::Folder(id) => collection
                    .find_folder_mut(id)
                    .ok_or(EnvironmentError::FolderNotFound(id))?
                    .upsert_environment_override(entry),
            }
            Ok(())
        })
        .await
    }

    async fn set_scope_auth(
        &self,
        collection_id: CollectionId,
        scope: TreeScope,
        auth: AuthInput,
    ) -> Result<(), ServiceError> {
        let auth_config = self.prepare_auth_config(auth).await?;
        self.mutate_collection(collection_id, |collection| {
            match scope {
                TreeScope::Collection => collection.set_auth(auth_config),
                TreeScope::Folder(folder_id) => collection
                    .find_folder_mut(folder_id)
                    .ok_or(EnvironmentError::FolderNotFound(folder_id))?
                    .set_auth(auth_config),
                TreeScope::Request(request_id) => collection
                    .find_request_mut(request_id)
                    .ok_or(EnvironmentError::RequestNotFound(request_id))?
                    .set_auth(auth_config),
            }
            Ok(())
        })
        .await
    }
}

enum EnvEntryTarget {
    Base,
    Environment(EnvironmentId),
    Folder(FolderId),
}

pub(crate) async fn decrypt_auth_value_with_vault<V: SecretVault>(
    value: &AuthValue,
    vault: &V,
) -> Result<ResolvedAuthValue, ServiceError> {
    match value {
        AuthValue::Plain(plain) => Ok(ResolvedAuthValue::Plain(plain.clone())),
        AuthValue::Secret(Some(enc)) => {
            Ok(ResolvedAuthValue::Secret(Some(vault.decrypt(enc).await?)))
        }
        AuthValue::Secret(None) => Ok(ResolvedAuthValue::Secret(None)),
    }
}

pub(crate) async fn decrypt_auth_config_with_vault<V: SecretVault>(
    config: &AuthConfig,
    vault: &V,
) -> Result<ResolvedAuth, ServiceError> {
    match config {
        AuthConfig::Inherit | AuthConfig::None => Ok(ResolvedAuth::None),
        AuthConfig::Bearer { token } => Ok(ResolvedAuth::Bearer {
            token: decrypt_auth_value_with_vault(token, vault).await?,
        }),
        AuthConfig::Basic { username, password } => Ok(ResolvedAuth::Basic {
            username: username.clone(),
            password: decrypt_auth_value_with_vault(password, vault).await?,
        }),
        AuthConfig::ApiKey {
            key,
            value,
            location,
            prefix,
        } => Ok(ResolvedAuth::ApiKey {
            key: key.clone(),
            value: decrypt_auth_value_with_vault(value, vault).await?,
            location: *location,
            prefix: prefix.clone(),
        }),
        AuthConfig::OAuth2ClientCredentials(cfg) => Ok(ResolvedAuth::OAuth2ClientCredentials {
            token_url: cfg.token_url.clone(),
            client_id: cfg.client_id.clone(),
            client_secret: decrypt_auth_value_with_vault(&cfg.client_secret, vault).await?,
            scope: cfg.scope.clone(),
            client_auth: cfg.client_auth,
        }),
        AuthConfig::JwtHmac(cfg) => Ok(ResolvedAuth::JwtHmac {
            algorithm: cfg.algorithm,
            secret: decrypt_auth_value_with_vault(&cfg.secret, vault).await?,
            secret_encoding: cfg.secret_encoding,
            issuer: cfg.issuer.clone(),
            subject: cfg.subject.clone(),
            audience: cfg.audience.clone(),
            audience_as_array: cfg.audience_as_array,
            ttl_seconds: cfg.ttl_seconds,
            include_nbf: cfg.include_nbf,
            include_jti: cfg.include_jti,
            fresh_token_per_request: cfg.fresh_token_per_request,
            custom_claims: cfg.custom_claims.clone(),
        }),
    }
}
