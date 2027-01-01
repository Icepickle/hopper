//! Named environments, cascading folder overrides, and secret resolution.

use std::collections::{BTreeMap, HashSet, VecDeque};
use std::fmt;

use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;

use crate::diagnostics::collect_template_references;
use crate::model::{Collection, DomainError, FolderId, RequestId, validate_non_blank};
use crate::secrets::{EncryptedSecret, SecretText, SecretVault, VaultError};
use crate::tree_ops::TreeScope;

/// Stable unique identifier for a named [`Environment`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct EnvironmentId(Uuid);

impl EnvironmentId {
    /// Generates a new random environment identifier.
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

impl Default for EnvironmentId {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Display for EnvironmentId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

/// Value stored in an [`EnvironmentEntry`]: either plain text or an encrypted secret envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum EnvironmentValue {
    Plain { value: Option<String> },
    Secret { value: Option<EncryptedSecret> },
}

/// Single key-value entry inside an [`Environment`] or folder override list.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvironmentEntry {
    key: String,
    value: EnvironmentValue,
    #[serde(default = "default_enabled")]
    enabled: bool,
}

const fn default_enabled() -> bool {
    true
}

impl EnvironmentEntry {
    /// Creates an enabled plain environment entry.
    pub fn plain(key: impl Into<String>, value: Option<String>) -> Result<Self, DomainError> {
        Ok(Self {
            key: validate_non_blank("environment variable key", key)?,
            value: EnvironmentValue::Plain { value },
            enabled: true,
        })
    }

    /// Creates an enabled secret environment entry from an already-encrypted envelope.
    pub fn secret(
        key: impl Into<String>,
        value: Option<EncryptedSecret>,
    ) -> Result<Self, DomainError> {
        Ok(Self {
            key: validate_non_blank("environment variable key", key)?,
            value: EnvironmentValue::Secret { value },
            enabled: true,
        })
    }

    /// Returns the variable key.
    #[must_use]
    pub fn key(&self) -> &str {
        &self.key
    }

    /// Returns the stored value representation.
    #[must_use]
    pub const fn value(&self) -> &EnvironmentValue {
        &self.value
    }

    /// Returns whether this entry participates in cascading resolution.
    #[must_use]
    pub const fn is_enabled(&self) -> bool {
        self.enabled
    }

    /// Enables or disables this entry.
    pub fn set_enabled(&mut self, enabled: bool) {
        self.enabled = enabled;
    }

    /// Returns `true` if this entry holds a secret variable.
    #[must_use]
    pub const fn is_secret(&self) -> bool {
        matches!(self.value, EnvironmentValue::Secret { .. })
    }
}

/// Named collection-level environment (e.g., `Dev`, `Staging`, `Prod`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Environment {
    id: EnvironmentId,
    name: String,
    #[serde(default)]
    entries: Vec<EnvironmentEntry>,
}

impl Environment {
    /// Creates a new named environment with a generated [`EnvironmentId`].
    pub fn new(name: impl Into<String>) -> Result<Self, DomainError> {
        Ok(Self {
            id: EnvironmentId::new(),
            name: validate_non_blank("environment", name)?,
            entries: Vec::new(),
        })
    }

    /// Returns the environment's unique identifier.
    #[must_use]
    pub const fn id(&self) -> EnvironmentId {
        self.id
    }

    /// Returns the environment name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Renames the environment after validating that the new name is non-blank.
    pub fn rename(&mut self, name: impl Into<String>) -> Result<(), DomainError> {
        self.name = validate_non_blank("environment", name)?;
        Ok(())
    }

    /// Returns all configured entries in this environment.
    #[must_use]
    pub fn entries(&self) -> &[EnvironmentEntry] {
        &self.entries
    }

    /// Replaces all entries in this environment.
    pub fn set_entries(&mut self, entries: Vec<EnvironmentEntry>) {
        self.entries = entries;
    }

    /// Inserts or replaces an entry matching `entry.key()`.
    pub fn upsert_entry(&mut self, entry: EnvironmentEntry) {
        if let Some(existing) = self
            .entries
            .iter_mut()
            .find(|item| item.key() == entry.key())
        {
            *existing = entry;
        } else {
            self.entries.push(entry);
        }
    }

    /// Removes an entry by key.
    pub fn remove_entry(&mut self, key: &str) -> Option<EnvironmentEntry> {
        let pos = self.entries.iter().position(|item| item.key() == key)?;
        Some(self.entries.remove(pos))
    }

    /// Finds an entry by key.
    #[must_use]
    pub fn get_entry(&self, key: &str) -> Option<&EnvironmentEntry> {
        self.entries.iter().find(|item| item.key() == key)
    }
}

/// Decrypted or plain resolved value produced by cascading environment resolution.
#[derive(Clone, PartialEq, Eq)]
pub enum ResolvedValue {
    Plain(Option<String>),
    Secret(Option<SecretText>),
}

impl ResolvedValue {
    /// Returns the raw string value if set (for both plain and decrypted secret values).
    #[must_use]
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::Plain(value) => value.as_deref(),
            Self::Secret(secret) => secret.as_ref().map(SecretText::expose),
        }
    }

    /// Returns `true` when this resolved value came from a secret entry.
    #[must_use]
    pub const fn is_secret(&self) -> bool {
        matches!(self, Self::Secret(_))
    }
}

impl fmt::Debug for ResolvedValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Plain(value) => f.debug_tuple("Plain").field(value).finish(),
            Self::Secret(Some(_)) => f.write_str("Secret([REDACTED])"),
            Self::Secret(None) => f.write_str("Secret(None)"),
        }
    }
}

/// Effective key-value map produced after cascading collection and folder environments.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ResolvedEnvironment {
    values: BTreeMap<String, ResolvedValue>,
}

impl ResolvedEnvironment {
    /// Looks up a resolved variable by key.
    #[must_use]
    pub fn get(&self, key: &str) -> Option<&ResolvedValue> {
        self.values.get(key)
    }

    /// Looks up both the stored key slice and resolved value for `key`.
    #[must_use]
    pub fn get_key_value(&self, key: &str) -> Option<(&str, &ResolvedValue)> {
        self.values.get_key_value(key).map(|(k, v)| (k.as_str(), v))
    }

    /// Iterates over resolved `(key, value)` pairs in deterministic key order.
    pub fn iter(&self) -> impl Iterator<Item = (&str, &ResolvedValue)> {
        self.values.iter().map(|(k, v)| (k.as_str(), v))
    }

    /// Inserts or replaces a resolved variable entry.
    pub fn insert(&mut self, key: impl Into<String>, value: ResolvedValue) {
        self.values.insert(key.into(), value);
    }

    /// Returns the number of resolved keys.
    #[must_use]
    pub fn len(&self) -> usize {
        self.values.len()
    }

    /// Returns `true` when no environment entries are active.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.values.is_empty()
    }

    /// Overlays an ephemeral 4th-layer [`RuntimeOverrides`] on top of resolved values.
    pub fn apply_runtime_overrides(&mut self, overrides: &RuntimeOverrides) {
        for (key, value) in &overrides.values {
            self.values.insert(key.clone(), value.clone());
        }
    }
}

/// Ephemeral 4th environment layer (`with { ... }` / test context overrides) held strictly in
/// memory above Collection Base, Named Environment, and Folder Overrides.
///
/// Secret entries remain [`ResolvedValue::Secret`] (`SecretText`), zeroize on drop, redact in
/// `Debug`, and are never persisted to disk.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RuntimeOverrides {
    values: BTreeMap<String, ResolvedValue>,
}

impl RuntimeOverrides {
    /// Creates an empty ephemeral runtime overrides layer.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Inserts or replaces a plain runtime override value.
    pub fn insert_plain(&mut self, key: impl Into<String>, value: Option<String>) {
        self.values.insert(key.into(), ResolvedValue::Plain(value));
    }

    /// Inserts or replaces a secret-tainted runtime override value.
    pub fn insert_secret(&mut self, key: impl Into<String>, value: Option<SecretText>) {
        self.values.insert(key.into(), ResolvedValue::Secret(value));
    }

    /// Inserts or replaces a [`ResolvedValue`] directly (preserving its secret taint).
    pub fn insert(&mut self, key: impl Into<String>, value: ResolvedValue) {
        self.values.insert(key.into(), value);
    }

    /// Looks up an override value by key.
    #[must_use]
    pub fn get(&self, key: &str) -> Option<&ResolvedValue> {
        self.values.get(key)
    }

    /// Returns `true` if `key` is present in this runtime override layer.
    #[must_use]
    pub fn contains_key(&self, key: &str) -> bool {
        self.values.contains_key(key)
    }

    /// Iterates over `(key, value)` entries in deterministic key order.
    pub fn iter(&self) -> impl Iterator<Item = (&str, &ResolvedValue)> {
        self.values.iter().map(|(k, v)| (k.as_str(), v))
    }

    /// Merges all entries from `other` on top of `self`.
    pub fn merge_from(&mut self, other: &Self) {
        for (k, v) in &other.values {
            self.values.insert(k.clone(), v.clone());
        }
    }

    /// Returns the number of override entries.
    #[must_use]
    pub fn len(&self) -> usize {
        self.values.len()
    }

    /// Returns `true` when no runtime overrides are set.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.values.is_empty()
    }

    /// Clears all runtime overrides (zeroizing any secret entries on drop).
    pub fn clear(&mut self) {
        self.values.clear();
    }
}

/// Errors returned while resolving cascading environments.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum EnvironmentError {
    #[error("environment '{0}' was not found in collection")]
    EnvironmentNotFound(EnvironmentId),

    #[error("folder '{0}' was not found in collection")]
    FolderNotFound(FolderId),

    #[error("request '{0}' was not found in collection")]
    RequestNotFound(RequestId),

    #[error(transparent)]
    Vault(#[from] VaultError),
}

/// Selects which named environment participates when resolving a cascading environment.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum EnvironmentSelection {
    /// Use the collection's configured `default_environment_id` (falling back to Base Only if none).
    #[default]
    Default,
    /// Resolve Collection Base and Folder overrides only, bypassing any `default_environment_id`.
    BaseOnly,
    /// Resolve a specific named environment inside the collection.
    Named(EnvironmentId),
}

impl EnvironmentSelection {
    /// Maps a tri-state UI/config override (`None` = Default, `Some(None)` = Base Only,
    /// `Some(Some(id))` = Named) into [`EnvironmentSelection`].
    #[must_use]
    pub const fn from_override(selection: Option<Option<EnvironmentId>>) -> Self {
        match selection {
            None => Self::Default,
            Some(None) => Self::BaseOnly,
            Some(Some(id)) => Self::Named(id),
        }
    }

    /// Resolves the effective named environment ID against `collection`.
    #[must_use]
    pub const fn resolve_id(&self, collection: &Collection) -> Option<EnvironmentId> {
        match *self {
            Self::Default => collection.default_environment_id(),
            Self::BaseOnly => None,
            Self::Named(id) => Some(id),
        }
    }
}

impl From<Option<EnvironmentId>> for EnvironmentSelection {
    fn from(environment_id: Option<EnvironmentId>) -> Self {
        match environment_id {
            Some(id) => Self::Named(id),
            None => Self::Default,
        }
    }
}

/// Resolves the effective environment at collection root (without folder overrides).
pub async fn resolve_environment_for_collection<V: SecretVault>(
    collection: &Collection,
    environment_id: Option<EnvironmentId>,
    vault: &V,
) -> Result<ResolvedEnvironment, EnvironmentError> {
    resolve_environment_for_collection_with_selection(
        collection,
        EnvironmentSelection::from(environment_id),
        vault,
    )
    .await
}

/// Resolves the effective environment at collection root using an explicit [`EnvironmentSelection`].
pub async fn resolve_environment_for_collection_with_selection<V: SecretVault>(
    collection: &Collection,
    selection: EnvironmentSelection,
    vault: &V,
) -> Result<ResolvedEnvironment, EnvironmentError> {
    resolve_environment_for_collection_with_overrides(collection, selection, None, vault).await
}

/// Resolves the effective environment at collection root with optional 4th-layer
/// [`RuntimeOverrides`], skipping decryption of any persisted secret shadowed by `runtime_overrides`.
pub async fn resolve_environment_for_collection_with_overrides<V: SecretVault>(
    collection: &Collection,
    selection: EnvironmentSelection,
    runtime_overrides: Option<&RuntimeOverrides>,
    vault: &V,
) -> Result<ResolvedEnvironment, EnvironmentError> {
    resolve_with_overrides(collection, selection, &[], runtime_overrides, vault).await
}

/// Resolves the effective cascading environment for `folder_id`.
pub async fn resolve_environment_for_folder<V: SecretVault>(
    collection: &Collection,
    environment_id: Option<EnvironmentId>,
    folder_id: FolderId,
    vault: &V,
) -> Result<ResolvedEnvironment, EnvironmentError> {
    resolve_environment_for_folder_with_selection(
        collection,
        EnvironmentSelection::from(environment_id),
        folder_id,
        vault,
    )
    .await
}

/// Resolves the effective cascading environment for `folder_id` using an explicit [`EnvironmentSelection`].
pub async fn resolve_environment_for_folder_with_selection<V: SecretVault>(
    collection: &Collection,
    selection: EnvironmentSelection,
    folder_id: FolderId,
    vault: &V,
) -> Result<ResolvedEnvironment, EnvironmentError> {
    resolve_environment_for_folder_with_overrides(collection, selection, folder_id, None, vault)
        .await
}

/// Resolves the effective cascading environment for `folder_id` with optional 4th-layer
/// [`RuntimeOverrides`], skipping decryption of any persisted secret shadowed by `runtime_overrides`.
pub async fn resolve_environment_for_folder_with_overrides<V: SecretVault>(
    collection: &Collection,
    selection: EnvironmentSelection,
    folder_id: FolderId,
    runtime_overrides: Option<&RuntimeOverrides>,
    vault: &V,
) -> Result<ResolvedEnvironment, EnvironmentError> {
    let path = collection
        .folder_path(folder_id)
        .ok_or(EnvironmentError::FolderNotFound(folder_id))?;
    let layers: Vec<&[EnvironmentEntry]> = path
        .into_iter()
        .map(|folder| folder.environment_overrides())
        .collect();
    resolve_with_overrides(collection, selection, &layers, runtime_overrides, vault).await
}

/// Resolves the effective cascading environment for `request_id`.
pub async fn resolve_environment_for_request<V: SecretVault>(
    collection: &Collection,
    environment_id: Option<EnvironmentId>,
    request_id: RequestId,
    vault: &V,
) -> Result<ResolvedEnvironment, EnvironmentError> {
    resolve_environment_for_request_with_selection(
        collection,
        EnvironmentSelection::from(environment_id),
        request_id,
        vault,
    )
    .await
}

/// Resolves the effective cascading environment for `request_id` using an explicit [`EnvironmentSelection`].
pub async fn resolve_environment_for_request_with_selection<V: SecretVault>(
    collection: &Collection,
    selection: EnvironmentSelection,
    request_id: RequestId,
    vault: &V,
) -> Result<ResolvedEnvironment, EnvironmentError> {
    resolve_environment_for_request_with_overrides(collection, selection, request_id, None, vault)
        .await
}

/// Resolves the 4-layer cascading environment for `request_id`:
/// `Collection Base` → `Named Environment` → `Folder Overrides` → optional ephemeral [`RuntimeOverrides`].
///
/// Any persisted secret shadowed by `runtime_overrides` is not decrypted.
pub async fn resolve_environment_for_request_with_overrides<V: SecretVault>(
    collection: &Collection,
    selection: EnvironmentSelection,
    request_id: RequestId,
    runtime_overrides: Option<&RuntimeOverrides>,
    vault: &V,
) -> Result<ResolvedEnvironment, EnvironmentError> {
    let path = collection
        .folder_path_for_request(request_id)
        .ok_or(EnvironmentError::RequestNotFound(request_id))?;
    let layers: Vec<&[EnvironmentEntry]> = path
        .into_iter()
        .map(|folder| folder.environment_overrides())
        .collect();
    resolve_with_overrides(collection, selection, &layers, runtime_overrides, vault).await
}

/// Resolves the cascading environment for `collection` selectively, decrypting only persisted
/// secrets whose keys are referenced (directly or transitively via plain variables) by
/// `referenced_keys` and not shadowed by `runtime_overrides`.
pub async fn resolve_environment_for_collection_selective<V: SecretVault>(
    collection: &Collection,
    selection: EnvironmentSelection,
    runtime_overrides: Option<&RuntimeOverrides>,
    referenced_keys: &HashSet<String>,
    vault: &V,
) -> Result<ResolvedEnvironment, EnvironmentError> {
    resolve_with_overrides_selective(
        collection,
        selection,
        &[],
        runtime_overrides,
        Some(referenced_keys),
        vault,
    )
    .await
}

/// Resolves the cascading environment for `folder_id` selectively, decrypting only persisted
/// secrets whose keys are referenced (directly or transitively via plain variables) by
/// `referenced_keys` and not shadowed by `runtime_overrides`.
pub async fn resolve_environment_for_folder_selective<V: SecretVault>(
    collection: &Collection,
    selection: EnvironmentSelection,
    folder_id: FolderId,
    runtime_overrides: Option<&RuntimeOverrides>,
    referenced_keys: &HashSet<String>,
    vault: &V,
) -> Result<ResolvedEnvironment, EnvironmentError> {
    let path = collection
        .folder_path(folder_id)
        .ok_or(EnvironmentError::FolderNotFound(folder_id))?;
    let layers: Vec<&[EnvironmentEntry]> = path
        .into_iter()
        .map(|folder| folder.environment_overrides())
        .collect();
    resolve_with_overrides_selective(
        collection,
        selection,
        &layers,
        runtime_overrides,
        Some(referenced_keys),
        vault,
    )
    .await
}

/// Resolves the cascading environment for `request_id` selectively, decrypting only persisted
/// secrets whose keys are referenced (directly or transitively via plain variables) by
/// `referenced_keys` and not shadowed by `runtime_overrides`.
pub async fn resolve_environment_for_request_selective<V: SecretVault>(
    collection: &Collection,
    selection: EnvironmentSelection,
    request_id: RequestId,
    runtime_overrides: Option<&RuntimeOverrides>,
    referenced_keys: &HashSet<String>,
    vault: &V,
) -> Result<ResolvedEnvironment, EnvironmentError> {
    let path = collection
        .folder_path_for_request(request_id)
        .ok_or(EnvironmentError::RequestNotFound(request_id))?;
    let layers: Vec<&[EnvironmentEntry]> = path
        .into_iter()
        .map(|folder| folder.environment_overrides())
        .collect();
    resolve_with_overrides_selective(
        collection,
        selection,
        &layers,
        runtime_overrides,
        Some(referenced_keys),
        vault,
    )
    .await
}

/// Synchronously checks whether resolving `referenced_keys` at `scope` (accounting for transitive
/// plain-variable references and `shadowed_keys` overridden at runtime) requires decrypting at
/// least one persisted [`EncryptedSecret`].
pub fn scope_requires_encrypted_secrets(
    collection: &Collection,
    selection: EnvironmentSelection,
    scope: TreeScope,
    shadowed_keys: &HashSet<String>,
    referenced_keys: &HashSet<String>,
) -> Result<bool, EnvironmentError> {
    let layers: Vec<&[EnvironmentEntry]> = match scope {
        TreeScope::Collection => Vec::new(),
        TreeScope::Folder(folder_id) => collection
            .folder_path(folder_id)
            .ok_or(EnvironmentError::FolderNotFound(folder_id))?
            .into_iter()
            .map(|folder| folder.environment_overrides())
            .collect(),
        TreeScope::Request(request_id) => collection
            .folder_path_for_request(request_id)
            .ok_or(EnvironmentError::RequestNotFound(request_id))?
            .into_iter()
            .map(|folder| folder.environment_overrides())
            .collect(),
    };
    let effective_entries = collect_effective_entries(collection, selection, &layers)?;

    let mut needed = HashSet::new();
    let mut queue = VecDeque::new();
    for key in referenced_keys {
        if needed.insert(key.clone()) {
            queue.push_back(key.clone());
        }
    }

    while let Some(key) = queue.pop_front() {
        if shadowed_keys.contains(&key) {
            continue;
        }
        let Some(entry) = effective_entries.get(key.as_str()) else {
            continue;
        };
        match entry.value() {
            EnvironmentValue::Plain { value: Some(raw) } => {
                let mut nested = Vec::new();
                collect_template_references(raw, &mut nested);
                for (nested_key, _) in nested {
                    if needed.insert(nested_key.clone()) {
                        queue.push_back(nested_key);
                    }
                }
            }
            EnvironmentValue::Secret { value: Some(_) } => return Ok(true),
            EnvironmentValue::Plain { value: None } | EnvironmentValue::Secret { value: None } => {}
        }
    }

    Ok(false)
}

/// Synchronously resolves a secret-redacted preview environment for `request_id` without
/// touching [`SecretVault`]. Any configured secret entry resolves to `"[SECRET]"`.
pub fn resolve_environment_preview_for_request(
    collection: &Collection,
    environment_id: Option<EnvironmentId>,
    request_id: RequestId,
) -> Result<ResolvedEnvironment, EnvironmentError> {
    resolve_environment_preview_for_request_with_selection(
        collection,
        EnvironmentSelection::from(environment_id),
        request_id,
    )
}

/// Synchronously resolves a secret-redacted preview environment for `request_id` using an explicit
/// [`EnvironmentSelection`] without touching [`SecretVault`].
pub fn resolve_environment_preview_for_request_with_selection(
    collection: &Collection,
    selection: EnvironmentSelection,
    request_id: RequestId,
) -> Result<ResolvedEnvironment, EnvironmentError> {
    let path = collection
        .folder_path_for_request(request_id)
        .ok_or(EnvironmentError::RequestNotFound(request_id))?;
    let layers: Vec<&[EnvironmentEntry]> = path
        .into_iter()
        .map(|folder| folder.environment_overrides())
        .collect();
    let effective_entries = collect_effective_entries(collection, selection, &layers)?;

    let mut values = BTreeMap::new();
    for (key, entry) in effective_entries {
        let resolved = match entry.value() {
            EnvironmentValue::Plain { value } => ResolvedValue::Plain(value.clone()),
            EnvironmentValue::Secret { value: Some(_) } => {
                ResolvedValue::Plain(Some("[SECRET]".to_owned()))
            }
            EnvironmentValue::Secret { value: None } => ResolvedValue::Plain(None),
        };
        values.insert(key.to_owned(), resolved);
    }
    Ok(ResolvedEnvironment { values })
}

fn collect_effective_entries<'a>(
    collection: &'a Collection,
    selection: EnvironmentSelection,
    folder_layers: &[&'a [EnvironmentEntry]],
) -> Result<BTreeMap<&'a str, &'a EnvironmentEntry>, EnvironmentError> {
    let selected_id = selection.resolve_id(collection);
    let named_entries: &[EnvironmentEntry] = match selected_id {
        Some(id) => collection
            .find_environment(id)
            .ok_or(EnvironmentError::EnvironmentNotFound(id))?
            .entries(),
        None => &[],
    };

    // 3-layer cascade: Collection base -> Selected named environment -> Folder overrides.
    let mut effective_entries: BTreeMap<&str, &EnvironmentEntry> = BTreeMap::new();
    for entry in collection.base_environment() {
        if entry.is_enabled() {
            effective_entries.insert(entry.key(), entry);
        }
    }
    for entry in named_entries {
        if entry.is_enabled() {
            effective_entries.insert(entry.key(), entry);
        }
    }
    for layer in folder_layers {
        for entry in *layer {
            if entry.is_enabled() {
                effective_entries.insert(entry.key(), entry);
            }
        }
    }
    Ok(effective_entries)
}

fn expand_transitive_plain_keys(
    initial_keys: &HashSet<String>,
    effective_entries: &BTreeMap<&str, &EnvironmentEntry>,
    runtime_overrides: Option<&RuntimeOverrides>,
) -> HashSet<String> {
    let mut needed = HashSet::new();
    let mut queue = VecDeque::new();
    for key in initial_keys {
        if needed.insert(key.clone()) {
            queue.push_back(key.clone());
        }
    }

    while let Some(key) = queue.pop_front() {
        if let Some(rt) = runtime_overrides
            && let Some(val) = rt.get(&key)
        {
            if let ResolvedValue::Plain(Some(raw)) = val {
                let mut nested = Vec::new();
                collect_template_references(raw, &mut nested);
                for (nested_key, _) in nested {
                    if needed.insert(nested_key.clone()) {
                        queue.push_back(nested_key);
                    }
                }
            }
            continue;
        }

        if let Some(entry) = effective_entries.get(key.as_str())
            && let EnvironmentValue::Plain { value: Some(raw) } = entry.value()
        {
            let mut nested = Vec::new();
            collect_template_references(raw, &mut nested);
            for (nested_key, _) in nested {
                if needed.insert(nested_key.clone()) {
                    queue.push_back(nested_key);
                }
            }
        }
    }

    needed
}

async fn resolve_with_overrides<V: SecretVault>(
    collection: &Collection,
    selection: EnvironmentSelection,
    folder_layers: &[&[EnvironmentEntry]],
    runtime_overrides: Option<&RuntimeOverrides>,
    vault: &V,
) -> Result<ResolvedEnvironment, EnvironmentError> {
    resolve_with_overrides_selective(
        collection,
        selection,
        folder_layers,
        runtime_overrides,
        None,
        vault,
    )
    .await
}

async fn resolve_with_overrides_selective<V: SecretVault>(
    collection: &Collection,
    selection: EnvironmentSelection,
    folder_layers: &[&[EnvironmentEntry]],
    runtime_overrides: Option<&RuntimeOverrides>,
    referenced_keys: Option<&HashSet<String>>,
    vault: &V,
) -> Result<ResolvedEnvironment, EnvironmentError> {
    let effective_entries = collect_effective_entries(collection, selection, folder_layers)?;
    let needed_keys = referenced_keys
        .map(|keys| expand_transitive_plain_keys(keys, &effective_entries, runtime_overrides));

    let mut values = BTreeMap::new();
    for (key, entry) in effective_entries {
        // Skip decrypting shadowed persisted secrets when the 4th ephemeral layer overrides `key`.
        if runtime_overrides.is_some_and(|rt| rt.contains_key(key)) {
            continue;
        }
        let resolved = match entry.value() {
            EnvironmentValue::Plain { value } => ResolvedValue::Plain(value.clone()),
            EnvironmentValue::Secret { value: Some(enc) } => {
                if needed_keys
                    .as_ref()
                    .is_some_and(|needed| !needed.contains(key))
                {
                    continue;
                }
                let decrypted = vault.decrypt(enc).await?;
                ResolvedValue::Secret(Some(decrypted))
            }
            EnvironmentValue::Secret { value: None } => ResolvedValue::Secret(None),
        };
        values.insert(key.to_owned(), resolved);
    }

    let mut resolved = ResolvedEnvironment { values };
    if let Some(rt) = runtime_overrides {
        resolved.apply_runtime_overrides(rt);
    }

    Ok(resolved)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn environment_selection_from_override_maps_all_states() {
        // Arrange
        let mut collection = Collection::new("Test").expect("collection");
        let env = Environment::new("Dev").expect("env");
        let dev_id = env.id();
        collection.add_environment(env);
        collection
            .set_default_environment(Some(dev_id))
            .expect("set default environment");
        let other_id = EnvironmentId::new();

        // Act
        let default_sel = EnvironmentSelection::from_override(None);
        let base_sel = EnvironmentSelection::from_override(Some(None));
        let named_sel = EnvironmentSelection::from_override(Some(Some(other_id)));

        // Assert
        assert_eq!(default_sel, EnvironmentSelection::Default);
        assert_eq!(base_sel, EnvironmentSelection::BaseOnly);
        assert_eq!(named_sel, EnvironmentSelection::Named(other_id));
        assert_eq!(default_sel.resolve_id(&collection), Some(dev_id));
        assert_eq!(base_sel.resolve_id(&collection), None);
        assert_eq!(named_sel.resolve_id(&collection), Some(other_id));
    }
}
