//! Workspace controller coordinating vault lifecycle, persistence, drafts, and execution prep.

mod crud;
mod drafts;
mod execution;
mod preview;
mod tree_ops;

pub use execution::PreparedTestRun;
pub use tree_ops::TreeMutationMode;

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use hopper_core::{
    ApiRequest, AssertionResult, Collection, CollectionId, CollectionStore, CookieJar, DomainError,
    EncryptedSecret, EnvironmentId, EnvironmentValue, ExecutionContext, Folder, FolderId,
    GlobalProxyConfig, OAuth2TokenCache, RequestId, RequestOptionsOverrides, ResolvedAuth,
    ResolvedEnvironment, SecretText, SecretVault, ServiceError, StoreError, TestRunReport,
    ValidationIssue, VaultError, VaultHeader, VaultHeaderStore, WorkspaceService,
};
use hopper_import::CurlShell;
use hopper_secrets::MasterKeyVault;
use hopper_storage::{LocalCollectionStore, LocalVaultHeaderStore};
use thiserror::Error;
use zeroize::Zeroizing;

use super::drafts::{
    AuthDraft, CollectionDraft, EnvValueDraft, FolderDraft, ProxyDraft, RequestDraft,
};
use super::filter::{FilteredCollection, filter_collections};
use super::preview::ExecutionOutcome;
use super::recovery::{
    SecretResetSummary, clear_collection_encrypted_secrets, count_collection_encrypted_secrets,
    extract_auth_encrypted,
};

const MAX_SEARCH_HISTORY: usize = 12;

/// Owned execution inputs collected on the UI thread (without reading multipart files from disk)
/// so final request materialization and file I/O run safely off the UI thread.
pub struct ExecutionInputs {
    pub request: ApiRequest,
    pub env: ResolvedEnvironment,
    pub auth: ResolvedAuth,
    pub options_chain: Vec<RequestOptionsOverrides>,
}

/// Cloneable handle around [`MasterKeyVault`] implementing [`SecretVault`] for [`WorkspaceService`].
#[derive(Debug, Clone, Default)]
pub struct SharedVault(Arc<MasterKeyVault>);

impl SharedVault {
    #[must_use]
    pub fn new() -> Self {
        Self(Arc::new(MasterKeyVault::new()))
    }
}

impl SecretVault for SharedVault {
    fn initialize(
        &self,
        master_key: &str,
    ) -> impl std::future::Future<Output = Result<VaultHeader, VaultError>> + Send {
        let vault = Arc::clone(&self.0);
        let key = Zeroizing::new(master_key.to_owned());
        async move { vault.initialize(&key).await }
    }

    fn unlock(
        &self,
        header: &VaultHeader,
        master_key: &str,
    ) -> impl std::future::Future<Output = Result<(), VaultError>> + Send {
        let vault = Arc::clone(&self.0);
        let header = header.clone();
        let key = Zeroizing::new(master_key.to_owned());
        async move { vault.unlock(&header, &key).await }
    }

    fn lock(&self) -> impl std::future::Future<Output = ()> + Send {
        let vault = Arc::clone(&self.0);
        async move { vault.lock().await }
    }

    fn is_unlocked(&self) -> impl std::future::Future<Output = bool> + Send {
        let vault = Arc::clone(&self.0);
        async move { vault.is_unlocked().await }
    }

    fn encrypt(
        &self,
        plaintext: &str,
    ) -> impl std::future::Future<Output = Result<EncryptedSecret, VaultError>> + Send {
        let vault = Arc::clone(&self.0);
        let plaintext = Zeroizing::new(plaintext.to_owned());
        async move { vault.encrypt(&plaintext).await }
    }

    fn decrypt(
        &self,
        secret: &EncryptedSecret,
    ) -> impl std::future::Future<Output = Result<SecretText, VaultError>> + Send {
        let vault = Arc::clone(&self.0);
        let secret = secret.clone();
        async move { vault.decrypt(&secret).await }
    }
}

/// Lifecycle state of the workspace master-key vault.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VaultStatus {
    /// No workspace folder is currently open.
    Closed,
    /// Workspace is open without `vault.json`; non-secret edits work, secrets require lazy init.
    NoVault,
    /// Workspace has a corrupted/unreadable `vault.json`; browsing is read-only until restored or reset.
    CorruptedVault,
    /// Workspace has `vault.json` and is currently locked; browsing is read-only.
    LockedReadOnly,
    /// Workspace vault is unlocked in memory; full read/write and secret operations are enabled.
    Unlocked,
}

impl VaultStatus {
    /// Returns `true` when non-secret mutations (creating/editing/saving items) are permitted.
    #[must_use]
    pub const fn is_writable(self) -> bool {
        matches!(self, Self::NoVault | Self::Unlocked)
    }

    /// Returns `true` when secret encryption and decryption operations are permitted.
    #[must_use]
    pub const fn secrets_unlocked(self) -> bool {
        matches!(self, Self::Unlocked)
    }
}

/// Errors surfaced by [`WorkspaceController`] actions to the UI layer.
#[derive(Debug, Error)]
pub enum UiError {
    #[error("open a workspace folder first")]
    WorkspaceNotOpen,

    #[error("workspace is locked (read-only); unlock the vault to make changes or view secrets")]
    WorkspaceLockedReadOnly,

    #[error("vault.json is corrupted ({0}); restore a backup or reset the vault to continue")]
    VaultCorrupted(String),

    #[error("workspace vault is not initialized yet; set a master key to store secrets")]
    VaultNotInitialized,

    #[error("{0}")]
    InvalidInput(String),

    #[error(transparent)]
    Domain(#[from] DomainError),

    #[error(transparent)]
    Store(#[from] StoreError),

    #[error(transparent)]
    Vault(#[from] VaultError),

    #[error(transparent)]
    Service(#[from] ServiceError),
}

/// Tree item currently focused or opened in an editor tab.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SelectedItem {
    Collection(CollectionId),
    Folder {
        collection_id: CollectionId,
        folder_id: FolderId,
    },
    Request {
        collection_id: CollectionId,
        request_id: RequestId,
    },
}

impl SelectedItem {
    #[must_use]
    pub const fn collection_id(self) -> CollectionId {
        match self {
            Self::Collection(id)
            | Self::Folder {
                collection_id: id, ..
            }
            | Self::Request {
                collection_id: id, ..
            } => id,
        }
    }
}

/// Target scope for environment variable edits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EnvScope {
    CollectionBase(CollectionId),
    NamedEnvironment {
        collection_id: CollectionId,
        environment_id: EnvironmentId,
    },
    FolderOverride {
        collection_id: CollectionId,
        folder_id: FolderId,
    },
}

/// Stable identifier for a secret field that can be unmasked in UI view state.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum SecretFieldKey {
    EnvVar { scope: EnvScope, key: String },
    CollectionAuth(CollectionId),
    CollectionProxyPassword(CollectionId),
    FolderAuth(CollectionId, FolderId),
    RequestAuth(CollectionId, RequestId),
}

/// Pre-generated multi-shell cURL export preview with pre-flight expansion warnings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CurlExportPreview {
    pub request_name: String,
    pub posix: String,
    pub powershell: String,
    pub cmd: String,
    pub warnings: Vec<String>,
}

impl CurlExportPreview {
    /// Returns the generated command string for `shell`.
    #[must_use]
    pub fn command_for(&self, shell: CurlShell) -> &str {
        match shell {
            CurlShell::Posix => &self.posix,
            CurlShell::PowerShell => &self.powershell,
            CurlShell::Cmd => &self.cmd,
        }
    }
}

/// Framework-agnostic workspace controller managing collections, vault state, drafts,
/// secret reveal masks, and request preparation.
pub struct WorkspaceController {
    workspace_dir: Option<PathBuf>,
    vault_status: VaultStatus,
    vault_error: Option<String>,
    vault: SharedVault,
    collections: Vec<Collection>,
    load_warnings: Vec<String>,
    active_environments: HashMap<CollectionId, Option<EnvironmentId>>,
    selected: Option<SelectedItem>,
    open_tabs: Vec<SelectedItem>,
    request_drafts: HashMap<RequestId, RequestDraft>,
    collection_drafts: HashMap<CollectionId, CollectionDraft>,
    folder_drafts: HashMap<FolderId, FolderDraft>,
    revealed_secrets: HashMap<SecretFieldKey, SecretText>,
    execution_ctx: ExecutionContext,
    search_query: String,
    search_history: Vec<String>,
    max_search_history: usize,
    last_validation: HashMap<RequestId, Vec<ValidationIssue>>,
    last_responses: HashMap<RequestId, ExecutionOutcome>,
    last_assertions: HashMap<RequestId, Vec<AssertionResult>>,
    last_test_report: Option<(String, TestRunReport)>,
}

impl Default for WorkspaceController {
    fn default() -> Self {
        Self::new()
    }
}

impl WorkspaceController {
    /// Creates an empty controller with no workspace folder open.
    #[must_use]
    pub fn new() -> Self {
        Self {
            workspace_dir: None,
            vault_status: VaultStatus::Closed,
            vault_error: None,
            vault: SharedVault::new(),
            collections: Vec::new(),
            load_warnings: Vec::new(),
            active_environments: HashMap::new(),
            selected: None,
            open_tabs: Vec::new(),
            request_drafts: HashMap::new(),
            collection_drafts: HashMap::new(),
            folder_drafts: HashMap::new(),
            revealed_secrets: HashMap::new(),
            execution_ctx: ExecutionContext::new(),
            search_query: String::new(),
            search_history: Vec::new(),
            max_search_history: MAX_SEARCH_HISTORY,
            last_validation: HashMap::new(),
            last_responses: HashMap::new(),
            last_assertions: HashMap::new(),
            last_test_report: None,
        }
    }

    #[must_use]
    pub fn workspace_dir(&self) -> Option<&Path> {
        self.workspace_dir.as_deref()
    }

    #[must_use]
    pub const fn vault_status(&self) -> VaultStatus {
        self.vault_status
    }

    /// Counts encrypted secrets stored across all loaded collections (env vars + auth).
    #[must_use]
    pub fn count_stored_secrets(&self) -> usize {
        self.collections
            .iter()
            .map(count_collection_encrypted_secrets)
            .sum()
    }

    /// Returns an actionable warning if `vault.json` is corrupted or missing while collections
    /// still contain encrypted secrets.
    #[must_use]
    pub fn vault_warning(&self) -> Option<String> {
        match self.vault_status {
            VaultStatus::CorruptedVault => {
                let detail = self
                    .vault_error
                    .as_deref()
                    .unwrap_or("invalid vault.json format");
                Some(format!(
                    "vault.json is corrupted ({detail}). Restore vault.json from backup, or reset the vault to clear unreadable secrets and start fresh."
                ))
            }
            VaultStatus::NoVault => {
                let orphaned = self.count_stored_secrets();
                if orphaned > 0 {
                    Some(format!(
                        "Found {orphaned} encrypted secret(s) in your collections, but vault.json is missing. Restore vault.json from backup (recreating a vault cannot decrypt old secrets), or reset unreadable secrets to start fresh."
                    ))
                } else {
                    None
                }
            }
            _ => None,
        }
    }

    #[must_use]
    pub fn collections(&self) -> &[Collection] {
        &self.collections
    }

    /// Returns non-fatal warnings for collection files skipped during workspace load/reload.
    #[must_use]
    pub fn load_warnings(&self) -> &[String] {
        &self.load_warnings
    }

    /// Dismisses currently surfaced collection load warnings.
    pub fn clear_load_warnings(&mut self) {
        self.load_warnings.clear();
    }

    #[must_use]
    pub fn find_collection(&self, id: CollectionId) -> Option<&Collection> {
        self.collections.iter().find(|c| c.id() == id)
    }

    #[must_use]
    pub const fn selected(&self) -> Option<SelectedItem> {
        self.selected
    }

    #[must_use]
    pub fn open_tabs(&self) -> &[SelectedItem] {
        &self.open_tabs
    }

    #[must_use]
    pub fn search_query(&self) -> &str {
        &self.search_query
    }

    pub fn set_search_query(&mut self, query: impl Into<String>) {
        self.search_query = query.into();
    }

    /// Commits the current non-empty search query into past-search history (deduplicated).
    pub fn record_search_history(&mut self) {
        let trimmed = self.search_query.trim().to_owned();
        if trimmed.is_empty() {
            return;
        }
        let max = self.max_search_history.clamp(1, 50);
        self.search_history.retain(|entry| entry != &trimmed);
        self.search_history.insert(0, trimmed);
        self.search_history.truncate(max);
    }

    pub fn clear_search(&mut self) {
        self.search_query.clear();
    }

    /// Loads persisted search history entries into memory and enforces `max_entries`.
    pub fn load_search_history(&mut self, history: Vec<String>, max_entries: usize) {
        self.max_search_history = max_entries.clamp(1, 50);
        self.search_history = history;
        self.search_history.truncate(self.max_search_history);
    }

    /// Updates the in-memory search history cap and trims older entries immediately.
    pub fn set_search_history_limit(&mut self, max_entries: usize) {
        self.max_search_history = max_entries.clamp(1, 50);
        self.search_history.truncate(self.max_search_history);
    }

    /// Clears all in-memory past search queries.
    pub fn clear_search_history(&mut self) {
        self.search_history.clear();
    }

    #[must_use]
    pub fn search_history(&self) -> &[String] {
        &self.search_history
    }

    #[must_use]
    pub fn filtered_tree(&self) -> Vec<FilteredCollection> {
        filter_collections(&self.collections, &self.search_query)
    }

    #[must_use]
    pub fn active_environment(&self, collection_id: CollectionId) -> Option<EnvironmentId> {
        self.active_environments
            .get(&collection_id)
            .copied()
            .flatten()
    }

    pub fn set_active_environment(
        &mut self,
        collection_id: CollectionId,
        environment_id: Option<EnvironmentId>,
    ) {
        self.active_environments
            .insert(collection_id, environment_id);
    }

    /// Applies saved per-collection active environment preferences from [`crate::config::AppConfig`].
    /// If a saved environment ID was deleted from the collection, falls back to the collection's
    /// `default_environment_id`.
    pub fn apply_saved_active_environments(
        &mut self,
        saved: &HashMap<CollectionId, Option<EnvironmentId>>,
    ) {
        for col in &self.collections {
            let effective = match saved.get(&col.id()) {
                Some(Some(env_id)) if col.find_environment(*env_id).is_some() => Some(*env_id),
                Some(None) => None,
                Some(Some(_)) | None => col.default_environment_id(),
            };
            self.active_environments.insert(col.id(), effective);
        }
    }

    #[must_use]
    pub fn last_validation(&self, request_id: RequestId) -> Option<&[ValidationIssue]> {
        self.last_validation.get(&request_id).map(Vec::as_slice)
    }

    #[must_use]
    pub fn last_response(&self, request_id: RequestId) -> Option<&ExecutionOutcome> {
        self.last_responses.get(&request_id)
    }

    pub fn set_execution_outcome(&mut self, request_id: RequestId, outcome: ExecutionOutcome) {
        if let ExecutionOutcome::ValidationFailed(issues) = &outcome {
            self.last_validation.insert(request_id, issues.clone());
        } else if matches!(outcome, ExecutionOutcome::Success { .. }) {
            self.last_validation.remove(&request_id);
        }
        self.last_responses.insert(request_id, outcome);
    }

    /// Returns the most recent inline assertion results recorded for `request_id`.
    #[must_use]
    pub fn last_assertions(&self, request_id: RequestId) -> &[AssertionResult] {
        self.last_assertions
            .get(&request_id)
            .map_or(&[], Vec::as_slice)
    }

    /// Records inline assertion results for `request_id`.
    pub fn set_assertion_results(&mut self, request_id: RequestId, results: Vec<AssertionResult>) {
        if results.is_empty() {
            self.last_assertions.remove(&request_id);
        } else {
            self.last_assertions.insert(request_id, results);
        }
    }

    /// Returns the most recent aggregate batch test run report and its target title, if any.
    #[must_use]
    pub fn last_test_report(&self) -> Option<(&str, &TestRunReport)> {
        self.last_test_report
            .as_ref()
            .map(|(title, report)| (title.as_str(), report))
    }

    /// Stores the latest aggregate batch test run report.
    pub fn set_last_test_report(&mut self, scope_title: String, report: TestRunReport) {
        self.last_test_report = Some((scope_title, report));
    }

    /// Clears the latest aggregate batch test run report.
    pub fn clear_last_test_report(&mut self) {
        self.last_test_report = None;
    }

    /// Returns `true` when `item` (or any descendant item below it) defines at least one runnable
    /// inline assertion, inline extraction, or top-level `when` entrypoint, respecting active
    /// unsaved drafts (dormant `define` helpers alone do not enable Run Tests).
    #[must_use]
    pub fn item_has_tests(&self, item: SelectedItem) -> bool {
        let col_id = item.collection_id();
        let has_open_drafts = self.collection_drafts.contains_key(&col_id)
            || self
                .folder_drafts
                .values()
                .any(|d| d.collection_id == col_id)
            || self
                .request_drafts
                .values()
                .any(|d| d.collection_id == col_id);
        let overlay;
        let col = if has_open_drafts {
            let Some(built) = self.collection_with_valid_dsl_drafts(col_id, None) else {
                return false;
            };
            overlay = built;
            &overlay
        } else {
            let Some(saved) = self.find_collection(col_id) else {
                return false;
            };
            saved
        };

        match item {
            SelectedItem::Collection(_) => {
                col.tests().has_runnable_tests()
                    || col
                        .requests()
                        .iter()
                        .any(|r| self.request_has_runnable_tests_in_overlay(r))
                    || col
                        .folders()
                        .iter()
                        .any(|f| self.folder_has_runnable_tests_in_overlay(f))
            }
            SelectedItem::Folder { folder_id, .. } => col
                .find_folder(folder_id)
                .is_some_and(|f| self.folder_has_runnable_tests_in_overlay(f)),
            SelectedItem::Request { request_id, .. } => col
                .find_request(request_id)
                .is_some_and(|r| self.request_has_runnable_tests_in_overlay(r)),
        }
    }

    fn request_has_runnable_tests_in_overlay(&self, req: &ApiRequest) -> bool {
        if let Some(draft) = self.request_drafts.get(&req.id())
            && (!draft.assertions.is_empty() || !draft.preserved_extractions().is_empty())
        {
            return true;
        }
        req.tests().has_runnable_tests()
    }

    fn folder_has_runnable_tests_in_overlay(&self, folder: &Folder) -> bool {
        folder.tests().has_runnable_tests()
            || folder
                .requests()
                .iter()
                .any(|r| self.request_has_runnable_tests_in_overlay(r))
            || folder
                .folders()
                .iter()
                .any(|f| self.folder_has_runnable_tests_in_overlay(f))
    }

    /// Selects an item, opens a tab for it if not already open, and initializes its draft buffer.
    pub fn select_item(&mut self, item: SelectedItem) {
        self.selected = Some(item);
        if !self.open_tabs.contains(&item) {
            self.open_tabs.push(item);
        }
        self.ensure_draft_for(item);
    }

    /// Closes an open editor tab, removing its cached draft if it has no unsaved edits.
    pub fn close_tab(&mut self, item: SelectedItem) {
        if !self.is_item_dirty(item) {
            self.remove_draft_for(item);
        }
        self.remove_tab_entry(item);
    }

    /// Discards any unsaved draft for `item` and closes its editor tab so no orphaned dirty
    /// state remains in memory.
    pub fn close_tab_discarding(&mut self, item: SelectedItem) {
        self.remove_draft_for(item);
        self.remove_tab_entry(item);
    }

    fn remove_draft_for(&mut self, item: SelectedItem) {
        match item {
            SelectedItem::Collection(id) => {
                self.collection_drafts.remove(&id);
            }
            SelectedItem::Folder { folder_id, .. } => {
                self.folder_drafts.remove(&folder_id);
            }
            SelectedItem::Request { request_id, .. } => {
                self.request_drafts.remove(&request_id);
            }
        }
    }

    fn remove_tab_entry(&mut self, item: SelectedItem) {
        if let Some(pos) = self.open_tabs.iter().position(|t| *t == item) {
            self.open_tabs.remove(pos);
            if self.selected == Some(item) {
                self.selected = self
                    .open_tabs
                    .get(pos.saturating_sub(1))
                    .copied()
                    .or_else(|| self.open_tabs.first().copied());
            }
        }
    }

    /// Returns the decrypted plaintext of a secret field ONLY if the user explicitly unmasked it.
    #[must_use]
    pub fn revealed_secret(&self, key: &SecretFieldKey) -> Option<&str> {
        self.revealed_secrets.get(key).map(SecretText::expose)
    }

    /// Returns a zeroizing [`SecretText`] clone of a revealed secret field if currently unmasked.
    #[must_use]
    pub fn revealed_secret_text(&self, key: &SecretFieldKey) -> Option<SecretText> {
        self.revealed_secrets.get(key).cloned()
    }

    /// Iterates over currently revealed secret keys and their zeroizing transient values.
    pub fn revealed_secrets_iter(&self) -> impl Iterator<Item = (&SecretFieldKey, &SecretText)> {
        self.revealed_secrets.iter()
    }

    /// Returns the number of currently unmasked secrets held in transient UI view state.
    #[must_use]
    pub fn revealed_secret_count(&self) -> usize {
        self.revealed_secrets.len()
    }

    /// Masks a previously revealed secret and zeroizes its transient [`SecretText`] buffer.
    pub fn hide_secret(&mut self, key: &SecretFieldKey) {
        self.revealed_secrets.remove(key);
    }

    /// Clears all revealed secret buffers from UI memory.
    pub fn clear_revealed_secrets(&mut self) {
        self.revealed_secrets.clear();
    }

    /// Returns an [`ExecutionContext`] sharing this controller's cookie jar and OAuth2 token
    /// cache, paired with `global_proxy`.
    #[must_use]
    pub fn execution_context(&self, global_proxy: GlobalProxyConfig) -> ExecutionContext {
        ExecutionContext {
            cookie_jar: self.execution_ctx.cookie_jar.clone(),
            oauth2_cache: self.execution_ctx.oauth2_cache.clone(),
            global_proxy,
        }
    }

    /// Returns a clone of the in-memory zeroizing OAuth2 token cache for background HTTP tasks.
    #[must_use]
    pub fn oauth2_cache(&self) -> OAuth2TokenCache {
        self.execution_ctx.oauth2_cache.clone()
    }

    /// Clears all cached OAuth2 access tokens from memory.
    pub fn clear_oauth2_tokens(&self) {
        self.execution_ctx.oauth2_cache.clear_all();
    }

    /// Returns a clone of the in-memory zeroizing per-collection [`CookieJar`].
    #[must_use]
    pub fn cookie_jar(&self) -> CookieJar {
        self.execution_ctx.cookie_jar.clone()
    }

    /// Returns whether the in-memory Cookie Jar is enabled for `collection_id` (respecting unsaved drafts).
    #[must_use]
    pub fn is_cookie_jar_enabled(&self, collection_id: CollectionId) -> bool {
        if let Some(draft) = self.collection_drafts.get(&collection_id) {
            return draft.cookie_jar_enabled;
        }
        self.find_collection(collection_id)
            .is_some_and(Collection::cookie_jar_enabled)
    }

    /// Returns whether `collection_id` currently inherits the app-level default proxy (respecting
    /// unsaved collection drafts).
    #[must_use]
    pub fn collection_inherits_default_proxy(&self, collection_id: CollectionId) -> bool {
        if let Some(draft) = self.collection_drafts.get(&collection_id) {
            return matches!(draft.proxy, ProxyDraft::Inherit);
        }
        self.find_collection(collection_id)
            .is_none_or(|c| matches!(c.proxy(), hopper_core::ProxyConfig::Inherit))
    }

    /// Returns the number of live cookies currently stored in memory for `collection_id`.
    #[must_use]
    pub fn collection_cookie_count(&self, collection_id: CollectionId) -> usize {
        self.execution_ctx
            .cookie_jar
            .count_for_collection(collection_id)
    }

    /// Clears all in-memory cookies for `collection_id`.
    pub fn clear_collection_cookies(&self, collection_id: CollectionId) {
        self.execution_ctx
            .cookie_jar
            .clear_collection(collection_id);
    }

    /// Opens a workspace folder, locking/clearing any previously active workspace and vault.
    pub async fn open_workspace(&mut self, dir: PathBuf) -> Result<VaultStatus, UiError> {
        // Always drop previous key material and transient revealed secrets first.
        self.vault.lock().await;
        self.revealed_secrets.clear();
        self.execution_ctx.clear_session_secrets();
        self.request_drafts.clear();
        self.collection_drafts.clear();
        self.folder_drafts.clear();
        self.open_tabs.clear();
        self.selected = None;
        self.last_validation.clear();
        self.last_responses.clear();
        self.last_assertions.clear();
        self.last_test_report = None;
        self.active_environments.clear();
        self.vault_error = None;
        self.load_warnings.clear();

        let vault_store = LocalVaultHeaderStore::new(&dir);
        let (status, vault_err) = match vault_store.load_header().await {
            Ok(Some(_)) => (VaultStatus::LockedReadOnly, None),
            Ok(None) => (VaultStatus::NoVault, None),
            Err(err) => (VaultStatus::CorruptedVault, Some(err.to_string())),
        };

        let collection_store = LocalCollectionStore::new(&dir);
        let (mut collections, load_errors) = collection_store.list_resilient().await?;
        collections.sort_by_key(|a| (a.name().to_lowercase(), a.id()));
        self.load_warnings = load_errors
            .into_iter()
            .map(|e| {
                let file_name = e
                    .path
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("<unknown>");
                format!("Skipped unreadable collection '{file_name}': {}", e.error)
            })
            .collect();
        append_collision_warnings(&collections, &mut self.load_warnings);

        for col in &collections {
            self.active_environments
                .insert(col.id(), col.default_environment_id());
        }

        self.workspace_dir = Some(dir);
        self.collections = collections;
        self.vault_status = status;
        self.vault_error = vault_err;

        if let Some(first_col) = self.collections.first() {
            let first_item = first_col
                .requests()
                .first()
                .map(|r| SelectedItem::Request {
                    collection_id: first_col.id(),
                    request_id: r.id(),
                })
                .unwrap_or(SelectedItem::Collection(first_col.id()));
            self.select_item(first_item);
        }

        Ok(status)
    }

    /// Returns a clone of the shared vault handle for background KDF tasks (unlock/init).
    #[must_use]
    pub fn vault_handle(&self) -> SharedVault {
        self.vault.clone()
    }

    /// Loads `vault.json` for an upcoming background unlock task.
    pub async fn load_vault_header(&self) -> Result<VaultHeader, UiError> {
        let dir = self.workspace_dir_checked()?;
        let vault_store = LocalVaultHeaderStore::new(&dir);
        vault_store
            .load_header()
            .await?
            .ok_or(UiError::VaultNotInitialized)
    }

    /// Verifies that no `vault.json` exists yet and no orphaned encrypted secrets remain,
    /// then returns the workspace directory for background vault initialization.
    pub async fn prepare_vault_init_dir(&self) -> Result<PathBuf, UiError> {
        let dir = self.workspace_dir_checked()?;
        let vault_store = LocalVaultHeaderStore::new(&dir);
        if vault_store.load_header().await?.is_some() {
            return Err(UiError::InvalidInput(
                "vault.json already exists in this workspace; unlock it instead".to_owned(),
            ));
        }
        let orphaned = self.count_stored_secrets();
        if orphaned > 0 {
            return Err(UiError::InvalidInput(format!(
                "Workspace contains {orphaned} unreadable encrypted secret(s) from a missing vault; reset unreadable secrets before initializing a new vault."
            )));
        }
        Ok(dir)
    }

    /// Transitions controller state after a background vault unlock or initialization succeeds.
    pub fn mark_vault_unlocked(&mut self) {
        self.vault_status = VaultStatus::Unlocked;
    }

    /// Transitions controller state after a failed unlock attempt.
    pub fn mark_vault_locked(&mut self) {
        if self.workspace_dir.is_some() {
            self.vault_status = VaultStatus::LockedReadOnly;
        }
    }

    /// Initializes a brand-new workspace vault with `master_key`, writes `vault.json`, and unlocks.
    pub async fn initialize_vault(&mut self, master_key: &str) -> Result<(), UiError> {
        let dir = self.prepare_vault_init_dir().await?;
        let vault_store = LocalVaultHeaderStore::new(&dir);
        let header = self.vault.initialize(master_key).await?;
        vault_store.save_header(&header).await?;
        self.vault_status = VaultStatus::Unlocked;
        Ok(())
    }

    /// Unlocks an existing workspace vault using the runtime `master_key`.
    pub async fn unlock_vault(&mut self, master_key: &str) -> Result<(), UiError> {
        let header = self.load_vault_header().await?;

        match self.vault.unlock(&header, master_key).await {
            Ok(()) => {
                self.vault_status = VaultStatus::Unlocked;
                Ok(())
            }
            Err(err) => {
                self.vault_status = VaultStatus::LockedReadOnly;
                Err(UiError::Vault(err))
            }
        }
    }

    /// Non-destructively recovers a workspace whose `vault.json` is missing, corrupted, or whose
    /// master key was lost: deletes `vault.json`, clears unreadable encrypted secret values to
    /// unset/empty while preserving all collections, folders, requests, and variable key names,
    /// and transitions the workspace to `VaultStatus::NoVault`.
    pub async fn reset_vault_and_clear_secrets(&mut self) -> Result<SecretResetSummary, UiError> {
        let dir = self.workspace_dir_checked()?;
        self.vault.lock().await;
        self.revealed_secrets.clear();
        self.execution_ctx.clear_session_secrets();
        self.last_responses.clear();
        self.last_assertions.clear();
        self.last_test_report = None;
        self.clear_unsaved_draft_secrets();

        let vault_store = LocalVaultHeaderStore::new(&dir);
        vault_store.delete_header().await?;

        let store = self.collection_store()?;
        let collection_ids: Vec<CollectionId> =
            self.collections.iter().map(Collection::id).collect();
        let mut summary = SecretResetSummary::default();

        for col_id in collection_ids {
            let mut collection = store.load(col_id).await?;
            let (env_cleared, auth_cleared) = clear_collection_encrypted_secrets(&mut collection);
            if env_cleared > 0 || auth_cleared > 0 {
                collection.bump_revision();
                store.save(&collection).await?;
                summary.collections_updated += 1;
                summary.env_secrets_cleared += env_cleared;
                summary.auth_secrets_cleared += auth_cleared;
            }
        }

        self.vault_error = None;
        self.vault_status = VaultStatus::NoVault;
        self.reload_collections().await?;

        // Refresh open drafts from the cleaned persisted state.
        let open_cols: Vec<CollectionId> = self.collection_drafts.keys().copied().collect();
        for col_id in open_cols {
            self.discard_collection_draft(col_id);
        }
        let open_folders: Vec<(CollectionId, FolderId)> = self
            .folder_drafts
            .iter()
            .map(|(fid, d)| (d.collection_id, *fid))
            .collect();
        for (col_id, folder_id) in open_folders {
            self.discard_folder_draft(col_id, folder_id);
        }
        let open_reqs: Vec<(CollectionId, RequestId)> = self
            .request_drafts
            .iter()
            .map(|(rid, d)| (d.collection_id, *rid))
            .collect();
        for (col_id, req_id) in open_reqs {
            self.discard_request_draft(col_id, req_id);
        }

        Ok(summary)
    }

    /// Locks the active vault, clears derived key material, clears revealed secrets and cached
    /// responses, and restores any unsaved plaintext secrets in open drafts back to their
    /// persisted encrypted slots.
    pub async fn lock_vault(&mut self) {
        self.vault.lock().await;
        self.revealed_secrets.clear();
        self.execution_ctx.clear_session_secrets();
        self.last_responses.clear();
        self.last_assertions.clear();
        self.last_test_report = None;
        self.clear_unsaved_draft_secrets();
        if self.vault_status == VaultStatus::Unlocked {
            self.vault_status = VaultStatus::LockedReadOnly;
        }
    }

    fn clear_unsaved_draft_secrets(&mut self) {
        let persisted: Vec<Collection> = self.collections.clone();

        for (req_id, draft) in &mut self.request_drafts {
            if draft.auth.requires_encryption() {
                draft.auth = persisted
                    .iter()
                    .find(|c| c.id() == draft.collection_id)
                    .and_then(|c| c.find_request(*req_id))
                    .map(|r| AuthDraft::from_auth_config(r.auth()))
                    .unwrap_or(AuthDraft::Inherit);
            }
        }
        for (col_id, draft) in &mut self.collection_drafts {
            let saved_col = persisted.iter().find(|c| c.id() == *col_id);
            if draft.auth.requires_encryption() {
                draft.auth = saved_col
                    .map(|c| AuthDraft::from_auth_config(c.auth()))
                    .unwrap_or(AuthDraft::None);
            }
            if draft.proxy.requires_encryption() {
                draft.proxy = saved_col
                    .map(|c| ProxyDraft::from_proxy_config(c.proxy()))
                    .unwrap_or(ProxyDraft::Inherit);
            }
            for entry in &mut draft.base_environment {
                if entry.value.requires_encryption() {
                    let lookup = entry.lookup_key();
                    entry.value = saved_col
                        .and_then(|c| {
                            c.base_environment()
                                .iter()
                                .find(|e| e.key() == lookup)
                                .map(|e| EnvValueDraft::from_env_value(e.value()))
                        })
                        .unwrap_or(EnvValueDraft::ExistingSecret(None));
                }
            }
            for env in &mut draft.environments {
                let saved_env = saved_col.and_then(|c| c.find_environment(env.id));
                for entry in &mut env.entries {
                    if entry.value.requires_encryption() {
                        let lookup = entry.lookup_key();
                        entry.value = saved_env
                            .and_then(|se| {
                                se.entries()
                                    .iter()
                                    .find(|e| e.key() == lookup)
                                    .map(|e| EnvValueDraft::from_env_value(e.value()))
                            })
                            .unwrap_or(EnvValueDraft::ExistingSecret(None));
                    }
                }
            }
        }
        for (folder_id, draft) in &mut self.folder_drafts {
            let saved_folder = persisted
                .iter()
                .find(|c| c.id() == draft.collection_id)
                .and_then(|c| c.find_folder(*folder_id));
            if draft.auth.requires_encryption() {
                draft.auth = saved_folder
                    .map(|f| AuthDraft::from_auth_config(f.auth()))
                    .unwrap_or(AuthDraft::Inherit);
            }
            for entry in &mut draft.environment_overrides {
                if entry.value.requires_encryption() {
                    let lookup = entry.lookup_key();
                    entry.value = saved_folder
                        .and_then(|f| {
                            f.environment_overrides()
                                .iter()
                                .find(|e| e.key() == lookup)
                                .map(|e| EnvValueDraft::from_env_value(e.value()))
                        })
                        .unwrap_or(EnvValueDraft::ExistingSecret(None));
                }
            }
        }
    }

    /// Decrypts and temporarily caches a secret field in transient UI state for unmasking.
    pub async fn reveal_secret(&mut self, key: SecretFieldKey) -> Result<(), UiError> {
        self.ensure_secret_access()?;
        let encrypted = self
            .locate_encrypted_secret(&key)
            .ok_or_else(|| UiError::InvalidInput("secret field has no encrypted value".to_owned()))?
            .clone();
        let plaintext = self.vault.decrypt(&encrypted).await?;
        self.revealed_secrets.insert(key, plaintext);
        Ok(())
    }

    fn locate_encrypted_secret(&self, key: &SecretFieldKey) -> Option<&EncryptedSecret> {
        match key {
            SecretFieldKey::EnvVar { scope, key: var } => {
                let entry = match *scope {
                    EnvScope::CollectionBase(col_id) => self
                        .find_collection(col_id)?
                        .base_environment()
                        .iter()
                        .find(|e| e.key() == var)?,
                    EnvScope::NamedEnvironment {
                        collection_id,
                        environment_id,
                    } => self
                        .find_collection(collection_id)?
                        .find_environment(environment_id)?
                        .get_entry(var)?,
                    EnvScope::FolderOverride {
                        collection_id,
                        folder_id,
                    } => self
                        .find_collection(collection_id)?
                        .find_folder(folder_id)?
                        .environment_overrides()
                        .iter()
                        .find(|e| e.key() == var)?,
                };
                match entry.value() {
                    EnvironmentValue::Secret { value } => value.as_ref(),
                    EnvironmentValue::Plain { .. } => None,
                }
            }
            SecretFieldKey::CollectionAuth(col_id) => {
                extract_auth_encrypted(self.find_collection(*col_id)?.auth())
            }
            SecretFieldKey::CollectionProxyPassword(col_id) => {
                self.find_collection(*col_id)?.proxy().encrypted_secret()
            }
            SecretFieldKey::FolderAuth(col_id, folder_id) => extract_auth_encrypted(
                self.find_collection(*col_id)?
                    .find_folder(*folder_id)?
                    .auth(),
            ),
            SecretFieldKey::RequestAuth(col_id, req_id) => {
                extract_auth_encrypted(self.find_collection(*col_id)?.find_request(*req_id)?.auth())
            }
        }
    }

    fn workspace_dir_checked(&self) -> Result<PathBuf, UiError> {
        self.workspace_dir.clone().ok_or(UiError::WorkspaceNotOpen)
    }

    fn collection_store(&self) -> Result<LocalCollectionStore, UiError> {
        Ok(LocalCollectionStore::new(self.workspace_dir_checked()?))
    }

    fn workspace_service(
        &self,
    ) -> Result<WorkspaceService<LocalCollectionStore, SharedVault>, UiError> {
        Ok(WorkspaceService::new(
            self.collection_store()?,
            self.vault.clone(),
        ))
    }

    fn ensure_writable(&self) -> Result<(), UiError> {
        match self.vault_status {
            VaultStatus::Closed => Err(UiError::WorkspaceNotOpen),
            VaultStatus::LockedReadOnly => Err(UiError::WorkspaceLockedReadOnly),
            VaultStatus::CorruptedVault => Err(UiError::VaultCorrupted(
                self.vault_error
                    .clone()
                    .unwrap_or_else(|| "invalid vault.json".to_owned()),
            )),
            VaultStatus::NoVault | VaultStatus::Unlocked => Ok(()),
        }
    }

    fn ensure_secret_access(&self) -> Result<(), UiError> {
        match self.vault_status {
            VaultStatus::Closed => Err(UiError::WorkspaceNotOpen),
            VaultStatus::NoVault => Err(UiError::VaultNotInitialized),
            VaultStatus::LockedReadOnly => Err(UiError::WorkspaceLockedReadOnly),
            VaultStatus::CorruptedVault => Err(UiError::VaultCorrupted(
                self.vault_error
                    .clone()
                    .unwrap_or_else(|| "invalid vault.json".to_owned()),
            )),
            VaultStatus::Unlocked => Ok(()),
        }
    }

    pub(super) fn upsert_in_memory_collection(&mut self, updated: Collection) {
        if let Some(slot) = self.collections.iter_mut().find(|c| c.id() == updated.id()) {
            *slot = updated;
        } else {
            self.collections.push(updated);
        }
        self.collections
            .sort_by_key(|a| (a.name().to_lowercase(), a.id()));
    }

    async fn reload_collections(&mut self) -> Result<(), UiError> {
        let store = self.collection_store()?;
        let (mut collections, load_errors) = store.list_resilient().await?;
        collections.sort_by_key(|a| (a.name().to_lowercase(), a.id()));
        self.collections = collections;
        self.load_warnings = load_errors
            .into_iter()
            .map(|e| {
                let file_name = e
                    .path
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("<unknown>");
                format!("Skipped unreadable collection '{file_name}': {}", e.error)
            })
            .collect();
        append_collision_warnings(&self.collections, &mut self.load_warnings);
        Ok(())
    }

    pub(super) fn prune_closed_items(&mut self) {
        let valid_items: HashSet<SelectedItem> = self
            .open_tabs
            .iter()
            .copied()
            .filter(|item| self.item_exists(*item))
            .collect();
        self.open_tabs.retain(|item| valid_items.contains(item));
        if let Some(selected) = self.selected
            && !self.item_exists(selected)
        {
            self.selected = self.open_tabs.first().copied();
        }

        // Remove orphaned drafts, validation issues, response caches, and revealed secrets for
        // deleted subtrees using `(CollectionId, Id)` keys so deleting a duplicate in one
        // collection never clobbers or strands drafts belonging to another collection (ADR-0007 §5).
        let live_collections: HashSet<CollectionId> =
            self.collections.iter().map(Collection::id).collect();
        let mut live_envs = HashSet::new();
        let mut live_folders: HashSet<(CollectionId, FolderId)> = HashSet::new();
        let mut live_requests: HashSet<(CollectionId, RequestId)> = HashSet::new();
        let mut live_req_ids: HashSet<RequestId> = HashSet::new();
        for col in &self.collections {
            for env in col.environments() {
                live_envs.insert((col.id(), env.id()));
            }
            collect_scoped_live_ids(
                col.id(),
                col.folders(),
                col.requests(),
                &mut live_folders,
                &mut live_requests,
                &mut live_req_ids,
            );
        }
        self.collection_drafts
            .retain(|id, _| live_collections.contains(id));
        self.folder_drafts
            .retain(|id, d| live_folders.contains(&(d.collection_id, *id)));
        self.request_drafts
            .retain(|id, d| live_requests.contains(&(d.collection_id, *id)));
        self.last_validation
            .retain(|id, _| live_req_ids.contains(id));
        self.last_responses
            .retain(|id, _| live_req_ids.contains(id));
        self.last_assertions
            .retain(|id, _| live_req_ids.contains(id));
        self.revealed_secrets.retain(|key, _| match key {
            SecretFieldKey::CollectionAuth(cid) | SecretFieldKey::CollectionProxyPassword(cid) => {
                live_collections.contains(cid)
            }
            SecretFieldKey::FolderAuth(cid, fid) => live_folders.contains(&(*cid, *fid)),
            SecretFieldKey::RequestAuth(cid, rid) => live_requests.contains(&(*cid, *rid)),
            SecretFieldKey::EnvVar { scope, .. } => match scope {
                EnvScope::CollectionBase(cid) => live_collections.contains(cid),
                EnvScope::NamedEnvironment {
                    collection_id,
                    environment_id,
                } => live_envs.contains(&(*collection_id, *environment_id)),
                EnvScope::FolderOverride {
                    collection_id,
                    folder_id,
                } => live_folders.contains(&(*collection_id, *folder_id)),
            },
        });
    }

    fn item_exists(&self, item: SelectedItem) -> bool {
        match item {
            SelectedItem::Collection(id) => self.find_collection(id).is_some(),
            SelectedItem::Folder {
                collection_id,
                folder_id,
            } => self
                .find_collection(collection_id)
                .and_then(|c| c.find_folder(folder_id))
                .is_some(),
            SelectedItem::Request {
                collection_id,
                request_id,
            } => self
                .find_collection(collection_id)
                .and_then(|c| c.find_request(request_id))
                .is_some(),
        }
    }
}

fn append_collision_warnings(collections: &[Collection], warnings: &mut Vec<String>) {
    for collision in hopper_core::find_cross_collection_id_collisions(collections) {
        let names: Vec<&str> = collision
            .collections
            .iter()
            .map(|(_, name)| name.as_str())
            .collect();
        warnings.push(format!(
            "Duplicate {:?} ID {} detected across collections: {} (delete or re-import one copy to resolve).",
            collision.kind,
            collision.id,
            names.join(", ")
        ));
    }
}

fn collect_scoped_live_ids(
    col_id: CollectionId,
    folders: &[Folder],
    requests: &[ApiRequest],
    live_folders: &mut HashSet<(CollectionId, FolderId)>,
    live_requests: &mut HashSet<(CollectionId, RequestId)>,
    live_req_ids: &mut HashSet<RequestId>,
) {
    for req in requests {
        live_requests.insert((col_id, req.id()));
        live_req_ids.insert(req.id());
    }
    for folder in folders {
        live_folders.insert((col_id, folder.id()));
        collect_scoped_live_ids(
            col_id,
            folder.folders(),
            folder.requests(),
            live_folders,
            live_requests,
            live_req_ids,
        );
    }
}
