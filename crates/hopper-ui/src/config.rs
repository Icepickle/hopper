//! Non-secret application configuration persisted in the user's OS config directory.
//!
//! Never stores master keys, vault headers, or secret credentials.

use std::collections::HashMap;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use hopper_core::{CollectionId, EnvironmentId, ResolvedProxy};
use serde::{Deserialize, Serialize};
use tempfile::NamedTempFile;

/// Non-secret app-level default outbound proxy mode stored in [`AppConfig`].
///
/// Authenticated proxies belong on individual collections so passwords remain encrypted in `SecretVault`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AppProxyMode {
    /// Connect directly by default (unless a collection configures a manual proxy).
    #[default]
    Direct,
    /// Honor standard `HTTPS_PROXY` / `HTTP_PROXY` / `ALL_PROXY` / `NO_PROXY` environment variables.
    SystemEnv,
    /// Use a non-secret manual HTTP or SOCKS5 proxy URL configured in Settings.
    Manual,
}

/// Current schema version for non-secret [`AppConfig`] documents.
pub const APP_CONFIG_SCHEMA_VERSION: u32 = 1;

/// Default maximum number of recent workspaces remembered.
pub const DEFAULT_MAX_RECENT_WORKSPACES: usize = 8;

/// Default maximum number of recent search terms remembered.
pub const DEFAULT_MAX_SEARCH_HISTORY: usize = 12;

/// Default inline response body preview limit in KiB (256 KiB).
pub const DEFAULT_INLINE_PREVIEW_LIMIT_KIB: usize = 256;

/// Default exported trace body limit in KiB (64 KiB).
pub const DEFAULT_TRACE_BODY_LIMIT_KIB: usize = 64;

/// Non-secret user preferences and recent workspace paths.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppConfig {
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    #[serde(default)]
    pub recent_workspaces: Vec<PathBuf>,
    #[serde(default = "default_dark_mode")]
    pub dark_mode: bool,
    /// Per-collection last active named environment (`None` = explicit `Base Only`).
    #[serde(default)]
    pub last_active_environments: HashMap<CollectionId, Option<EnvironmentId>>,
    /// Opt-in: automatically reopen the most recently used workspace folder on startup.
    #[serde(default)]
    pub reopen_last_workspace: bool,
    /// Whether to record opened folders in `recent_workspaces`.
    #[serde(default = "default_remember_recent_workspaces")]
    pub remember_recent_workspaces: bool,
    /// Maximum recent workspaces retained (clamped to `1..=50`).
    #[serde(default = "default_max_recent_workspaces")]
    pub max_recent_workspaces: usize,
    /// Opt-in: persist recent tree search queries across restarts.
    #[serde(default)]
    pub persist_search_history: bool,
    /// Maximum recent search queries retained (clamped to `1..=50`).
    #[serde(default = "default_max_search_history")]
    pub max_search_history: usize,
    /// Persisted recent search queries (empty unless `persist_search_history` is enabled).
    #[serde(default)]
    pub saved_search_history: Vec<String>,
    /// Maximum response body size rendered inline in KiB (clamped to `16..=4096`).
    #[serde(default = "default_inline_preview_limit_kib")]
    pub inline_preview_limit_kib: usize,
    /// Maximum response body size embedded in exported Markdown/JSON traces in KiB (clamped to `4..=1024`).
    #[serde(default = "default_trace_body_limit_kib")]
    pub trace_body_limit_kib: usize,
    /// Global default outbound proxy mode (`direct`, `system_env`, or non-secret `manual`).
    #[serde(default)]
    pub default_proxy_mode: AppProxyMode,
    /// Global default proxy URL when `default_proxy_mode == AppProxyMode::Manual`.
    #[serde(default)]
    pub default_proxy_url: String,
    /// Comma-separated bypass hosts when `default_proxy_mode == AppProxyMode::Manual`.
    #[serde(default)]
    pub default_no_proxy: String,
}

const fn default_schema_version() -> u32 {
    APP_CONFIG_SCHEMA_VERSION
}

const fn default_dark_mode() -> bool {
    true
}

const fn default_remember_recent_workspaces() -> bool {
    true
}

const fn default_max_recent_workspaces() -> usize {
    DEFAULT_MAX_RECENT_WORKSPACES
}

const fn default_max_search_history() -> usize {
    DEFAULT_MAX_SEARCH_HISTORY
}

const fn default_inline_preview_limit_kib() -> usize {
    DEFAULT_INLINE_PREVIEW_LIMIT_KIB
}

const fn default_trace_body_limit_kib() -> usize {
    DEFAULT_TRACE_BODY_LIMIT_KIB
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            schema_version: APP_CONFIG_SCHEMA_VERSION,
            recent_workspaces: Vec::new(),
            dark_mode: true,
            last_active_environments: HashMap::new(),
            reopen_last_workspace: false,
            remember_recent_workspaces: true,
            max_recent_workspaces: DEFAULT_MAX_RECENT_WORKSPACES,
            persist_search_history: false,
            max_search_history: DEFAULT_MAX_SEARCH_HISTORY,
            saved_search_history: Vec::new(),
            inline_preview_limit_kib: DEFAULT_INLINE_PREVIEW_LIMIT_KIB,
            trace_body_limit_kib: DEFAULT_TRACE_BODY_LIMIT_KIB,
            default_proxy_mode: AppProxyMode::Direct,
            default_proxy_url: String::new(),
            default_no_proxy: String::new(),
        }
    }
}

impl AppConfig {
    /// Clamps configurable numeric limits into safe ranges and trims stored histories
    /// according to privacy preferences.
    pub fn normalize_and_trim(&mut self) {
        self.max_recent_workspaces = self.max_recent_workspaces.clamp(1, 50);
        self.max_search_history = self.max_search_history.clamp(1, 50);
        self.inline_preview_limit_kib = self.inline_preview_limit_kib.clamp(16, 4096);
        self.trace_body_limit_kib = self.trace_body_limit_kib.clamp(4, 1024);

        if self.remember_recent_workspaces {
            self.recent_workspaces.truncate(self.max_recent_workspaces);
        } else {
            self.recent_workspaces.clear();
        }

        if self.persist_search_history {
            self.saved_search_history.truncate(self.max_search_history);
        } else {
            self.saved_search_history.clear();
        }
    }

    /// Records `dir` at the front of `recent_workspaces`, deduplicating and capping length
    /// (no-op if `remember_recent_workspaces` is disabled).
    pub fn record_recent_workspace(&mut self, dir: PathBuf) {
        if !self.remember_recent_workspaces {
            return;
        }
        let max = self.max_recent_workspaces.clamp(1, 50);
        self.recent_workspaces.retain(|existing| existing != &dir);
        self.recent_workspaces.insert(0, dir);
        self.recent_workspaces.truncate(max);
    }

    /// Removes a workspace path from the recent list (e.g., if it no longer exists).
    pub fn remove_recent_workspace(&mut self, dir: &Path) {
        self.recent_workspaces.retain(|existing| existing != dir);
    }

    /// Clears all remembered recent workspace paths.
    pub fn clear_recent_workspaces(&mut self) {
        self.recent_workspaces.clear();
    }

    /// Synchronizes `saved_search_history` with the active search history when persistence is enabled.
    pub fn sync_search_history(&mut self, history: &[String]) {
        if self.persist_search_history {
            let max = self.max_search_history.clamp(1, 50);
            self.saved_search_history = history.iter().take(max).cloned().collect();
        } else {
            self.saved_search_history.clear();
        }
    }

    /// Clears all persisted search history.
    pub fn clear_search_history(&mut self) {
        self.saved_search_history.clear();
    }

    /// Returns the configured inline response preview limit in bytes.
    #[must_use]
    pub fn inline_preview_limit_bytes(&self) -> usize {
        self.inline_preview_limit_kib.clamp(16, 4096) * 1024
    }

    /// Returns the configured exported trace body limit in bytes.
    #[must_use]
    pub fn trace_body_limit_bytes(&self) -> usize {
        self.trace_body_limit_kib.clamp(4, 1024) * 1024
    }

    /// Validates candidate proxy settings before saving to `config.json`, rejecting invalid
    /// schemes in `Manual` mode and rejecting embedded `user:pass@` plaintext credentials in
    /// `proxy_url` regardless of the selected mode.
    pub fn validate_proxy_settings(
        mode: AppProxyMode,
        proxy_url: &str,
        no_proxy: &str,
    ) -> Result<(), String> {
        let trimmed = proxy_url.trim();
        if trimmed.is_empty() {
            return Ok(());
        }
        if mode == AppProxyMode::Manual {
            ResolvedProxy::parse(trimmed, None, None, no_proxy)?;
            return Ok(());
        }
        // Even in Direct/SystemEnv mode, never persist a previously typed URL containing plaintext
        // embedded userinfo into non-secret config.json.
        if let Ok(parsed) = url::Url::parse(trimmed)
            && (!parsed.username().is_empty() || parsed.password().is_some())
        {
            return Err(
                "proxy URL must not contain embedded username/password credentials; clear it or use the Collection Proxy encrypted password field"
                    .to_owned(),
            );
        }
        Ok(())
    }

    /// Resolves the global app-level default proxy for `target_scheme` (`"http"` or `"https"`).
    pub fn resolve_default_proxy(
        &self,
        target_scheme: &str,
    ) -> Result<Option<ResolvedProxy>, String> {
        match self.default_proxy_mode {
            AppProxyMode::Direct => Ok(None),
            AppProxyMode::SystemEnv => Ok(ResolvedProxy::from_system_env(target_scheme)),
            AppProxyMode::Manual => {
                if self.default_proxy_url.trim().is_empty() {
                    return Ok(None);
                }
                ResolvedProxy::parse(&self.default_proxy_url, None, None, &self.default_no_proxy)
                    .map(Some)
            }
        }
    }

    /// Saves the user's selected active named environment for `collection_id`.
    pub fn set_last_active_environment(
        &mut self,
        collection_id: CollectionId,
        environment_id: Option<EnvironmentId>,
    ) {
        self.last_active_environments
            .insert(collection_id, environment_id);
    }

    /// Removes saved environment preference for a deleted collection.
    pub fn remove_collection_preference(&mut self, collection_id: CollectionId) {
        self.last_active_environments.remove(&collection_id);
    }

    /// Loads config from `path`, returning defaults when missing or unreadable.
    #[must_use]
    pub fn load_from(path: &Path) -> Self {
        let Ok(bytes) = std::fs::read(path) else {
            return Self::default();
        };
        let mut cfg: Self = serde_json::from_slice(&bytes).unwrap_or_default();
        cfg.normalize_and_trim();
        cfg
    }

    /// Atomically persists config as pretty JSON to `path` (creating parent directories if needed).
    pub fn save_to(&self, path: &Path) -> std::io::Result<()> {
        let parent = match path.parent() {
            Some(dir) if !dir.as_os_str().is_empty() => dir,
            _ => Path::new("."),
        };
        std::fs::create_dir_all(parent)?;
        let mut bytes = serde_json::to_vec_pretty(self)
            .map_err(|err| std::io::Error::other(err.to_string()))?;
        bytes.push(b'\n');

        let mut tmp = NamedTempFile::new_in(parent)?;
        tmp.write_all(&bytes)?;
        tmp.flush()?;
        tmp.persist(path).map_err(|err| err.error)?;
        Ok(())
    }

    /// Loads from the standard per-OS Hopper config path, falling back to defaults.
    #[must_use]
    pub fn load_default() -> Self {
        default_config_path()
            .map(|path| Self::load_from(&path))
            .unwrap_or_default()
    }

    /// Saves to the standard per-OS Hopper config path (best-effort).
    pub fn save_default(&self) {
        if let Some(path) = default_config_path() {
            let _ = self.save_to(&path);
        }
    }
}

/// Resolves the non-secret Hopper config file path using standard OS environment variables:
/// - Windows: `%APPDATA%\hopper\config.json`
/// - macOS: `~/Library/Application Support/hopper/config.json`
/// - Linux/Unix: `$XDG_CONFIG_HOME/hopper/config.json` or `$HOME/.config/hopper/config.json`
#[must_use]
pub fn default_config_path() -> Option<PathBuf> {
    #[cfg(target_os = "windows")]
    {
        std::env::var_os("APPDATA").map(|dir| PathBuf::from(dir).join("hopper").join("config.json"))
    }
    #[cfg(target_os = "macos")]
    {
        std::env::var_os("HOME").map(|home| {
            PathBuf::from(home)
                .join("Library")
                .join("Application Support")
                .join("hopper")
                .join("config.json")
        })
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
        if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME")
            && !xdg.is_empty()
        {
            return Some(PathBuf::from(xdg).join("hopper").join("config.json"));
        }
        std::env::var_os("HOME").map(|home| {
            PathBuf::from(home)
                .join(".config")
                .join("hopper")
                .join("config.json")
        })
    }
}
