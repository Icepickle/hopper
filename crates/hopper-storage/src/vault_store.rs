//! Local filesystem JSON adapter for [`hopper_core::VaultHeaderStore`].

use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use hopper_core::{StoreError, VAULT_FORMAT_VERSION, VaultHeader, VaultHeaderStore};
use serde::Deserialize;

use crate::atomic::write_file_atomically;

const VAULT_HEADER_FILENAME: &str = "vault.json";

#[derive(Deserialize)]
struct VersionProbe {
    version: u32,
}

/// Persists a workspace's non-secret [`VaultHeader`] as `vault.json` inside a workspace directory.
#[derive(Debug, Clone)]
pub struct LocalVaultHeaderStore {
    root_dir: PathBuf,
}

impl LocalVaultHeaderStore {
    /// Creates a vault header store rooted at `root_dir`.
    #[must_use]
    pub fn new(root_dir: impl Into<PathBuf>) -> Self {
        Self {
            root_dir: root_dir.into(),
        }
    }

    /// Returns the workspace directory path backing this store.
    #[must_use]
    pub fn root_dir(&self) -> &Path {
        &self.root_dir
    }

    /// Returns the full path to `vault.json`.
    #[must_use]
    pub fn header_path(&self) -> PathBuf {
        self.root_dir.join(VAULT_HEADER_FILENAME)
    }
}

impl VaultHeaderStore for LocalVaultHeaderStore {
    async fn save_header(&self, header: &VaultHeader) -> Result<(), StoreError> {
        if header.version != VAULT_FORMAT_VERSION {
            return Err(StoreError::UnsupportedSchemaVersion {
                expected: VAULT_FORMAT_VERSION,
                found: header.version,
            });
        }

        let mut payload = serde_json::to_vec_pretty(header)
            .map_err(|err| StoreError::Serialization(err.to_string()))?;
        payload.push(b'\n');

        write_file_atomically(&self.root_dir, self.header_path(), payload).await
    }

    async fn load_header(&self) -> Result<Option<VaultHeader>, StoreError> {
        let path = self.header_path();
        let bytes = match tokio::fs::read(&path).await {
            Ok(bytes) => bytes,
            Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(StoreError::Io(err.to_string())),
        };

        let probe: VersionProbe = serde_json::from_slice(&bytes)
            .map_err(|err| StoreError::Serialization(err.to_string()))?;
        if probe.version != VAULT_FORMAT_VERSION {
            return Err(StoreError::UnsupportedSchemaVersion {
                expected: VAULT_FORMAT_VERSION,
                found: probe.version,
            });
        }

        let header = serde_json::from_slice(&bytes)
            .map_err(|err| StoreError::Serialization(err.to_string()))?;
        Ok(Some(header))
    }

    async fn delete_header(&self) -> Result<(), StoreError> {
        let path = self.header_path();
        match tokio::fs::remove_file(&path).await {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == ErrorKind::NotFound => Ok(()),
            Err(err) => Err(StoreError::Io(err.to_string())),
        }
    }
}
