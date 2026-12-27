//! Local filesystem JSON adapter for [`hopper_core::CollectionStore`].

use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use hopper_core::{
    COLLECTION_SCHEMA_VERSION, Collection, CollectionId, CollectionStore, StoreError,
};
use serde::Deserialize;

use crate::atomic::write_file_atomically;

/// Lightweight probe used to validate `schema_version` before full deserialization.
#[derive(Deserialize)]
struct SchemaProbe {
    schema_version: u32,
}

/// Describes a single collection file that could not be loaded during a resilient workspace scan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CollectionLoadError {
    pub path: PathBuf,
    pub error: StoreError,
}

/// Persists each [`Collection`] as `<uuid>.json` inside a local directory.
#[derive(Debug, Clone)]
pub struct LocalCollectionStore {
    root_dir: PathBuf,
}

impl LocalCollectionStore {
    /// Creates a store rooted at `root_dir`.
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

    fn collection_path(&self, id: CollectionId) -> PathBuf {
        self.root_dir.join(format!("{id}.json"))
    }

    /// Scans `root_dir` for canonical `<uuid>.json` collection files, collecting valid collections
    /// alongside any per-file load errors instead of aborting the entire workspace on one bad file.
    pub async fn list_resilient(
        &self,
    ) -> Result<(Vec<Collection>, Vec<CollectionLoadError>), StoreError> {
        let mut entries = match tokio::fs::read_dir(&self.root_dir).await {
            Ok(entries) => entries,
            Err(err) if err.kind() == ErrorKind::NotFound => return Ok((Vec::new(), Vec::new())),
            Err(err) => return Err(StoreError::Io(err.to_string())),
        };

        let mut collections = Vec::new();
        let mut errors = Vec::new();
        while let Some(entry) = entries
            .next_entry()
            .await
            .map_err(|err| StoreError::Io(err.to_string()))?
        {
            let path = entry.path();
            let file_type = entry
                .file_type()
                .await
                .map_err(|err| StoreError::Io(err.to_string()))?;
            if !file_type.is_file() {
                continue;
            }

            let Some(file_name) = path.file_name().and_then(|s| s.to_str()) else {
                continue;
            };
            let Some(stem) = file_name.strip_suffix(".json") else {
                continue;
            };
            let Ok(id) = stem.parse::<CollectionId>() else {
                continue;
            };
            if file_name != format!("{id}.json") {
                continue;
            }

            match Self::read_collection_file(&path, id).await {
                Ok(col) => collections.push(col),
                Err(error) => errors.push(CollectionLoadError { path, error }),
            }
        }

        collections.sort_by(|a, b| (a.name(), a.id()).cmp(&(b.name(), b.id())));
        errors.sort_by(|a, b| a.path.cmp(&b.path));
        Ok((collections, errors))
    }

    async fn read_collection_file(path: &Path, id: CollectionId) -> Result<Collection, StoreError> {
        let bytes = match tokio::fs::read(path).await {
            Ok(bytes) => bytes,
            Err(err) if err.kind() == ErrorKind::NotFound => {
                return Err(StoreError::NotFound { id });
            }
            Err(err) => return Err(StoreError::Io(err.to_string())),
        };

        let probe: SchemaProbe = serde_json::from_slice(&bytes)
            .map_err(|err| StoreError::Serialization(err.to_string()))?;

        if probe.schema_version != COLLECTION_SCHEMA_VERSION {
            return Err(StoreError::UnsupportedSchemaVersion {
                expected: COLLECTION_SCHEMA_VERSION,
                found: probe.schema_version,
            });
        }

        let collection: Collection = serde_json::from_slice(&bytes)
            .map_err(|err| StoreError::Serialization(err.to_string()))?;
        if collection.id() != id {
            return Err(StoreError::IdMismatch {
                expected: id,
                found: collection.id(),
            });
        }
        Ok(collection)
    }
}

impl CollectionStore for LocalCollectionStore {
    async fn save(&self, collection: &Collection) -> Result<(), StoreError> {
        if collection.schema_version() != COLLECTION_SCHEMA_VERSION {
            return Err(StoreError::UnsupportedSchemaVersion {
                expected: COLLECTION_SCHEMA_VERSION,
                found: collection.schema_version(),
            });
        }

        let mut payload = serde_json::to_vec_pretty(collection)
            .map_err(|err| StoreError::Serialization(err.to_string()))?;
        payload.push(b'\n');

        let target_path = self.collection_path(collection.id());
        write_file_atomically(&self.root_dir, target_path, payload).await
    }

    async fn load(&self, id: CollectionId) -> Result<Collection, StoreError> {
        let path = self.collection_path(id);
        Self::read_collection_file(&path, id).await
    }

    async fn list(&self) -> Result<Vec<Collection>, StoreError> {
        let mut entries = match tokio::fs::read_dir(&self.root_dir).await {
            Ok(entries) => entries,
            Err(err) if err.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
            Err(err) => return Err(StoreError::Io(err.to_string())),
        };

        let mut collections = Vec::new();
        while let Some(entry) = entries
            .next_entry()
            .await
            .map_err(|err| StoreError::Io(err.to_string()))?
        {
            let path = entry.path();
            let file_type = entry
                .file_type()
                .await
                .map_err(|err| StoreError::Io(err.to_string()))?;
            if !file_type.is_file() {
                continue;
            }

            let Some(file_name) = path.file_name().and_then(|s| s.to_str()) else {
                continue;
            };
            let Some(stem) = file_name.strip_suffix(".json") else {
                continue;
            };
            let Ok(id) = stem.parse::<CollectionId>() else {
                continue;
            };
            // Enforce exact canonical lowercase hyphenated `<uuid>.json` so list() and load()/delete() agree on Linux.
            if file_name != format!("{id}.json") {
                continue;
            }

            collections.push(Self::read_collection_file(&path, id).await?);
        }

        collections.sort_by(|a, b| (a.name(), a.id()).cmp(&(b.name(), b.id())));
        Ok(collections)
    }

    async fn delete(&self, id: CollectionId) -> Result<(), StoreError> {
        let path = self.collection_path(id);
        match tokio::fs::remove_file(&path).await {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == ErrorKind::NotFound => Err(StoreError::NotFound { id }),
            Err(err) => Err(StoreError::Io(err.to_string())),
        }
    }
}
