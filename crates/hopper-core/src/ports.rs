//! Async port traits and errors for Hopper domain boundaries.

use std::collections::HashMap;
use std::future::Future;
use std::sync::{Arc, Mutex};

use thiserror::Error;

use crate::model::{Collection, CollectionId};
use crate::secrets::VaultHeader;

/// Errors returned by [`CollectionStore`] and [`VaultHeaderStore`] implementations.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum StoreError {
    #[error("collection '{id}' was not found")]
    NotFound { id: CollectionId },

    #[error("collection file ID '{expected}' did not match payload ID '{found}'")]
    IdMismatch {
        expected: CollectionId,
        found: CollectionId,
    },

    #[error("unsupported schema version {found} (expected {expected})")]
    UnsupportedSchemaVersion { expected: u32, found: u32 },

    #[error("failed to serialize or deserialize stored data: {0}")]
    Serialization(String),

    #[error("storage I/O failure: {0}")]
    Io(String),

    #[error("storage backend error: {0}")]
    Backend(String),
}

/// Persistence port for saving, loading, listing, and deleting [`Collection`] aggregates.
///
/// Implementations may target local files (`LocalCollectionStore`), embedded databases,
/// or remote team sync services while exposing one uniform async domain contract.
pub trait CollectionStore: Send + Sync {
    /// Persists a new or updated collection.
    fn save(&self, collection: &Collection) -> impl Future<Output = Result<(), StoreError>> + Send;

    /// Loads a collection by its unique identifier.
    fn load(&self, id: CollectionId)
    -> impl Future<Output = Result<Collection, StoreError>> + Send;

    /// Lists all collections available in the store, sorted deterministically.
    fn list(&self) -> impl Future<Output = Result<Vec<Collection>, StoreError>> + Send;

    /// Deletes a collection by its unique identifier.
    fn delete(&self, id: CollectionId) -> impl Future<Output = Result<(), StoreError>> + Send;
}

/// Persistence port for saving, loading, and removing a workspace's non-secret [`VaultHeader`].
pub trait VaultHeaderStore: Send + Sync {
    /// Persists the workspace's [`VaultHeader`] (salt + key-verification check, never the master key).
    fn save_header(
        &self,
        header: &VaultHeader,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;

    /// Loads the stored [`VaultHeader`], returning `Ok(None)` when no vault has been initialized yet.
    fn load_header(&self) -> impl Future<Output = Result<Option<VaultHeader>, StoreError>> + Send;

    /// Removes any persisted [`VaultHeader`] (idempotent if already absent).
    fn delete_header(&self) -> impl Future<Output = Result<(), StoreError>> + Send;
}

/// Thread-safe in-memory [`CollectionStore`] useful for unit tests and ephemeral runs.
#[derive(Debug, Default, Clone)]
pub struct InMemoryCollectionStore {
    entries: Arc<Mutex<HashMap<CollectionId, Collection>>>,
}

impl InMemoryCollectionStore {
    /// Creates an empty in-memory collection store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

impl CollectionStore for InMemoryCollectionStore {
    async fn save(&self, collection: &Collection) -> Result<(), StoreError> {
        let mut guard = self
            .entries
            .lock()
            .map_err(|err| StoreError::Backend(format!("store lock poisoned: {err}")))?;
        guard.insert(collection.id(), collection.clone());
        Ok(())
    }

    async fn load(&self, id: CollectionId) -> Result<Collection, StoreError> {
        let guard = self
            .entries
            .lock()
            .map_err(|err| StoreError::Backend(format!("store lock poisoned: {err}")))?;
        guard.get(&id).cloned().ok_or(StoreError::NotFound { id })
    }

    async fn list(&self) -> Result<Vec<Collection>, StoreError> {
        let guard = self
            .entries
            .lock()
            .map_err(|err| StoreError::Backend(format!("store lock poisoned: {err}")))?;
        let mut items: Vec<Collection> = guard.values().cloned().collect();
        items.sort_by(|a, b| (a.name(), a.id()).cmp(&(b.name(), b.id())));
        Ok(items)
    }

    async fn delete(&self, id: CollectionId) -> Result<(), StoreError> {
        let mut guard = self
            .entries
            .lock()
            .map_err(|err| StoreError::Backend(format!("store lock poisoned: {err}")))?;
        guard
            .remove(&id)
            .map(|_| ())
            .ok_or(StoreError::NotFound { id })
    }
}

/// Thread-safe in-memory [`VaultHeaderStore`] useful for unit tests.
#[derive(Debug, Default, Clone)]
pub struct InMemoryVaultHeaderStore {
    header: Arc<Mutex<Option<VaultHeader>>>,
}

impl InMemoryVaultHeaderStore {
    /// Creates an empty in-memory vault header store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

impl VaultHeaderStore for InMemoryVaultHeaderStore {
    async fn save_header(&self, header: &VaultHeader) -> Result<(), StoreError> {
        let mut guard = self
            .header
            .lock()
            .map_err(|err| StoreError::Backend(format!("vault header lock poisoned: {err}")))?;
        *guard = Some(header.clone());
        Ok(())
    }

    async fn load_header(&self) -> Result<Option<VaultHeader>, StoreError> {
        let guard = self
            .header
            .lock()
            .map_err(|err| StoreError::Backend(format!("vault header lock poisoned: {err}")))?;
        Ok(guard.clone())
    }

    async fn delete_header(&self) -> Result<(), StoreError> {
        let mut guard = self
            .header
            .lock()
            .map_err(|err| StoreError::Backend(format!("vault header lock poisoned: {err}")))?;
        *guard = None;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn in_memory_store_supports_crud_through_async_port() {
        // Arrange
        let store = InMemoryCollectionStore::new();
        let beta = Collection::new("Beta").expect("valid collection");
        let alpha = Collection::new("Alpha").expect("valid collection");

        // Act
        store.save(&beta).await.expect("save beta");
        store.save(&alpha).await.expect("save alpha");
        let listed = store.list().await.expect("list collections");
        let loaded = store.load(alpha.id()).await.expect("load alpha");
        store.delete(beta.id()).await.expect("delete beta");
        let deleted_err = store.load(beta.id()).await.unwrap_err();

        // Assert
        assert_eq!(listed, vec![alpha.clone(), beta.clone()]);
        assert_eq!(loaded, alpha);
        assert_eq!(deleted_err, StoreError::NotFound { id: beta.id() });
    }
}
