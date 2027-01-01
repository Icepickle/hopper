//! Storage adapters implementing Hopper persistence ports.

mod atomic;
pub mod local_store;
pub mod vault_store;

pub use atomic::write_file_atomically;
pub use local_store::{CollectionLoadError, LocalCollectionStore};
pub use vault_store::LocalVaultHeaderStore;
