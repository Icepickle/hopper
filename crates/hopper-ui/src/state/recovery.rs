//! Vault recovery helpers delegating secret counting/clearing to [`hopper_core::Collection`].

use hopper_core::{AuthConfig, Collection, EncryptedSecret};

/// Summary returned after resetting a missing/corrupted vault and clearing unreadable secrets.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SecretResetSummary {
    pub collections_updated: usize,
    pub env_secrets_cleared: usize,
    pub auth_secrets_cleared: usize,
}

/// Counts encrypted secrets stored across a collection.
#[must_use]
pub(crate) fn count_collection_encrypted_secrets(collection: &Collection) -> usize {
    collection.count_encrypted_secrets()
}

/// Clears all encrypted env and auth secret values inside `collection` to unset (`None`) while
/// preserving variable key names and secret auth slots.
pub(crate) fn clear_collection_encrypted_secrets(collection: &mut Collection) -> (usize, usize) {
    let counts = collection.clear_encrypted_secrets();
    (counts.env_secrets_cleared, counts.auth_secrets_cleared)
}

/// Extracts the encrypted secret payload from an [`AuthConfig`], if present.
#[must_use]
pub(crate) const fn extract_auth_encrypted(config: &AuthConfig) -> Option<&EncryptedSecret> {
    config.encrypted_secret()
}
