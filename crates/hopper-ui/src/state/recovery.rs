//! Vault recovery helpers delegating secret counting/clearing to [`hopper_core::Collection`].

use std::collections::HashSet;

use hopper_core::{
    ApiRequest, AuthConfig, Collection, EncryptedSecret, Folder, FolderId, RequestId,
};

/// Summary returned after resetting a missing/corrupted vault and clearing unreadable secrets.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SecretResetSummary {
    pub collections_updated: usize,
    pub env_secrets_cleared: usize,
    pub auth_secrets_cleared: usize,
}

/// Collects all nested folder and request IDs beneath a collection or folder subtree.
pub(crate) fn collect_live_ids(
    folders: &[Folder],
    requests: &[ApiRequest],
    live_folders: &mut HashSet<FolderId>,
    live_requests: &mut HashSet<RequestId>,
) {
    for req in requests {
        live_requests.insert(req.id());
    }
    for folder in folders {
        live_folders.insert(folder.id());
        collect_live_ids(
            folder.folders(),
            folder.requests(),
            live_folders,
            live_requests,
        );
    }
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
