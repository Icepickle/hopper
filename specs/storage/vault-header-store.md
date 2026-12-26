# Feature: Local Vault Header Persistence

**Area:** storage  
**Status:** Active

## Context

`LocalVaultHeaderStore` implements the async `VaultHeaderStore` port by persisting a workspace's non-secret `VaultHeader` (KDF metadata, random salt, and AEAD verification token—never the master key) as pretty-printed `vault.json` using atomic writes. It must coexist cleanly with `<uuid>.json` collection files in the same workspace directory.

## Scenarios

### VLT-001: Saving a VaultHeader writes pretty-printed vault.json atomically and coexists with collections

- **Given** a workspace directory containing a saved collection and a `VaultHeader` initialized from a runtime master key
- **When** `save_header` is called and a fresh `LocalVaultHeaderStore` calls `load_header`
- **Then** `vault.json` exists as pretty-printed JSON without leftover temp files, `load_header` returns `Some(header)` equal to the original, and `LocalCollectionStore::list` ignores `vault.json`

### VLT-002: Missing vault.json loads as None and deleting removes vault.json cleanly

- **Given** an empty directory (and later a directory containing a saved `vault.json`)
- **When** `load_header` is called before saving, and then `delete_header` is called after saving (and called again idempotently)
- **Then** `load_header` returns `Ok(None)` when absent, `delete_header` removes `vault.json` cleanly, and subsequent `load_header` returns `Ok(None)`

### VLT-003: Malformed JSON or unsupported vault format version returns a structured StoreError

- **Given** a `vault.json` containing malformed JSON or an unsupported `version`
- **When** `load_header` is called
- **Then** `load_header` returns `Err(StoreError::Serialization(_))` or `Err(StoreError::UnsupportedSchemaVersion { .. })` without panicking
