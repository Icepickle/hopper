# Feature: Encrypted Authentication Credentials

**Area:** secrets  
**Status:** Active

## Context

`WorkspaceService` allows UI and CLI callers to configure authentication (`Bearer`, `Basic`, `ApiKey`, `Inherit`, `None`) on collections, folders, and requests without performing cryptography directly. Secret credential inputs (`AuthValueInput::Secret`) must be encrypted via `SecretVault` before persistence, redacted in `Debug` output, and decrypted cleanly when resolving effective cascading auth.

## Scenarios

### AUTH-001: Setting secret auth credentials encrypts them before persisting and redacts Debug output

- **Given** a `WorkspaceService` with an unlocked `SecretVault` and a persisted collection containing a request
- **When** `set_collection_auth`, `set_folder_auth`, or `set_request_auth` is called with `AuthValueInput::Secret` credentials (`Bearer`, `Basic`, `ApiKey`)
- **Then** the persisted collection JSON contains no plaintext credential strings, stores `AuthValue::Secret(EncryptedSecret)`, and `Debug` output of `AuthValueInput` redacts secret values

### AUTH-002: Resolving cascading request auth inherits from ancestors and decrypts secrets into redacted SecretText

- **Given** a collection with encrypted `Bearer` auth, a folder with `Inherit`, and a child request with `Inherit`
- **When** `resolve_request_auth` is called while the vault is unlocked
- **Then** the resolved auth matches the inherited `Bearer` credential with the decrypted token accessible via `expose()`, while `Debug` output of `ResolvedAuth` never reveals the plaintext token

### AUTH-003: Setting or resolving secret auth while the vault is locked fails with VaultError::Locked

- **Given** a `WorkspaceService` whose `SecretVault` is locked and a persisted collection
- **When** `set_request_auth` is called with `AuthValueInput::Secret` or `resolve_request_auth` encounters an encrypted credential
- **Then** both operations return `Err(ServiceError::Vault(VaultError::Locked))` and no partial update is persisted
