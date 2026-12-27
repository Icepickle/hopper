# ADR-0002: Cascading Environments, SecretVault Port, and Argon2id + XChaCha20Poly1305

**Status:** Accepted  
**Date:** 2026-12-22

## Context

Hopper needs environment variables (plain and secret), per-request/folder/collection authentication, and encrypted secret storage protected by a runtime master key. Both a future desktop UI (`hopper-ui`) and CLI (`hopper-cli`) must share the exact same encryption and resolution behavior without embedding cryptographic logic in presentation layers.

## Decisions

### 1. Hexagonal Boundary for Secrets (`hopper-core` ↔ `hopper-secrets`)

- `hopper-core` owns domain models (`Environment`, `EnvironmentEntry`, `EncryptedSecret`, `VaultHeader`, `SecretText`, `AuthConfig`), the async `SecretVault` port trait, and application workflows (`WorkspaceService`).
- `hopper-secrets` depends on `hopper-core` and implements `SecretVault` via `MasterKeyVault`.
- Presentation layers (`hopper-ui`, `hopper-cli`) call `WorkspaceService` with plaintext inputs when creating or updating secrets; `hopper-core` invokes `SecretVault::encrypt` before persisting via `CollectionStore`.

### 2. Cascading Environments and Auth

- A `Collection` may define a shared **`base_environment`** (`Vec<EnvironmentEntry>`) whose variables apply to all runs, plus multiple named `Environment`s (e.g., `Dev`, `QA`, `Prod`) and an optional default active environment.
- Each `Folder` may define `environment_overrides` (`Vec<EnvironmentEntry>`).
- Effective variables for a target folder or request are resolved by merging in 3 layers:
  `Collection Base Environment` → `Selected Named Environment (Dev/QA/Prod)` → `Root Folder` → `...` → `Target Folder`, where enabled child entries override parent entries by key.
- `AuthConfig` supports `Inherit` (default on requests and folders), `None`, `Bearer`, `Basic`, `ApiKey`, and `OAuth2ClientCredentials` (with OIDC Discovery and an in-memory zeroizing `OAuth2TokenCache`), cascading from request upward to parent folders and the collection. Collection-level `ProxyConfig` overrides also store proxy passwords via `EncryptedSecret`.

### 3. Runtime Master Key & Cryptographic Design (`hopper-secrets`)

- **KDF:** `Argon2id` (`argon2`) derives a 256-bit workspace key from the user-supplied master key and a random 16-byte salt stored in `VaultHeader` (never storing the master key). KDF execution runs on a blocking pool (`spawn_blocking`) so async callers/UI threads remain responsive.
- **Unlock Verification:** `VaultHeader` stores an AEAD-encrypted check token (`check_nonce` + `check_ciphertext`) so an incorrect master key is rejected immediately on `unlock` without partial decryption.
- **AEAD:** `XChaCha20Poly1305` (`chacha20poly1305`) encrypts each secret value with a fresh random 24-byte nonce (`OsRng` / `getrandom`), returning an authenticated, base64-encoded `EncryptedSecret` envelope suitable for inline JSON storage.
- **Memory & Log Hygiene:** Derived key bytes and decrypted `SecretText` values are wrapped in `zeroize::Zeroizing` so memory is cleared on lock/drop, and `SecretText` / `ResolvedEnvironment` redact secret values in `Debug` and `Display`.

## Consequences

- **Positive:** Plaintext secrets never reach disk, logs, or UI-specific storage code; both UI and CLI share identical security guarantees; `hopper-core` stays testable with an in-memory vault double.
- **Limitation:** OS swap/hibernation protection and OS-specific file permissions (`0600` vs. Windows ACLs) are outside pure-Rust memory zeroization and will be addressed in platform packaging/storage hardening if needed.
