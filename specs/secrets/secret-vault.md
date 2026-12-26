# Feature: Runtime Master-Key Secret Vault

**Area:** secrets  
**Status:** Active

## Context

`MasterKeyVault` implements `SecretVault` using Argon2id key derivation and XChaCha20Poly1305 authenticated encryption. The master key is supplied only at runtime, never persisted to disk, and derived key material is zeroized on lock or drop.

## Scenarios

### SEC-001: Initializing and unlocking a vault encrypts and decrypts secrets round-trip

- **Given** a runtime master key `"correct-horse-battery-staple"`
- **When** a `MasterKeyVault` is initialized to produce a `VaultHeader`, locked, re-unlocked with the same header and master key, and used to encrypt and decrypt `"top-secret-token"`
- **Then** decryption returns `"top-secret-token"`, and two encryptions of the same plaintext produce distinct nonces and ciphertexts

### SEC-002: Unlocking with an incorrect master key is rejected cleanly

- **Given** a `VaultHeader` initialized with `"correct-master-key"`
- **When** `unlock` is called with `"wrong-master-key"`
- **Then** `unlock` returns `Err(VaultError::InvalidMasterKey)` and the vault remains locked

### SEC-003: Tampered ciphertext or nonce fails AEAD authentication

- **Given** a valid `EncryptedSecret` produced by an unlocked `MasterKeyVault`
- **When** a byte of its ciphertext is modified and `decrypt` is called
- **Then** `decrypt` returns `Err(VaultError::DecryptionFailed)` without returning partial plaintext

### SEC-004: Locking the vault prevents encryption and decryption until re-unlocked

- **Given** an unlocked `MasterKeyVault`
- **When** `lock()` is called and then `encrypt` or `decrypt` is attempted
- **Then** both operations return `Err(VaultError::Locked)`

### SEC-005: Master key and plaintext secrets never appear in serialized VaultHeader or EncryptedSecret JSON

- **Given** a `VaultHeader` and an `EncryptedSecret` created with master key `"my-master-key"` and secret `"super-secret-api-key"`
- **When** both are serialized to JSON and formatted with `Debug`
- **Then** neither `"my-master-key"` nor `"super-secret-api-key"` appears in the serialized JSON or `Debug` strings

### SEC-006: VaultHeader persists Argon2id cost parameters and unlock enforces safe parameter bounds

- **Given** a `VaultHeader` initialized by `MasterKeyVault` (carrying `kdf_params`) and tampered headers with dangerously low or excessive `memory_kib` / `iterations`
- **When** `unlock` is called on the valid header and the out-of-bounds headers
- **Then** the valid header unlocks using its persisted `kdf_params`, while out-of-bounds headers are rejected with `VaultError::InvalidEnvelope`
