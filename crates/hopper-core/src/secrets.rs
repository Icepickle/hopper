//! Secret vault domain types, opaque encrypted envelopes, and async [`SecretVault`] port.

use std::fmt;
use std::future::Future;
#[cfg(any(test, feature = "test-utils"))]
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};
use thiserror::Error;
use zeroize::Zeroizing;

/// Current schema version for [`VaultHeader`] and [`EncryptedSecret`].
pub const VAULT_FORMAT_VERSION: u32 = 1;

/// Opaque encrypted secret payload stored safely in JSON collections/environments.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncryptedSecret {
    pub version: u32,
    pub algorithm: String,
    pub nonce: String,
    pub ciphertext: String,
}

impl fmt::Debug for EncryptedSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EncryptedSecret")
            .field("version", &self.version)
            .field("algorithm", &self.algorithm)
            .field("ciphertext", &"[REDACTED]")
            .finish()
    }
}

/// Argon2id cost parameters persisted alongside the random salt in [`VaultHeader`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct KdfParams {
    pub memory_kib: u32,
    pub iterations: u32,
    pub parallelism: u32,
}

impl KdfParams {
    /// OWASP-aligned interactive Argon2id defaults (19 MiB, 2 iterations, 1 lane).
    #[must_use]
    pub const fn default_argon2id() -> Self {
        Self {
            memory_kib: 19 * 1024,
            iterations: 2,
            parallelism: 1,
        }
    }
}

/// Non-secret vault metadata persisted alongside workspace data so a runtime master key
/// can be verified on unlock without storing the master key itself.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultHeader {
    pub version: u32,
    pub kdf: String,
    pub kdf_params: KdfParams,
    pub salt: String,
    pub check_nonce: String,
    pub check_ciphertext: String,
}

/// In-memory decrypted secret string that zeroizes on drop and redacts formatting output.
#[derive(Clone, PartialEq, Eq)]
pub struct SecretText(Zeroizing<String>);

impl SecretText {
    /// Wraps a plaintext secret in zeroizing memory.
    #[must_use]
    pub fn new(value: impl Into<String>) -> Self {
        Self(Zeroizing::new(value.into()))
    }

    /// Exposes the underlying secret string slice for request execution or authorized use.
    #[must_use]
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl From<String> for SecretText {
    fn from(value: String) -> Self {
        Self::new(value)
    }
}

impl From<&str> for SecretText {
    fn from(value: &str) -> Self {
        Self::new(value)
    }
}

impl fmt::Debug for SecretText {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretText([REDACTED])")
    }
}

impl fmt::Display for SecretText {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

/// Errors returned by [`SecretVault`] implementations.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum VaultError {
    #[error("vault is locked; supply the runtime master key to unlock it")]
    Locked,

    #[error("incorrect master key")]
    InvalidMasterKey,

    #[error("failed to decrypt or authenticate secret payload")]
    DecryptionFailed,

    #[error("invalid encrypted envelope or vault header: {0}")]
    InvalidEnvelope(String),

    #[error("unsupported vault format version {found} (expected {expected})")]
    UnsupportedVersion { expected: u32, found: u32 },

    #[error("cryptographic operation failed: {0}")]
    Crypto(String),
}

/// Runtime encryption and key-unlocking port implemented by `hopper-secrets`.
pub trait SecretVault: Send + Sync {
    /// Initializes a new [`VaultHeader`] from `master_key` and unlocks the vault in memory.
    fn initialize(
        &self,
        master_key: &str,
    ) -> impl Future<Output = Result<VaultHeader, VaultError>> + Send;

    /// Verifies `master_key` against `header` and keeps derived key material in memory until locked.
    fn unlock(
        &self,
        header: &VaultHeader,
        master_key: &str,
    ) -> impl Future<Output = Result<(), VaultError>> + Send;

    /// Clears derived key material from memory and locks the vault.
    fn lock(&self) -> impl Future<Output = ()> + Send;

    /// Returns whether the vault currently holds derived key material in memory.
    fn is_unlocked(&self) -> impl Future<Output = bool> + Send;

    /// Encrypts a plaintext secret using the active unlocked key.
    fn encrypt(
        &self,
        plaintext: &str,
    ) -> impl Future<Output = Result<EncryptedSecret, VaultError>> + Send;

    /// Decrypts an [`EncryptedSecret`] using the active unlocked key.
    fn decrypt(
        &self,
        secret: &EncryptedSecret,
    ) -> impl Future<Output = Result<SecretText, VaultError>> + Send;
}

/// Deterministic in-memory [`SecretVault`] test double for fast unit tests.
///
/// Gated behind `#[cfg(any(test, feature = "test-utils"))]` so production binaries
/// cannot accidentally wire a non-cryptographic vault.
#[cfg(any(test, feature = "test-utils"))]
#[derive(Debug, Default, Clone)]
pub struct InMemorySecretVault {
    state: Arc<Mutex<Option<String>>>,
}

#[cfg(any(test, feature = "test-utils"))]
impl InMemorySecretVault {
    /// Creates a locked in-memory test vault.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

#[cfg(any(test, feature = "test-utils"))]
impl SecretVault for InMemorySecretVault {
    async fn initialize(&self, master_key: &str) -> Result<VaultHeader, VaultError> {
        let mut guard = self
            .state
            .lock()
            .map_err(|err| VaultError::Crypto(format!("vault lock poisoned: {err}")))?;
        *guard = Some(master_key.to_owned());
        Ok(VaultHeader {
            version: VAULT_FORMAT_VERSION,
            kdf: "in-memory-test".to_owned(),
            kdf_params: KdfParams::default_argon2id(),
            salt: "test-salt".to_owned(),
            check_nonce: "test-nonce".to_owned(),
            check_ciphertext: format!("check:{master_key}"),
        })
    }

    async fn unlock(&self, header: &VaultHeader, master_key: &str) -> Result<(), VaultError> {
        if header.version != VAULT_FORMAT_VERSION {
            return Err(VaultError::UnsupportedVersion {
                expected: VAULT_FORMAT_VERSION,
                found: header.version,
            });
        }
        if header.check_ciphertext != format!("check:{master_key}") {
            return Err(VaultError::InvalidMasterKey);
        }
        let mut guard = self
            .state
            .lock()
            .map_err(|err| VaultError::Crypto(format!("vault lock poisoned: {err}")))?;
        *guard = Some(master_key.to_owned());
        Ok(())
    }

    async fn lock(&self) {
        if let Ok(mut guard) = self.state.lock() {
            *guard = None;
        }
    }

    async fn is_unlocked(&self) -> bool {
        self.state.lock().map(|g| g.is_some()).unwrap_or(false)
    }

    async fn encrypt(&self, plaintext: &str) -> Result<EncryptedSecret, VaultError> {
        let guard = self
            .state
            .lock()
            .map_err(|err| VaultError::Crypto(format!("vault lock poisoned: {err}")))?;
        let key = guard.as_ref().ok_or(VaultError::Locked)?;
        let encoded = xor_hex(key.as_bytes(), plaintext.as_bytes());
        Ok(EncryptedSecret {
            version: VAULT_FORMAT_VERSION,
            algorithm: "in-memory-test".to_owned(),
            nonce: "test-nonce".to_owned(),
            ciphertext: encoded,
        })
    }

    async fn decrypt(&self, secret: &EncryptedSecret) -> Result<SecretText, VaultError> {
        let guard = self
            .state
            .lock()
            .map_err(|err| VaultError::Crypto(format!("vault lock poisoned: {err}")))?;
        let key = guard.as_ref().ok_or(VaultError::Locked)?;
        let bytes = unxor_hex(key.as_bytes(), &secret.ciphertext)?;
        let plaintext = String::from_utf8(bytes).map_err(|_| VaultError::DecryptionFailed)?;
        Ok(SecretText::new(plaintext))
    }
}

#[cfg(any(test, feature = "test-utils"))]
fn xor_hex(key: &[u8], data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len() * 2);
    for (i, byte) in data.iter().enumerate() {
        let k = key.get(i % key.len().max(1)).copied().unwrap_or(0xAA);
        out.push_str(&format!("{:02x}", byte ^ k ^ 0x5A));
    }
    out
}

#[cfg(any(test, feature = "test-utils"))]
fn unxor_hex(key: &[u8], hex: &str) -> Result<Vec<u8>, VaultError> {
    let (chunks, remainder) = hex.as_bytes().as_chunks::<2>();
    if !remainder.is_empty() {
        return Err(VaultError::DecryptionFailed);
    }
    let mut out = Vec::with_capacity(chunks.len());
    for (i, pair) in chunks.iter().enumerate() {
        let pair_str = std::str::from_utf8(pair).map_err(|_| VaultError::DecryptionFailed)?;
        let val = u8::from_str_radix(pair_str, 16).map_err(|_| VaultError::DecryptionFailed)?;
        let k = key.get(i % key.len().max(1)).copied().unwrap_or(0xAA);
        out.push(val ^ k ^ 0x5A);
    }
    Ok(out)
}
