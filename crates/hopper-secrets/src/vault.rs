//! Argon2id + XChaCha20Poly1305 implementation of [`hopper_core::SecretVault`].

use std::fmt;

use argon2::{Algorithm, Argon2, Params, Version};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use hopper_core::{
    EncryptedSecret, KdfParams, SecretText, SecretVault, VAULT_FORMAT_VERSION, VaultError,
    VaultHeader,
};
use tokio::sync::RwLock;
use zeroize::Zeroizing;

const KDF_NAME: &str = "argon2id";
const AEAD_ALGORITHM: &str = "xchacha20poly1305";
const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 24;
const KEY_LEN: usize = 32;
const CHECK_PLAINTEXT: &[u8] = b"hopper-vault-v1";
const CHECK_AAD: &[u8] = b"hopper-vault-check";
const SECRET_AAD: &[u8] = b"hopper-secret-v1";

// Safe bounds for Argon2id parameters loaded from vault.json to prevent KDF downgrade or OOM DoS.
const MIN_MEMORY_KIB: u32 = 8 * 1024;
const MAX_MEMORY_KIB: u32 = 1_048_576; // 1 GiB
const MIN_ITERATIONS: u32 = 1;
const MAX_ITERATIONS: u32 = 64;
const MIN_PARALLELISM: u32 = 1;
const MAX_PARALLELISM: u32 = 16;

/// Runtime master-key vault backed by Argon2id key derivation and XChaCha20Poly1305 AEAD.
///
/// The master key is never persisted. Derived 256-bit key material is kept in
/// [`Zeroizing`] memory only while unlocked and cleared on [`MasterKeyVault::lock`] or drop.
#[derive(Default)]
pub struct MasterKeyVault {
    derived_key: RwLock<Option<Zeroizing<[u8; KEY_LEN]>>>,
}

impl fmt::Debug for MasterKeyVault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let state = match self.derived_key.try_read() {
            Ok(guard) if guard.is_some() => "unlocked",
            Ok(_) => "locked",
            Err(_) => "busy",
        };
        f.debug_struct("MasterKeyVault")
            .field("state", &state)
            .field("derived_key", &"[REDACTED]")
            .finish()
    }
}

impl MasterKeyVault {
    /// Creates a new locked [`MasterKeyVault`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

fn random_bytes<const N: usize>() -> Result<Zeroizing<[u8; N]>, VaultError> {
    let mut buf = Zeroizing::new([0u8; N]);
    getrandom::fill(buf.as_mut())
        .map_err(|err| VaultError::Crypto(format!("OS randomness failed: {err}")))?;
    Ok(buf)
}

fn validate_kdf_params(kdf_params: KdfParams) -> Result<Params, VaultError> {
    if !(MIN_MEMORY_KIB..=MAX_MEMORY_KIB).contains(&kdf_params.memory_kib) {
        return Err(VaultError::InvalidEnvelope(format!(
            "argon2id memory_kib {} outside allowed bounds ({MIN_MEMORY_KIB}..={MAX_MEMORY_KIB})",
            kdf_params.memory_kib
        )));
    }
    if !(MIN_ITERATIONS..=MAX_ITERATIONS).contains(&kdf_params.iterations) {
        return Err(VaultError::InvalidEnvelope(format!(
            "argon2id iterations {} outside allowed bounds ({MIN_ITERATIONS}..={MAX_ITERATIONS})",
            kdf_params.iterations
        )));
    }
    if !(MIN_PARALLELISM..=MAX_PARALLELISM).contains(&kdf_params.parallelism) {
        return Err(VaultError::InvalidEnvelope(format!(
            "argon2id parallelism {} outside allowed bounds ({MIN_PARALLELISM}..={MAX_PARALLELISM})",
            kdf_params.parallelism
        )));
    }

    Params::new(
        kdf_params.memory_kib,
        kdf_params.iterations,
        kdf_params.parallelism,
        Some(KEY_LEN),
    )
    .map_err(|err| VaultError::InvalidEnvelope(format!("invalid argon2 params: {err}")))
}

fn derive_key(
    master_key: &str,
    salt: &[u8],
    kdf_params: KdfParams,
) -> Result<Zeroizing<[u8; KEY_LEN]>, VaultError> {
    if master_key.is_empty() {
        return Err(VaultError::InvalidMasterKey);
    }

    let params = validate_kdf_params(kdf_params)?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);

    let mut out = Zeroizing::new([0u8; KEY_LEN]);
    argon2
        .hash_password_into(master_key.as_bytes(), salt, out.as_mut())
        .map_err(|err| VaultError::Crypto(format!("key derivation failed: {err}")))?;
    Ok(out)
}

fn encrypt_with_key(
    key: &[u8; KEY_LEN],
    plaintext: &[u8],
    aad: &[u8],
) -> Result<(String, String), VaultError> {
    let cipher = XChaCha20Poly1305::new(key.into());
    let nonce_bytes = random_bytes::<NONCE_LEN>()?;
    let nonce = XNonce::from(*nonce_bytes);
    let ciphertext = cipher
        .encrypt(
            &nonce,
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|err| VaultError::Crypto(format!("encryption failed: {err}")))?;

    Ok((
        BASE64.encode(nonce_bytes.as_ref()),
        BASE64.encode(&ciphertext),
    ))
}

fn decrypt_with_key(
    key: &[u8; KEY_LEN],
    nonce_b64: &str,
    ciphertext_b64: &str,
    aad: &[u8],
) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    let nonce_bytes = BASE64
        .decode(nonce_b64)
        .map_err(|err| VaultError::InvalidEnvelope(format!("invalid nonce base64: {err}")))?;
    let nonce_array: [u8; NONCE_LEN] = nonce_bytes.try_into().map_err(|bytes: Vec<u8>| {
        VaultError::InvalidEnvelope(format!(
            "expected {NONCE_LEN}-byte nonce, found {}",
            bytes.len()
        ))
    })?;

    let ciphertext = BASE64
        .decode(ciphertext_b64)
        .map_err(|err| VaultError::InvalidEnvelope(format!("invalid ciphertext base64: {err}")))?;

    let cipher = XChaCha20Poly1305::new(key.into());
    let nonce = XNonce::from(nonce_array);
    let plaintext = cipher
        .decrypt(
            &nonce,
            Payload {
                msg: &ciphertext,
                aad,
            },
        )
        .map_err(|_| VaultError::DecryptionFailed)?;

    Ok(Zeroizing::new(plaintext))
}

impl SecretVault for MasterKeyVault {
    async fn initialize(&self, master_key: &str) -> Result<VaultHeader, VaultError> {
        let master_key = Zeroizing::new(master_key.to_owned());
        let kdf_params = KdfParams::default_argon2id();
        let (header, key) = tokio::task::spawn_blocking(move || {
            let salt = random_bytes::<SALT_LEN>()?;
            let key = derive_key(&master_key, salt.as_ref(), kdf_params)?;
            let (check_nonce, check_ciphertext) =
                encrypt_with_key(&key, CHECK_PLAINTEXT, CHECK_AAD)?;
            let header = VaultHeader {
                version: VAULT_FORMAT_VERSION,
                kdf: KDF_NAME.to_owned(),
                kdf_params,
                salt: BASE64.encode(salt.as_ref()),
                check_nonce,
                check_ciphertext,
            };
            Ok::<_, VaultError>((header, key))
        })
        .await
        .map_err(|err| VaultError::Crypto(format!("vault init task failed: {err}")))??;

        let mut guard = self.derived_key.write().await;
        *guard = Some(key);
        Ok(header)
    }

    async fn unlock(&self, header: &VaultHeader, master_key: &str) -> Result<(), VaultError> {
        if header.version != VAULT_FORMAT_VERSION {
            return Err(VaultError::UnsupportedVersion {
                expected: VAULT_FORMAT_VERSION,
                found: header.version,
            });
        }
        if header.kdf != KDF_NAME {
            return Err(VaultError::InvalidEnvelope(format!(
                "unsupported kdf '{}'",
                header.kdf
            )));
        }

        // Validate KDF bounds up front before spawning blocking KDF work.
        validate_kdf_params(header.kdf_params)?;

        let salt = BASE64
            .decode(&header.salt)
            .map_err(|err| VaultError::InvalidEnvelope(format!("invalid salt base64: {err}")))?;
        let kdf_params = header.kdf_params;
        let check_nonce = header.check_nonce.clone();
        let check_ciphertext = header.check_ciphertext.clone();
        let master_key = Zeroizing::new(master_key.to_owned());

        let key = tokio::task::spawn_blocking(move || {
            let key = derive_key(&master_key, &salt, kdf_params)?;
            let check = decrypt_with_key(&key, &check_nonce, &check_ciphertext, CHECK_AAD)
                .map_err(|err| match err {
                    VaultError::DecryptionFailed => VaultError::InvalidMasterKey,
                    other => other,
                })?;
            if check.as_slice() != CHECK_PLAINTEXT {
                return Err(VaultError::InvalidMasterKey);
            }
            Ok::<_, VaultError>(key)
        })
        .await
        .map_err(|err| VaultError::Crypto(format!("vault unlock task failed: {err}")))??;

        let mut guard = self.derived_key.write().await;
        *guard = Some(key);
        Ok(())
    }

    async fn lock(&self) {
        let mut guard = self.derived_key.write().await;
        *guard = None;
    }

    async fn is_unlocked(&self) -> bool {
        self.derived_key.read().await.is_some()
    }

    async fn encrypt(&self, plaintext: &str) -> Result<EncryptedSecret, VaultError> {
        let guard = self.derived_key.read().await;
        let key = guard.as_ref().ok_or(VaultError::Locked)?;
        let (nonce, ciphertext) = encrypt_with_key(key, plaintext.as_bytes(), SECRET_AAD)?;
        Ok(EncryptedSecret {
            version: VAULT_FORMAT_VERSION,
            algorithm: AEAD_ALGORITHM.to_owned(),
            nonce,
            ciphertext,
        })
    }

    async fn decrypt(&self, secret: &EncryptedSecret) -> Result<SecretText, VaultError> {
        if secret.version != VAULT_FORMAT_VERSION {
            return Err(VaultError::UnsupportedVersion {
                expected: VAULT_FORMAT_VERSION,
                found: secret.version,
            });
        }
        if secret.algorithm != AEAD_ALGORITHM {
            return Err(VaultError::InvalidEnvelope(format!(
                "unsupported cipher algorithm '{}'",
                secret.algorithm
            )));
        }

        let guard = self.derived_key.read().await;
        let key = guard.as_ref().ok_or(VaultError::Locked)?;
        let plaintext_bytes = decrypt_with_key(key, &secret.nonce, &secret.ciphertext, SECRET_AAD)?;
        let plaintext =
            std::str::from_utf8(&plaintext_bytes).map_err(|_| VaultError::DecryptionFailed)?;
        Ok(SecretText::new(plaintext))
    }
}
