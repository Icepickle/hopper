//! Black-box integration tests validating `specs/secrets/secret-vault.md`.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use hopper_core::{KdfParams, SecretVault, VaultError};
use hopper_secrets::MasterKeyVault;

/// Validates `specs/secrets/secret-vault.md` (SEC-001).
#[tokio::test]
async fn sec_001_initialize_unlock_and_round_trip_encryption() {
    // Arrange
    let vault = MasterKeyVault::new();
    let master_key = "correct-horse-battery-staple";

    // Act
    let header = vault
        .initialize(master_key)
        .await
        .expect("initialize vault");
    assert!(vault.is_unlocked().await);
    vault.lock().await;
    assert!(!vault.is_unlocked().await);

    vault
        .unlock(&header, master_key)
        .await
        .expect("unlock vault");
    let enc_a = vault
        .encrypt("top-secret-token")
        .await
        .expect("encrypt first");
    let enc_b = vault
        .encrypt("top-secret-token")
        .await
        .expect("encrypt second");
    let dec_a = vault.decrypt(&enc_a).await.expect("decrypt first");
    let dec_b = vault.decrypt(&enc_b).await.expect("decrypt second");

    // Assert
    assert!(vault.is_unlocked().await);
    assert_ne!(enc_a.nonce, enc_b.nonce);
    assert_ne!(enc_a.ciphertext, enc_b.ciphertext);
    assert_eq!(dec_a.expose(), "top-secret-token");
    assert_eq!(dec_b.expose(), "top-secret-token");
}

/// Validates `specs/secrets/secret-vault.md` (SEC-002).
#[tokio::test]
async fn sec_002_wrong_master_key_is_rejected_and_stays_locked() {
    // Arrange
    let vault = MasterKeyVault::new();
    let header = vault
        .initialize("correct-master-key")
        .await
        .expect("initialize vault");
    vault.lock().await;

    // Act
    let err = vault.unlock(&header, "wrong-master-key").await.unwrap_err();

    // Assert
    assert_eq!(err, VaultError::InvalidMasterKey);
    assert!(!vault.is_unlocked().await);
}

/// Validates `specs/secrets/secret-vault.md` (SEC-003).
#[tokio::test]
async fn sec_003_tampered_ciphertext_fails_authentication() {
    // Arrange
    let vault = MasterKeyVault::new();
    vault
        .initialize("master-key")
        .await
        .expect("initialize vault");
    let mut encrypted = vault
        .encrypt("sensitive-api-key")
        .await
        .expect("encrypt secret");
    let mut raw = BASE64
        .decode(&encrypted.ciphertext)
        .expect("decode ciphertext");
    raw[0] ^= 0xFF;
    encrypted.ciphertext = BASE64.encode(&raw);

    // Act
    let err = vault.decrypt(&encrypted).await.unwrap_err();

    // Assert
    assert_eq!(err, VaultError::DecryptionFailed);
}

/// Validates `specs/secrets/secret-vault.md` (SEC-004).
#[tokio::test]
async fn sec_004_locked_vault_rejects_crypto_operations() {
    // Arrange
    let vault = MasterKeyVault::new();
    vault
        .initialize("master-key")
        .await
        .expect("initialize vault");
    let encrypted = vault.encrypt("secret").await.expect("encrypt before lock");

    // Act
    vault.lock().await;
    let enc_err = vault.encrypt("another-secret").await.unwrap_err();
    let dec_err = vault.decrypt(&encrypted).await.unwrap_err();

    // Assert
    assert_eq!(enc_err, VaultError::Locked);
    assert_eq!(dec_err, VaultError::Locked);
}

/// Validates `specs/secrets/secret-vault.md` (SEC-005).
#[tokio::test]
async fn sec_005_serialized_artifacts_and_debug_never_leak_secrets() {
    // Arrange
    let vault = MasterKeyVault::new();
    let master_key = "my-master-key";
    let secret = "super-secret-api-key";
    let header = vault
        .initialize(master_key)
        .await
        .expect("initialize vault");
    let encrypted = vault.encrypt(secret).await.expect("encrypt secret");

    // Act
    let header_json = serde_json::to_string(&header).expect("serialize header");
    let secret_json = serde_json::to_string(&encrypted).expect("serialize secret");
    let vault_debug = format!("{vault:?}");
    let debug_str = format!("{header:?} {encrypted:?} {vault_debug}");

    // Assert
    for output in [&header_json, &secret_json, &debug_str] {
        assert!(!output.contains(master_key));
        assert!(!output.contains(secret));
    }
    assert!(vault_debug.contains("unlocked"));
    assert!(vault_debug.contains("[REDACTED]"));
    assert!(!vault_debug.contains("Zeroizing"));
}

/// Validates `specs/secrets/secret-vault.md` (SEC-006).
#[tokio::test]
async fn sec_006_kdf_params_persisted_and_bounds_checked_on_unlock() {
    // Arrange
    let vault = MasterKeyVault::new();
    let header = vault
        .initialize("bounds-check-master")
        .await
        .expect("initialize vault");
    vault.lock().await;

    let mut weak_header = header.clone();
    weak_header.kdf_params.memory_kib = 64;

    let mut dos_header = header.clone();
    dos_header.kdf_params.memory_kib = 10_000_000;

    let mut zero_iter_header = header.clone();
    zero_iter_header.kdf_params.iterations = 0;

    // Act
    let weak_err = vault
        .unlock(&weak_header, "bounds-check-master")
        .await
        .unwrap_err();
    let dos_err = vault
        .unlock(&dos_header, "bounds-check-master")
        .await
        .unwrap_err();
    let iter_err = vault
        .unlock(&zero_iter_header, "bounds-check-master")
        .await
        .unwrap_err();
    let valid_res = vault.unlock(&header, "bounds-check-master").await;

    // Assert
    assert_eq!(header.kdf_params, KdfParams::default_argon2id());
    assert!(matches!(weak_err, VaultError::InvalidEnvelope(_)));
    assert!(matches!(dos_err, VaultError::InvalidEnvelope(_)));
    assert!(matches!(iter_err, VaultError::InvalidEnvelope(_)));
    assert!(valid_res.is_ok());
}
