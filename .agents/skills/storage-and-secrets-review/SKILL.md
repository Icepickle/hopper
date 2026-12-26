---
name: storage-and-secrets-review
description: >-
  Reviews and guides implementation of Hopper's non-proprietary data storage
  (JSON/XML) and encrypted secret storage protected by a runtime master key.
  Use when designing, implementing, or reviewing persistence, serialization,
  key derivation, encryption, or credential handling.
---

# Storage & Secrets Review

Use this runbook whenever code touches disk persistence, serialization schemas,
or sensitive user data.

## Non-Proprietary Data Storage

1. **Format & schema**
   - Store non-secret application data (collections, requests, environments,
     settings) in a documented, non-proprietary format (**JSON** or **XML**).
   - Include an explicit schema version field so future format migrations can be
     handled safely and deterministically.
   - Keep formatting deterministic and readable (e.g., pretty-printed) where
     practical so files can be inspected or version-controlled by users.
   - Use atomic write patterns (write to temp file in the same directory, flush,
     rename) where appropriate to prevent partial/corrupted files on crash.

## Encrypted Secret Storage

2. **Runtime master key & encryption hygiene**
   - **Never** write plaintext secrets (API keys, bearer tokens, passwords,
     client secrets, private keys) to disk, temporary files, logs, or error
     messages.
   - **Never** persist the user's master key to disk. Obtain it at runtime and
     keep derived key material in memory only while the vault is unlocked.
   - Derive encryption keys from the master key using a vetted, memory-hard KDF
     with a unique random salt, and encrypt secrets with authenticated
     encryption (AEAD) using unique nonces per encryption operation. (Audit all
     crypto crates via `dependency-audit` before adoption.)
   - Clear sensitive key material and secret buffers from memory on drop/lock
     where supported, and redact secret values in custom `Debug` / `Display`
     implementations.

## Required AAA Tests & Spec Checks

3. **Verify edge cases with AAA tests**
   Ensure unit/integration tests cover:
   - Round-trip serialization/deserialization of non-secret data in JSON/XML.
   - Encrypting and decrypting secrets with the correct runtime master key.
   - Rejecting an incorrect master key cleanly without partial decryption.
   - Detecting tampered/corrupted ciphertext (authentication failure).
   - Asserting that raw secret strings never appear in serialized files on disk
     or in formatted `Debug` output.
   - Alignment with all relevant Given-When-Then specs in `specs/`.

4. **Honest security reporting**
   - Explicitly note any unverified cryptographic assumptions, pending threat
     model decisions, or OS-specific memory/file-permission limitations (e.g.,
     POSIX mode `0600` vs. Windows ACLs).
