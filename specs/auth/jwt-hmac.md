# Feature: Local HMAC-Signed JWT Authentication

**Area:** auth  
**Status:** Active

## Context

Hopper supports local HMAC-signed JWT authentication (`HS256`, `HS384`, `HS512`) with cascading inheritance across collections, folders, and requests. Signing secrets are encrypted at rest via `SecretVault` (or expanded from `{{env}}` templates), supporting both UTF-8 text and Base64-encoded key material. Generated JWTs are strictly ephemeral: they live only in zeroizing in-memory caches (never persisted to disk), are capped at a 20-minute lifetime (`1200s`), auto-refresh upon expiry or configuration changes, and support an opt-in per-request fresh-signing mode.

## Scenarios

### JWT-001: Signing HS256, HS384, and HS512 JWTs produces RFC 7519 tokens for UTF-8 and Base64 keys without exposing secrets in Debug output

- **Given** `ResolvedJwtHmacConfig` instances configured for `HS256`, `HS384`, and `HS512` using both `Utf8` and `Base64` secret encodings, registered claims (`iss`, `sub`, `aud`, `ttl_seconds`), and optional `nbf` and `jti` flags
- **When** `sign_jwt_hmac_at` signs each token at a fixed timestamp
- **Then** each output is a valid 3-part base64url JWT with matching header (`alg`, `typ = "JWT"`), payload claims (`iss`, `sub`, `aud`, `iat`, `exp = iat + ttl_seconds`, optional `nbf = iat`, optional UUID `jti`), and verified HMAC signature matching known test vectors, while `Debug` output of both config and signed token never reveals the signing secret or raw JWT

### JWT-002: Audience formatting, typed custom claims, template expansion, and pre-flight validation enforce claim and secret invariants

- **Given** `ResolvedAuth::JwtHmac` configurations covering single vs. comma-separated `aud` values (with `audience_as_array` both `false` and `true`), enabled and disabled custom claims in both `Text` and `Json` value modes (referencing `{{env}}` templates, arrays, numbers, and booleans), an invalid Base64 signing secret, a malformed `Json` custom claim, and an invalid TTL (`0` or `> 1200` seconds)
- **When** `expand_jwt_hmac_config` and `sign_jwt_hmac_at` run against the active environment
- **Then** a single `aud` emits a JSON string by default and a 1-element JSON array when `audience_as_array = true`, comma-separated `aud` emits a JSON array of trimmed strings, `Text` custom claims always emit JSON strings while `Json` claims emit parsed JSON values (disabled claims are omitted), and invalid Base64 secrets, malformed `Json` claim values, or out-of-range TTLs (`0` or `> 1200s`) fail pre-flight with `ValidationIssue` entries that never expose plaintext secrets

### JWT-003: In-memory JWT cache reuses valid tokens, respects fresh-per-request mode, auto-refreshes near expiry or on config changes, and wipes on clear

- **Given** a `JwtTokenCache` and a valid `ResolvedJwtHmacConfig`
- **When** `acquire_jwt_hmac_token_at` is called repeatedly within the token lifetime, then with `force_refresh = true`, then near expiry within the clock-skew margin, then after modifying a claim or signing secret, then with `fresh_token_per_request = true`, and finally after calling `cache.clear_all()`
- **Then** repeated calls within lifetime reuse the cached token without re-signing, forced refresh, near-expiry, config/secret changes, and `fresh_token_per_request = true` generate fresh tokens, and `clear_all()` removes and drops every cached token from memory

### JWT-004: WorkspaceService encrypts JWT signing secrets, cascades collection/folder JWT auth, and honors explicit Authorization overrides

- **Given** a `WorkspaceService` with an unlocked `SecretVault`, a collection configured with encrypted `AuthInput::JwtHmac` using `{{env}}` templates, an inheriting child request, and a second request defining an explicit `Authorization` header
- **When** the collection is persisted and `resolve_request_auth` / `prepare_request` run on both requests
- **Then** the persisted collection JSON contains neither the plaintext signing secret nor any generated JWT, `AuthValue::Secret(Some(_))` is stored and decrypted cleanly for the inheriting request, and the explicit `Authorization` header overrides JWT auth without generating a duplicate header

### JWT-005: Unified core runner signs, caches, injects, and redacts JWT HMAC tokens through ExecutionContext

- **Given** a persisted collection with encrypted `AuthInput::JwtHmac`, an `ExecutionContext`, and a `MockHttpExecutor`
- **When** `WorkspaceService::execute_request_in_context` runs twice on an inheriting request, then `clear_session_secrets()` is called, and the request runs a third time
- **Then** the first execution signs and caches a valid `Authorization: Bearer <jwt>` header, the second reuses the cached JWT, attempt summaries and traces redact `Authorization` as `[REDACTED]`, and `clear_session_secrets()` wipes the cached JWT so the third execution signs a new token
