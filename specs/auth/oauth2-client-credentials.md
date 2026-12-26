# Feature: OAuth2 Client Credentials & OIDC Discovery

**Area:** auth  
**Status:** Active

## Context

Hopper supports OAuth2 Client Credentials (`grant_type=client_credentials`) authentication with cascading inheritance across collections, folders, and requests, optional OpenID Connect Discovery (`/.well-known/openid-configuration`), and an in-memory-only zeroizing token cache. Client secrets are encrypted at rest via `SecretVault` (or referenced via `{{env}}` templates), while ephemeral access tokens never touch disk and are wiped on vault lock, workspace switch, or drop.

## Scenarios

### OAUTH-001: Client Credentials token exchange supports Basic Header and Request Body modes and redacts Debug output

- **Given** `ResolvedOAuth2ClientCredentials` configured with `BasicHeader` or `RequestBody` client authentication, a `scope`, and inherited `HttpExecutionOptions` (such as `verify_tls = false`)
- **When** `fetch_client_credentials_token` sends the `POST` token request through `HttpExecutor`
- **Then** `BasicHeader` URL-encodes `client_id` and `client_secret` per RFC 6749 §2.3.1 into a sensitive `Authorization: Basic ...` header, `RequestBody` sends them inside a sensitive `application/x-www-form-urlencoded` body, `follow_redirects` is forced `false`, `verify_tls` is inherited, `token_type` normalizes `"bearer"` to `"Bearer"`, and `Debug` output of both credentials and token never exposes secrets

### OAUTH-002: In-memory OAuth2 token cache reuses valid tokens, auto-refreshes within expiry skew, and wipes on clear

- **Given** an `OAuth2TokenCache` and an `HttpExecutor` returning sequential access tokens with long and short `expires_in` lifetimes
- **When** `acquire_client_credentials_token` is called repeatedly with `force_refresh = false`, then `force_refresh = true`, then again after receiving a token within the 30-second clock-skew margin, followed by `cache.clear_all()`
- **Then** valid tokens are served from memory without extra HTTP calls, forced refresh and near-expiry tokens trigger fresh token fetches, and `clear_all()` removes and drops every cached token

### OAUTH-003: OIDC Discovery normalizes issuer URLs and parses token endpoint and preferred client auth method

- **Given** an OIDC issuer URL (with or without a trailing slash) whose `/.well-known/openid-configuration` document advertises `token_endpoint` and `token_endpoint_auth_methods_supported`
- **When** `discover_oidc_configuration` executes
- **Then** the request targets `<issuer>/.well-known/openid-configuration`, parses `token_endpoint`, and selects the provider's preferred `OAuth2ClientAuthMethod`

### OAUTH-004: Token endpoint errors surface RFC 6749 error details without leaking client secrets

- **Given** a token endpoint responding with HTTP 401 and JSON `{"error":"invalid_client","error_description":"Client authentication failed"}`
- **When** `fetch_client_credentials_token` handles the failure
- **Then** it returns `OAuth2Error::TokenEndpointRejected` containing the status and error description and never includes the `client_secret` in the error message

### OAUTH-005: WorkspaceService encrypts OAuth2 client secrets, inherits collection OAuth2 onto requests, caches tokens, and honors explicit Authorization overrides

- **Given** a collection with encrypted `AuthInput::OAuth2ClientCredentials` using an environment-templated `token_url` (`https://login.example.com/{{tenant}}/oauth2/token`), an inheriting child request, and a second request with an explicit `Authorization` header
- **When** `execute_request_with_oauth2` runs twice on the inheriting request and once on the overriding request
- **Then** persisted collection JSON contains neither the `client_secret` nor any fetched `access_token`, the first request fetches and caches the Bearer token, the second request reuses the cached token with zero extra token calls, and the explicit `Authorization` request skips OAuth2 token acquisition completely
