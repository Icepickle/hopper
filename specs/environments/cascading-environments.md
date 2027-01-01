# Feature: Cascading Environments and Auth

**Area:** environments  
**Status:** Active

## Context

Collections can define multiple named environments (`Dev`, `Prod`, etc.), and folders can override specific keys. Environments support both plain values and encrypted secret values, with optional values (`None`) and per-entry enable flags.

## Scenarios

### ENV-001: Folder overrides cascade over the selected collection environment

- **Given** a collection with a `"Dev"` environment (`base_url = "https://dev.example.com"`, `timeout = "30"`) and nested folders `Payments` (`base_url = "https://payments.dev.example.com"`) → `V1` (`version = "v1"`)
- **When** the environment is resolved for folder `V1` using `"Dev"`
- **Then** `base_url` resolves to `"https://payments.dev.example.com"`, `timeout` is inherited as `"30"`, and `version` resolves to `"v1"`

### ENV-002: Disabled environment entries do not override parent values

- **Given** a collection environment defining `api_host = "https://api.example.com"` and a child folder with a disabled override for `api_host`
- **When** the environment is resolved for that folder
- **Then** `api_host` retains the parent value `"https://api.example.com"`

### ENV-003: Secret environment entries decrypt when unlocked and redact Debug output

- **Given** an unlocked `SecretVault` and a collection environment containing a secret entry `"api_key"` encrypted into an `EncryptedSecret`
- **When** the environment is resolved and formatted with `{:?}`
- **Then** resolving returns the decrypted `"api_key"` value via `expose()`, and formatting `ResolvedEnvironment` or `SecretText` with `Debug` never includes the raw secret string

### ENV-004: Resolving secret entries while the vault is locked fails cleanly

- **Given** a locked `SecretVault` and a collection environment containing an encrypted secret entry
- **When** the environment is resolved
- **Then** resolution returns `Err(EnvironmentError::Vault(VaultError::Locked))` without exposing any secret material

### ENV-005: WorkspaceService encrypts secret inputs before persisting via CollectionStore

- **Given** a `WorkspaceService` wired with `InMemoryCollectionStore` and an unlocked `SecretVault`
- **When** a caller sets a secret variable `"db_password"` on a collection environment and saves
- **Then** the persisted JSON in the store contains no plaintext `"db_password"` secret value and stores an `EncryptedSecret` envelope instead

### ENV-006: Collection base environment cascades under named environments and folder overrides

- **Given** a collection with a base environment (`baseUrl = "api"`, `timeout = "30"`), named environments `"Dev"` (`environment = "-dev"`) and `"Prod"` (no `environment` entry), and a `"Payments"` folder overriding `baseUrl = "payments"`
- **When** the environment is resolved for `"Payments"` under `"Dev"` and under `"Prod"`
- **Then** `"Dev"` resolves `baseUrl = "payments"`, `environment = "-dev"`, `timeout = "30"`, while `"Prod"` resolves `baseUrl = "payments"`, `timeout = "30"`, and omits `environment`

### ENV-007: Concurrent WorkspaceService mutations on the same collection do not lose updates

- **Given** a `WorkspaceService` with a persisted collection at revision `0`
- **When** two concurrent tasks update different variables in the same collection simultaneously
- **Then** both variables are present in the saved collection and `revision` increments cleanly by `2`

### ENV-008: Explicit Base Only selection bypasses collection default named environment

- **Given** a collection with base environment `host = "base.example.com"`, a default named environment `"Dev"` overriding `host = "dev.example.com"` and `env_tag = "dev"`, and a folder overriding `route = "/v1"`
- **When** the environment is resolved with `EnvironmentSelection::BaseOnly` versus `EnvironmentSelection::Default`
- **Then** `EnvironmentSelection::BaseOnly` resolves `host = "base.example.com"`, `route = "/v1"`, and omits `env_tag`, while `EnvironmentSelection::Default` resolves `host = "dev.example.com"`, `env_tag = "dev"`, and `route = "/v1"`

### ENV-009: Request plan resolution decrypts only referenced secrets selectively (transitively through plain variables)

- **Given** a collection with a locked vault holding an encrypted base secret `unused_secret`, an encrypted base secret `nested_secret`, a plain base variable `public_base = "https://public.example.com"`, a plain base variable `indirected = "Bearer {{nested_secret}}"`, a public request (`GET {{public_base}}/health`) that does not reference any secrets, and a second request whose header references `{{indirected}}`
- **When** request plans are resolved for both requests while the vault is locked and again after unlocking the vault
- **Then** while locked, resolving the public request succeeds without decrypting `unused_secret` or `nested_secret` (leaving them absent from the resolved plan), whereas resolving the second request fails with `VaultError::Locked` because `indirected` transitively references `nested_secret`; after unlocking, the second request decrypts `nested_secret` while still leaving `unused_secret` undecrypted in the resolved plan
