# Feature: Workspace UI State, Vault Lifecycle & Tree Filtering

**Area:** ui  
**Status:** Active

## Context

`hopper-ui` isolates workspace state transitions, vault access guardrails, tree search/filtering, explicit dirty-draft editing, secret masking, and active environment selection in a framework-agnostic state module (`hopper_ui::state`) so all UX rules are verified by deterministic AAA unit tests independent of the `egui` renderer.

## Scenarios

### UI-001: Opening a folder without vault.json enters NoVault mode and gates secret writes behind lazy initialization

- **Given** an existing directory with no `vault.json` file
- **When** the workspace controller opens the directory
- **Then** vault status is `NoVault`, non-secret mutations (creating collections, folders, requests, and plain variables) are allowed, and attempting to save a secret signals that vault initialization is required

### UI-002: Opening a folder with vault.json starts in LockedReadOnly mode and rejects mutations until unlocked

- **Given** a workspace directory containing an initialized `vault.json` and a saved collection
- **When** the workspace controller opens the directory, attempts a mutation while locked, submits an invalid master key, and then submits the valid master key
- **Then** initial status is `LockedReadOnly`, mutations and secret reveals are rejected while locked, the wrong key leaves status `LockedReadOnly` with an error, and the valid key transitions status to `Unlocked` enabling mutations

### UI-003: Locking or switching workspaces clears unlocked key state and resets all unmasked secret previews

- **Given** an unlocked workspace with a secret variable currently unmasked in UI state
- **When** the user locks the vault (or switches to another workspace folder)
- **Then** the vault is locked, unmasked secret tracking is cleared, and no cached decrypted secret remains in UI state

### UI-004: Tree search filters by title, description, or URL and clears cleanly

- **Given** collections containing folders and requests with distinct titles, descriptions, and URLs
- **When** a search query is applied matching a request URL, a description, or an unmatched term, and then cleared
- **Then** only matching items and their ancestor containers are returned, unmatched queries yield an empty tree, and clearing restores every collection, folder, and request

### UI-005: Editing an open request tracks a dirty draft until explicitly saved or discarded

- **Given** an open workspace with a saved request selected in the editor
- **When** the user modifies the request URL and headers in the editor draft without saving, and either discards or explicitly saves
- **Then** before saving the draft is marked dirty while persisted storage still holds the original request; discarding reverts the draft cleanly; and saving persists the updated request, increments collection revision, and clears the dirty flag

### UI-006: Saving secret environment variables and secret auth encrypts via WorkspaceService and masks by default

- **Given** an unlocked workspace with a collection and request
- **When** the user saves a secret environment variable and a secret Bearer token through the workspace controller
- **Then** the persisted collection JSON contains no plaintext secret values, secret entries are masked by default in UI state, and explicit unmasking decrypts and exposes the value only while unlocked

### UI-007: Active named environment selection cascades into pre-flight validation and request preparation

- **Given** a collection with a `Dev` named environment defining `base_url` and a request targeting `{{base_url}}/health`
- **When** no named environment is active vs. when `Dev` is selected as the active named environment for that collection
- **Then** pre-flight validation reports `MissingVariable { key: "base_url" }` with no active environment and succeeds with zero issues when `Dev` is active

### UI-008: Computed dirty state clears on manual revert, folder deletion prunes nested drafts, and secret auth saves increment revision once

- **Given** an unlocked workspace with a collection containing a folder and request
- **When** the user edits a request URL and reverts it manually, saves a request draft with a `NewSecret` Bearer token, and deletes a folder that contains a dirty nested request draft
- **Then** reverting the URL immediately returns `dirty_count() == 0`; saving a request with `NewSecret` auth increments collection `revision` by exactly `1`; and deleting the folder prunes nested folder/request drafts so `dirty_count()` drops back to `0`

### UI-009: Unsaved parent collection/folder NewSecret auth cascades on prepare and blank draft name preserves runtime edits

- **Given** an unlocked workspace with a collection, folder, and inheriting child request
- **When** the user configures an unsaved `NewSecret` Bearer token on the parent folder (or collection) and clears the child request's `name` while changing its URL, then calls `prepare_request` before saving
- **Then** the prepared request uses both the updated URL and the unsaved parent folder's `Authorization: Bearer ...` header

### UI-010: Response preview safely truncates multi-byte UTF-8, decodes ISO-8859-1 HTML as text, and caches formatted JSON

- **Given** three HTTP responses: (1) a >256 KiB UTF-8 payload with a multi-byte character straddling the 256 KiB boundary, (2) an `ISO-8859-1` HTML payload containing `0xA9` (`©`), and (3) a compact JSON response
- **When** `build_response_preview` prepares each response
- **Then** (1) truncates safely as non-binary text without error, (2) decodes `©` as non-binary text, and (3) produces a pretty-printed `pretty_preview`

### UI-011: Live URL preview cascades plain variables, masks secrets as `[SECRET]`, flags duplicate schemes, and failure trace redacts URL path/query secrets and secret headers

- **Given** a collection with base `base_url = "https://siemens-{{service}}{{?env}}.example.com"`, a `QA` named environment (`env = "-qa"`), a folder override (`service = "acekafka"`), and a secret variable `token`
- **When** previewing `{{base_url}}/health?t={{token}}` vs. `https://{{base_url}}/health` and building a `RequestAttemptSummary` from prepared requests containing a secret Authorization header, a query secret, and a URL path secret (`{{base_url}}/services/{{token}}`)
- **Then** the live preview resolves plain cascading layers (`https://siemens-acekafka-qa.example.com/health?t=[SECRET]`) without leaking the secret, warns on duplicate schemes (`https://https://...`), and `RequestAttemptSummary` redacts sensitive query values, path segments, and headers as `[REDACTED]`

### UI-012: Inline environment edits track dirty state, live-preview immediately, and persist/encrypt atomically on Save

- **Given** a workspace with a collection, a named `QA` environment, a folder override, and a request targeting `{{base_url}}/health`
- **When** the user edits environment variables inline inside `CollectionDraft` / `FolderDraft` (including adding a `NewSecret` variable), previews the request URL before saving, and then saves (or discards)
- **Then** unsaved environment edits immediately mark the draft dirty and update the live URL preview without touching disk; discarding reverts them cleanly; saving a `NewSecret` in `NoVault` returns `VaultNotInitialized`; and saving while unlocked encrypts secrets at rest and bumps `revision` once

### UI-013: Non-secret AppConfig deduplicates, caps, and persists recent workspaces without storing secrets

- **Given** a fresh `AppConfig` and a temporary config path
- **When** more than 8 workspace paths are recorded, an older path is re-opened, and the config is saved and reloaded
- **Then** the recent list is capped at 8, the re-opened workspace moves to index 0 without duplication, and `dark_mode` round-trips cleanly

### UI-014: Live URL preview appends calculated query parameters and saved active environments fall back cleanly when deleted

- **Given** a collection with a default `QA` environment, a `Dev` environment, and a request with enabled and disabled templated query parameters
- **When** previewing the request URL with active query parameters, and when applying saved `AppConfig::last_active_environments` containing (a) a valid environment ID and (b) a deleted environment ID
- **Then** the live URL preview includes only enabled expanded query parameters (with secrets masked), a valid saved environment ID is restored, and a deleted saved environment ID falls back cleanly to the collection's `default_environment_id`

### UI-015: Missing or corrupted vault.json blocks vault re-init until reset, warns about unreadable secrets, and preserves secret auth/env slots as unset

- **Given** a workspace containing a collection with an encrypted secret environment variable (`api_key`), an encrypted secret Bearer auth credential, and a request referencing `{{api_key}}`
- **When** (a) `vault.json` is deleted or (b) `vault.json` is corrupted with invalid JSON, the user attempts to initialize a new vault before resetting, and then runs `reset_vault_and_clear_secrets`
- **Then** collections still load for safe browsing with a non-empty `vault_warning()`, initializing a new vault while orphaned secrets exist is rejected, corrupted vaults enter read-only `CorruptedVault` status, and resetting deletes `vault.json`, resets `api_key` to unset (`Secret { value: None }`) and auth to `AuthValue::Secret(None)` so `validate_request` reports both `MissingVariable { key: "api_key" }` and `MissingSecretCredential { field: "auth:bearer.token" }`

### UI-016: Explicit Base Only overrides default env, shadowed parent secrets skip decryption, inline secret renames preserve Reveal, and deletion prunes revealed secrets

- **Given** an unlocked workspace with a collection having a default `Prod` named environment, a `Dev` environment overriding a Base encrypted secret `api_key` with a plain value, and a folder with a revealed secret
- **When** (a) the user explicitly selects `Base Only` (`None`), (b) locks the vault and prepares a request under `Dev`, (c) unlocks and renames `api_key` inline in the draft without saving and reveals it via `lookup_key()`, and (d) deletes the folder and then the collection
- **Then** (a) `Base Only` resolves against Base instead of falling back to `Prod`, (b) `prepare_request` under `Dev` succeeds while locked without trying to decrypt the shadowed Base secret, (c) renaming `api_key` inline still reveals the persisted ciphertext before saving, and (d) deleting the folder and collection prunes all associated `revealed_secrets`, `last_validation`, and `last_responses`

### UI-017: Exporting full HTTP traces in Markdown and JSON preserves timings, TLS, headers, and redirects while redacting secrets and Set-Cookie

- **Given** a completed HTTP `ExecutionOutcome::Success` (with TLS info, phase timings, a redirect hop, a `Set-Cookie` response header, a JSON body, and a redacted `RequestAttemptSummary`) and a failed `ExecutionOutcome::HttpFailed`
- **When** `format_outcome_trace` renders both outcomes in `TraceExportFormat::Markdown` and `TraceExportFormat::Json`
- **Then** both formats include sanitized request details, status, protocol, TLS metadata, phase timings, redirect hops, and response body, redact `Set-Cookie` and sensitive request values as `[REDACTED]`, and render failed attempts with error details and sanitized request metadata

### UI-018: WorkspaceController imports cURL and OpenAPI safely without plaintext secret leaks and exports redacted cURL

- **Given** a workspace in `NoVault` mode and subsequently in `Unlocked` mode
- **When** importing a cURL command carrying a literal Bearer token in `NoVault`, then unlocking the vault and importing the same cURL command, importing an OpenAPI collection with derived default environment, and exporting a request as cURL (including after editing an unsaved `NewSecret` auth draft)
- **Then** the `NoVault` import persists zero plaintext and leaves auth as `AuthValue::Secret(None)` with a warning; the `Unlocked` import encrypts the token into `AuthValue::Secret(Some(_))` with zero plaintext on disk; the OpenAPI import persists and activates its default environment; and `build_curl_export_preview` / `export_request_curl` generates POSIX, PowerShell (`curl.exe`), and Windows `cmd` commands expanding non-secret active env vars while keeping secrets `[REDACTED]` and reporting warnings for missing variables and redacted placeholders

### UI-019: WorkspaceController manages OAuth2 Client Credentials drafts, OIDC discovery application, inherited options, and vault-lock cache wiping

- **Given** an unlocked workspace with a collection having `verify_tls = false` in collection options, an environment variable `tenant = contoso`, and an inheriting child request
- **When** the user configures `AuthDraft::OAuth2ClientCredentials` on the collection with a `NewSecret` client secret, applies an `OidcDiscoveryDocument`, saves the collection, prepares the child request via `prepare_request_for_execution`, caches a token in `oauth2_cache()`, exports the request as cURL, and then calls `lock_vault()`
- **Then** OIDC discovery updates `token_url` and `client_auth`, saving encrypts `client_secret` with zero plaintext on disk, `prepare_request_for_execution` returns expanded `ResolvedOAuth2ClientCredentials` inheriting `verify_tls = false`, `cached_oauth2_token_info` reports the cached token, `export_request_curl` emits `Authorization: Bearer [REDACTED]`, and `lock_vault()` wipes all cached OAuth2 tokens from memory

### UI-020: AppConfig persists opt-in startup/privacy settings, caps and clears histories, and stores preview/trace byte limits

- **Given** an `AppConfig` with custom `reopen_last_workspace`, `remember_recent_workspaces`, `max_recent_workspaces`, `persist_search_history`, `max_search_history`, `inline_preview_limit_kib`, and `trace_body_limit_kib`
- **When** workspaces and search queries are recorded, saved, reloaded, and privacy flags are subsequently toggled off and normalized
- **Then** recent workspaces and saved search queries are capped to their configured limits, byte-limit helpers reflect the configured KiB caps, and disabling history flags clears stored entries cleanly

### UI-021: Duplicating requests/folders mints fresh IDs and the inline variable inspector reports cascading source layers without revealing secrets

- **Given** an unlocked workspace with a collection having Base variable `base_url = "https://{{service}}{{?env}}.example.com"`, Named environment `QA` setting `env = "-qa"` and encrypted secret `api_key`, a folder `Kafka` setting `service = "kafka"`, and a request referencing `{{base_url}}/health`, `{{api_key}}`, and `{{missing_var}}`
- **When** `inspect_request_variables`, `duplicate_request`, and `duplicate_folder` execute
- **Then** the inspector discovers both direct and nested placeholders with exact winning source layers (`Base Environment`, `Env: QA`, `Folder: Kafka`, `Unresolved`) while keeping `api_key` masked as `[SECRET]`; and duplicating requests and folders creates sibling copies with fresh unique IDs and `" (Copy)"` suffix

### UI-022: Command Palette generates context-aware create/switch/jump entries and ranks multi-token queries accurately

- **Given** a `WorkspaceController` with a collection containing named environments (`Dev`, `QA`), a selected folder `Kafka`, and a child request `Health endpoint`
- **When** `build_palette_entries` builds the command list and `filter_palette_entries` filters for `"new request"`, `"switch qa"`, and `"health"`
- **Then** `New HTTP Request` and `New Folder` target the active `Kafka` folder scope, `Switch Environment: QA` targets `QA`, and `Health endpoint` is ranked first for `"health"`

### UI-023: Collection-level Cookie Jar and vault-encrypted Proxy override persist safely and wipe runtime cookies on vault lock

- **Given** an unlocked workspace with a collection containing base variable `proxy_host = "proxy.internal:8443"` and an HTTP request
- **When** the user enables `cookie_jar_enabled` and configures `ProxyDraft::Manual` using `http://{{proxy_host}}` with a `NewSecret` proxy password, saves the collection, resolves the effective proxy (for Manual, Direct, and Inherit modes), stores a cookie in `cookie_jar()`, and then calls `lock_vault()`
- **Then** the saved collection JSON contains zero plaintext proxy password, `resolve_effective_proxy_for_request` expands `{{proxy_host}}` and decrypts the vault password for Manual while returning `None` for Direct and falling back to the app default for Inherit, and `lock_vault()` wipes all stored in-memory cookies

### UI-024: Opt-in manual update check compares SemVer tags, enforces HTTPS redirects, sanitizes release URLs, and exposes a Command Palette action

- **Given** a `WorkspaceController` and simulated GitHub Releases API responses covering a newer SemVer release, a pre-release progression (`alpha.2` to `alpha.10`), an up-to-date tag, a `404` (no releases yet), a `403` rate limit, an untrusted `html_url` outside Hopper's releases path, and an HTTPS-to-HTTP downgrade redirect
- **When** `check_latest_release`, `parse_github_latest_release`, `is_newer_version`, and `build_palette_entries` execute
- **Then** the Command Palette exposes `Check for Updates...`, `check_latest_release` queries only GitHub Releases on explicit invocation and rejects any non-HTTPS redirect hop, `is_newer_version` follows SemVer 2.0.0 numeric pre-release precedence, untrusted `html_url` values fall back to Hopper's official GitHub Releases URL, and `404` / `403` responses return clean non-panicking outcomes

### UI-025: Inline request assertions validate on save, enable ancestor Run Tests, run bottom-up, and clear results on vault lock

- **Given** an unlocked workspace with a collection containing a folder, a nested subfolder, and requests with and without inline assertions
- **When** the user adds an invalid assertion (`XmlPath` `/order/item[0]`) and attempts to save, then replaces it with valid status/JSONPath assertions, saves, checks `item_has_tests` across Request/Folder/Collection scopes, runs `collect_test_run_queue` + `run_inline_request_tests`, and finally calls `lock_vault()`
- **Then** invalid assertions are rejected on save, valid assertions persist cleanly, `item_has_tests` is `false` for empty items and `true` across Request/Folder/Collection ancestors containing assertions, `collect_test_run_queue` orders nested subfolder requests before parent/root requests, `run_inline_request_tests` produces an accurate `TestRunReport`, and `lock_vault()` clears cached `last_assertions` and `last_test_report`

### UI-026: Hopper Test DSL editor validates live, formats canonically, guards references on rename/delete, respects unsaved child drafts and dormant helpers, exposes Command Palette test runners, and runs multi-step suites

- **Given** an unlocked workspace with a collection containing a folder, a nested subfolder, named environments, and requests (`Create Account` and `Get Account`)
- **When** the user authors an unsaved dormant `define create_account(ctx)` helper on `Create Account`, immediately references it in an unsaved Folder DSL workflow (`when create_account` + `use 'Get Account'` + top-level `when`), formats via `format_draft_script`, saves dirty items bottom-up via `save_all_dirty` (including a dirty nested subfolder referenced by its parent folder), inspects Command Palette test commands, renames `Get Account` while the clean Folder tab is open, attempts to rename `create_account` or delete a referenced request/folder while a parent references it, and runs the suite via `prepare_collection_for_test_run` + `run_test_suite`
- **Then** unsaved child `define` helpers are immediately visible to parent `draft_script_diagnostics`, `format_draft_script`, and `item_has_tests`, a Request with only a dormant `define` helper reports `item_has_tests == false` while the Folder/Collection with a top-level `when` entrypoint reports `item_has_tests == true`, top-level `expect` in the Request DSL box is rejected in favor of the Assertions table, `save_all_dirty` persists nested folders deepest-first, renaming a referenced child request keeps clean open ancestor tabs clean and updates their displayed DSL names, renaming a referenced `define` helper or deleting a referenced request/folder is blocked pre-save with a clear diagnostic, the Command Palette exposes `Run Tests` for the selected item plus `Run All Tests` (`Base Only` and named environments), and `prepare_collection_for_test_run` + `run_test_suite` executes the multi-step workflow end-to-end with redacted secret reporting

### UI-027: Moving and deleting items performs impact analysis, destination-first cross-collection moves with UI re-keying, Force/Prune recovery, clean-script bypass, and Command Palette move/cleanup commands

- **Given** an unlocked workspace with two collections (`Accounts API` with a folder test referencing child requests plus a healthy sibling request, and `Archive API`), open tabs, and revealed secrets
- **When** the user inspects Command Palette commands for moving the active item, analyzes move and delete impacts, moves a request across collections (rejecting if dirty, then saving and moving cleanly), performs a Force Delete leaving a parent folder test broken, edits non-DSL fields on that broken folder and on an unrelated request, prepares and runs the full collection test suite, inspects the Command Palette for `Clean Up Broken Test References`, invokes `prune_broken_tests`, and reloads a workspace containing a simulated duplicate-ID crash copy across two collections
- **Then** cross-collection moves persist destination-first while re-keying open tabs, selection, drafts, and revealed secrets to the new `CollectionId` and refreshing clean open ancestor tabs without marking them dirty; Force Delete refreshes clean open ancestor tabs immediately without freezing non-DSL edits or unrelated saves (clean-script AST bypass + scoped delta validation); running the collection suite marks broken cases `Inconclusive` while healthy sibling tests still execute and pass; the Command Palette exposes `Move ...` when writable and `Clean Up Broken Test References` only when broken references exist; `prune_broken_tests` removes broken cases/entrypoints cleanly; and reloading duplicate IDs across collections surfaces a collision warning without clobbering surviving drafts on delete

### UI-028: LockedReadOnly workspace selectively runs public requests and marks secret-dependent tests Inconclusive

- **Given** a workspace in `LockedReadOnly` mode containing a collection with an encrypted base secret `admin_token`, a plain base variable `base_url`, a public request (`GET {{base_url}}/health`) with inline assertions, and a secret-referencing request (`GET {{base_url}}/admin` using `{{admin_token}}`) with inline assertions
- **When** the user collects an execution plan for the public request versus the secret request, and runs the collection test suite via `prepare_collection_for_test_run_with_diagnostics` + `run_test_suite` while the vault remains locked
- **Then** collecting the execution plan succeeds for the public request without decrypting `admin_token` and fails with `VaultError::Locked` for the secret request, and running the collection suite passes the public request test while reporting the secret-referencing test as `TestCaseStatus::Inconclusive` with zero HTTP calls sent to `/admin`

### UI-029: WorkspaceController manages JWT (HMAC) drafts, local signing/caching, fresh-per-request mode, cURL redaction, and vault-lock cache wiping

- **Given** an unlocked workspace with a collection containing an environment variable `tenant = contoso` and an inheriting child request
- **When** the user configures `AuthDraft::JwtHmac` on the collection with `HS256`, a `NewSecret` signing key, `iss = "https://{{tenant}}.local"`, `aud` with `audience_as_array = true`, typed `Text` and `Json` custom claims, saves the collection, refreshes/caches a JWT token via `refresh_jwt_token_for_scope`, inspects `cached_jwt_token_info`, executes the inheriting request via `collect_execution_plan` + `execute_resolved_plan` (verifying cached reuse vs. `fresh_token_per_request = true`), exports the request as cURL, clears the cached JWT, and finally calls `lock_vault()`
- **Then** saving encrypts the signing secret with zero plaintext or JWT on disk, `cached_jwt_token_info` reports the cached token's remaining TTL (and skips caching when `fresh_token_per_request = true`), executing the inheriting request injects a valid `Authorization: Bearer <jwt>` header, `export_request_curl` emits `Authorization: Bearer [REDACTED]`, and `lock_vault()` wipes all cached JWTs from memory
