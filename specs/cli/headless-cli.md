# Feature: Headless CLI (`hopper-cli`) — Read, Validate, Execute, Test, Import & Export

**Area:** cli  
**Status:** Active

## Context

`hopper-cli` provides a headless, cross-platform command-line interface over Hopper workspaces (`<collection-uuid>.json` files and optional `vault.json`) for CI/CD pipelines, terminal workflows, and AI coding agents. All outputs redact secrets, all `--format json` payloads include `"schema_version": 1`, and secrets are never accepted as CLI flags (`argv`).

## Scenarios

### CLI-001: Browsing a workspace lists collections, folders, requests with UUIDs, environments, runnable test counts, and warnings

- **Given** a Hopper workspace directory containing a valid collection with nested folders, HTTP requests (including inline assertions and dormant `define` helpers), named environments, a Force-broken test reference, and an additional malformed `<uuid>.json` file
- **When** the user runs `hopper-cli browse` in both `text` and `--format json` modes (with and without a collection filter)
- **Then** the command exits `0`, prints collection/folder/request names alongside HTTP methods, stable UUIDs, named environments, runnable test counts (excluding dormant helpers), broken-reference warnings, and the malformed file load warning without aborting healthy collections, and `--format json` emits valid JSON with `"schema_version": 1` on `stdout`

### CLI-002: Validating a workspace is strictly read-only and reports corrupt files, duplicate IDs, broken refs, DSL errors, and unresolved required variables

- **Given** a Hopper workspace directory containing (a) a clean collection, and (b) a workspace with a corrupt `<uuid>.json` file, a cross-collection duplicate Request ID, a broken test reference, and an unresolved required `{{missing_var}}` placeholder
- **When** the user runs `hopper-cli validate` (and `hopper-cli validate --strict`) against both workspaces in `text` and `--format json` modes
- **Then** the clean workspace exits `0` without modifying any file on disk, while the problematic workspace exits `1` reporting every error/warning with an explicit hint pointing to `hopper-cli tree prune --dry-run` for broken references and leaving every file on disk byte-for-byte unchanged

### CLI-003: Target selector resolution supports UUIDs, relative paths, current-scope prefixes, and slash-containing names while flagging ambiguities with exit code 2

- **Given** a workspace collection containing a root request `"Ping"`, a nested request `"Orders/Ping"`, and a request whose short name contains a slash (`"Orders/GET /orders"`)
- **When** the user targets requests by exact UUID, relative path (`"Orders/Ping"`), root disambiguator (`"./Ping"`), unique slash-containing short name (`"GET /orders"`), and ambiguous short name (`"Ping"`) in both `text` and `--format json` modes
- **Then** unambiguous selectors resolve to the exact target request, while the ambiguous `"Ping"` selector fails with exit code `2` and lists every candidate's relative path and UUID (in structured JSON `error.candidates` when `--format json` is active)

### CLI-004: Running a single request applies environment selection, proxy validation, selective locked-vault decryption, and secret redaction

- **Given** a workspace with a locked vault holding an encrypted base secret `admin_token`, a plain base variable `base_url` pointing to a local HTTP server, a default named environment overriding `env_tag`, a public request (`GET {{base_url}}/health`), and a secret request (`GET {{base_url}}/admin` using `{{admin_token}}`)
- **When** the user runs `hopper-cli run` against the public request (with default env and `--base-only`), against the secret request while locked, against the secret request with `HOPPER_MASTER_KEY`, and with an invalid proxy URL containing embedded `user:pass@` credentials
- **Then** the public request executes and exits `0` while locked (respecting `--base-only` vs default env) with redacted `text` / versioned `json` output, the secret request fails with exit `1` while locked and succeeds with exit `0` when unlocked via `HOPPER_MASTER_KEY` without ever printing `admin_token` to `stdout` or `stderr`, and `--proxy http://user:pass@proxy:8080` is rejected with exit `2`

### CLI-005: Running tests supports locked-vault Inconclusive degradation, CI fork-PR env handling, multi-environment runs, zero-test guard, and JUnit XML output

- **Given** a workspace with a vault initialized using a known master key and a collection containing a public request test, a secret-dependent multi-step test (whose step 1 calls `POST /charges`), named environments (`Dev`, `Staging`), and an unrelated request with no runnable tests
- **When** the user runs `hopper-cli test` (a) with `HOPPER_MASTER_KEY=""` (empty string as on GitHub Actions fork PRs), (b) with `HOPPER_MASTER_KEY=""` and `--allow-inconclusive` plus `--junit-output <nested/dir/junit.xml>`, (c) with an explicitly wrong key via `--master-key-file` or `--master-key-stdin`, (d) with a valid key via `--master-key-stdin` and `--all-envs`, and (e) targeting the request with zero runnable tests (with and without `--pass-with-no-tests`)
- **Then** (a) empty `HOPPER_MASTER_KEY=""` is treated as unset so the public test passes, the secret test is skipped pre-execution as `Inconclusive` with zero `POST /charges` calls, and exit code is `1`; (b) `--allow-inconclusive` exits `0`, prints readable logs to `stdout`, and atomically creates parent directories + valid XML-escaped JUnit XML mapping `Inconclusive` to `<skipped type="Inconclusive" .../>`; (c) a wrong explicit key fails fast with exit `1`; (d) valid `--master-key-stdin` with `--all-envs` runs and passes every environment cleanly (`exit 0`) with zero secrets in text, JSON, or JUnit XML; and (e) zero runnable tests exits `1` by default and `0` with `--pass-with-no-tests`

### CLI-006: Importing and exporting supports OpenAPI, cURL (file and stdin), secret-free Hopper JSON, and bounded remote HTTP URLs with vault safety

- **Given** a workspace in `NoVault`, `LockedReadOnly`, and `Unlocked` states, local OpenAPI YAML and cURL files (the cURL command carrying a literal Bearer token), and a local HTTP server serving an OpenAPI spec, an oversized payload exceeding 10 MiB, and an `https`-to-`http` downgrade or invalid `file://` URL
- **When** the user runs `hopper-cli import` (with `--dry-run`, from file, from `-` stdin, combining `-` with `--master-key-stdin`, and from local HTTP URLs) and `hopper-cli export`
- **Then** `--dry-run` previews without writing files; cURL import omits literal secrets with a warning in `NoVault`, rejects `LockedReadOnly` with exit `1`, and encrypts secrets into the vault when `Unlocked` with zero plaintext on disk; combining `import -` with `--master-key-stdin` exits `2`; remote HTTP import succeeds on valid specs while rejecting `file://` with exit `2` and oversized responses with exit `1`; and `hopper-cli export` emits a valid secret-free `.hopper.json` snapshot without leaking any encrypted secret values

### CLI-007: Collection, folder, and request authoring commands create, update, list, assert, and safely delete workspace items

- **Given** an empty Hopper workspace directory (and subsequently a workspace in `LockedReadOnly` mode)
- **When** the user runs `collection create`, `collection list`, `collection rename`, `folder add` (including nested `--parent`), `folder rename`, `request add` (with `--method`, `--url`, `--header`, `--body`), `request update`, `request assert add` (adding inline status/JSONPath assertions), and `folder delete` / `request delete` / `collection delete` (including `--dry-run`, blocking delete on referenced tests without `--force`/`--prune-broken`, and rejecting mutations when `LockedReadOnly`)
- **Then** every valid authoring operation persists cleanly to `<collection-uuid>.json` with deterministic `text` and versioned `--format json` output, deleting an item referenced by a parent test without `--force`/`--prune-broken` prints the `MutationImpact` report and exits `1` without writing disk, `--dry-run` previews without modifying files, and `LockedReadOnly` rejects mutations with exit `1`

### CLI-008: Environment management supports base, named, and folder override variables with secret-safe stdin encryption

- **Given** a workspace collection with an unlocked vault (and also tested in `NoVault` and `LockedReadOnly` states) and a child folder
- **When** the user runs `env list`, `env set` (plain base var, named environment creation/var, folder override var, and `--secret --value-stdin`), `env unset`, and `env default`, as well as attempting `env set --secret --value <plain>` (forbidden in `argv`), `env set --secret --value-stdin` combined with `--master-key-stdin`, and `env set --secret` in `NoVault` / `LockedReadOnly`
- **Then** plain variables and folder overrides persist cleanly and mask secrets in `env list` (`[SECRET]`), `--secret --value-stdin` encrypts into the vault with zero plaintext on disk and zero secret echoed to `stdout`/`stderr`, combining `--value-stdin` with `--master-key-stdin` exits `2`, passing a secret via `--value` is rejected with exit `2`, and `NoVault`/`LockedReadOnly` secret writes fail cleanly with exit `1`

### CLI-009: DSL script commands read, compile, validate, format, and save multi-step test scripts across scopes plus embedded `dsl-help`

- **Given** a workspace collection with a folder and child requests
- **When** the user runs `script set` via `--stdin` and `--file` on Request and Folder scopes, `script get`, `script check`, `script format`, `script set` with invalid DSL syntax, `script set` attempting to rename a `define` helper still referenced by a parent Folder, and `dsl-help` (in `text` and `--format json` modes)
- **Then** valid scripts compile and persist onto `<uuid>.json` preserving existing `TestCaseId`s across edits, `script get` outputs canonical DSL on `stdout`, `script check` validates without writing disk, invalid DSL syntax fails with exit `2` and line/column spans, breaking an upward parent reference fails pre-save with exit `1` without writing disk, and `dsl-help` prints the Hopper Test DSL quick reference cleanly

### CLI-010: Tree refactoring commands perform dry-run impact analysis, safe cross-collection moves, and deterministic broken-reference pruning

- **Given** an unlocked workspace with two collections (`Source` containing a Folder test referencing a child Request, and `Target` containing a destination Folder)
- **When** the user runs `tree move` with `--dry-run`, without `--force`/`--prune-broken` (blocked by broken reference), with `--force` (leaving the source parent test broken), and with `--prune-broken` (pruning only newly broken refs), followed by `tree prune --dry-run` and `tree prune`
- **Then** `--dry-run` prints `MutationImpact` (broken refs, env gaps, inheritance changes) without modifying disk; unforced breaking moves exit `1` without modifying disk; `--force` moves destination-first cleanly while leaving the broken reference detectable by `validate`; `tree prune --dry-run` previews exact removed cases/entrypoints without mutating disk; and `tree prune` removes broken references so `validate` returns exit `0`

### CLI-011: Vault commands report status, initialize with orphan-secret protection, and verify master keys without argv secrets

- **Given** an empty workspace (`NoVault`), a workspace containing an orphaned encrypted secret with `vault.json` deleted (`UI-015` scenario), and an initialized workspace
- **When** the user runs `vault status`, `vault init` (via `--master-key-stdin` and `--master-key-file`) against both the empty workspace and the orphan-secret workspace, `vault init` a second time against an already-initialized workspace, and `vault verify` with both a wrong key and the valid key
- **Then** `vault status` accurately reports `no_vault`, `locked_read_only`, `unlocked`, or `corrupted` (in `text` and versioned `json`); `vault init` writes `vault.json` cleanly in an empty workspace while refusing with exit `1` to overwrite an existing `vault.json` or initialize over orphaned encrypted secrets; and `vault verify` exits `0` on the valid master key and `1` on an incorrect key without ever printing the key

