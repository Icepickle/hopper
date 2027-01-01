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
