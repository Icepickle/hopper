# ADR-0008: Headless CLI (`hopper-cli`) Architecture, Secret-Safe CI Execution, and Agent Ergonomics

**Status:** Completed  
**Date:** 2027-01-01

## Context

Hopper's core domain, request execution pipeline, HTTP engine, importers, declarative Test DSL, tree mutation engine, secret vault, and JSON storage already live in headless library crates (`hopper-core`, `hopper-http`, `hopper-import`, `hopper-scripting`, `hopper-secrets`, `hopper-storage`). Adding a native headless CLI (`hopper-cli`) unlocks three high-value workflows without duplicating business logic:

1. **CI/CD test execution:** Running Hopper collections and multi-step declarative test suites in GitHub Actions, GitLab CI, Azure DevOps, or local pre-push checks with deterministic exit codes, readable console logs, and JUnit XML reports.
2. **Terminal & automation ergonomics:** Browsing collections, validating workspace integrity, importing OpenAPI/cURL specs (from disk, stdin, or URL), executing ad-hoc requests, and refactoring trees from the shell.
3. **AI-agent-friendly authoring & verification:** Giving AI coding agents a structured (`--format json` with `schema_version`), dry-run-capable, secret-safe interface to inspect collections, author requests/environments/DSL scripts, validate references, and verify endpoints without fragile hand-editing of raw JSON files.

Key constraints carried forward from Hopper's invariants (`AGENTS.md`, [ADR-0002](./0002-environments-and-secret-vault.md), [ADR-0006](./0006-declarative-api-testing-and-dsl.md), [ADR-0007](./0007-tree-mutations-impact-analysis-and-spec-sync.md)):

- **Zero plaintext secrets** on disk, in process arguments (`argv`), in shell history, in logs, or in `text` / `json` / `junit` output.
- **100% workspace compatibility** with the desktop GUI (`hopper`): both binaries read and write the exact same `<collection-uuid>.json` files and `vault.json`.
- **Cross-platform (Linux & Windows)**, zero `unsafe`, strict `MIT OR Apache-2.0` direct dependencies.

---

## Decisions

### 1. Crate & Binary Topology (`crates/hopper-cli`)

- Add a dedicated workspace member **`crates/hopper-cli`** producing the **`hopper-cli`** binary, leaving **`hopper`** (`hopper-ui`) for the desktop GUI so both binaries can be installed side-by-side in `PATH` and distributed together in GitHub Releases.
- `hopper-cli` depends on `hopper-core`, `hopper-http`, `hopper-import`, `hopper-scripting`, `hopper-secrets`, and `hopper-storage`—**never** on `hopper-ui` or any graphics/windowing crate.
- **Version parity with GitHub Releases:** Wire `option_env!("HOPPER_VERSION").unwrap_or(env!("CARGO_PKG_VERSION"))` into `clap`'s `#[command(version = ...)]` so `hopper-cli --version` always matches the tagged release version identically to `hopper-ui`.
- **Candidate external dependencies** (direct licenses verified on `crates.io`; transitive trees to be verified via `cargo metadata` before committing `Cargo.toml` per `dependency-audit`):
  - **`clap`** (`4.6.x`, `MIT OR Apache-2.0`, `features = ["derive"]` — `env` feature intentionally omitted so secrets are read directly into `Zeroizing<String>`) — POSIX/GNU flag parsing, stacked subcommands, automatic root & per-subcommand `--help` / `--version`, and typo suggestions.
  - **`rpassword`** (`8.0.x`, `Apache-2.0`) — cross-platform (Linux & Windows) hidden TTY master-key and secret-value prompts with zero echo.
  - All other dependencies (`tokio`, `serde`, `serde_json`, `thiserror`, `uuid`, `url`, `zeroize`) reuse existing `[workspace.dependencies]`.

---

### 2. Workspace Model, Global Settings Independence & Selector Resolution

- **Workspace-first storage model:** `hopper-cli` always operates on a Hopper workspace directory (`<uuid>.json` collections + optional `vault.json`), defaulting to the current working directory (`.`) and overridable globally via `-w / --workspace <dir>` (or `HOPPER_WORKSPACE`). External files (OpenAPI YAML/JSON, cURL, secret-free `.hopper.json`) enter and leave the workspace via `import` and `export`.
- **Decoupled from desktop `AppConfig` (deterministic CLI & CI behavior):**
  - `hopper-ui`'s OS config file (`crates/hopper-ui/src/config.rs`) mostly holds GUI-only preferences (dark mode, recent workspaces, search history, inline preview size) plus `GlobalProxyConfig` and `trace_body_limit_kib`.
  - `hopper-cli` intentionally does **not** implicitly read `hopper-ui`'s desktop `AppConfig`, ensuring CLI and CI behavior depends strictly on the workspace files, explicit flags, and standard environment variables.
  - **Proxy default & override:** On network commands (`run`, `test`, `import`), `hopper-cli` defaults `GlobalProxyConfig` to **`GlobalProxyMode::SystemEnv`** (standard CLI convention matching `curl`/`cargo`/`gh`: connects directly when `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY` are unset, and works out-of-the-box on corporate laptops and CI runners behind proxies). Users can override explicitly with `--proxy <direct|system|url>` and `--no-proxy <hosts>`, always validated via `GlobalProxyConfig::validate_settings` so embedded `user:pass@` credentials in `argv` are rejected.
- **Standard POSIX / GNU flags & stacked subcommands:**
  - Use `--long` and single-letter `-s` flags everywhere (no single-dash multi-letter flags like `-as` or `-mk`).
  - Keep the highest-frequency daily/CI verbs at top level (`browse`, `validate`, `run`, `test`, `import`, `export`) and stack resource management under `<noun> <verb>` (`collection`, `folder`, `request`, `env`, `script`, `tree`, `vault`).
  - **Global flags:** `-w / --workspace <dir>`, `--format <text|json>`, `--no-color` (also honoring `NO_COLOR`), `-q / --quiet`. (`junit` is scoped specifically to `test` via `--junit-output <file>` or `--format junit`—never accepted on non-test subcommands.)
- **Shared target selector resolution** (consistent with `hopper-scripting`'s `DSL-002` rules; share a pure selector resolver between `hopper-scripting` and `hopper-cli` to avoid drift):
  - **Collections:** exact `CollectionId` UUID → exact unique Collection name.
  - **Folders & Requests:** exact UUID → exact relative path (`Orders/Create Order`) → `./Name` (root-level disambiguation) → unique short name (including slash-containing names such as `GET /orders`).
  - **Ambiguity handling:** If a short name matches multiple items, fail with exit code **`2`** and emit every matching item's relative path and UUID (structured candidate list in `--format json`, readable list on `stderr` in `text` mode).

---

### 3. Runtime Master Key & Secret Input Policy (Zero `argv` Secrets)

- **Hard ban on secret CLI flags:** `hopper-cli` **must never** accept secrets as command-line arguments (no `-mk=<secret>`, no `--master-key <secret>`, no `--value <secret>` when setting `--secret` variables, and no `user:pass@` in `--proxy <url>`). Command-line arguments leak into shell history, OS process tables (`/proc/<pid>/cmdline`, Windows Task Manager / WMI), echoed CI logs, and AI agent transcripts.
- **Approved master-key input channels** (explicit flags are mutually exclusive; read directly into `Zeroizing<String>`—never into an unzeroized `clap` `String` field):
  1. `--master-key-stdin` — reads a single line (stripping trailing `\r?\n`) from `stdin` into `Zeroizing<String>`. Cannot be combined with another stdin payload flag (e.g., `import -`, `script set --stdin`, or `env set --value-stdin`) on the same invocation (exit `2`).
  2. `--master-key-file <path>` — reads a single trimmed line from a local file (e.g., Docker/Kubernetes `/run/secrets/hopper_mk`) into `Zeroizing<String>`.
  3. `--ask-master-key` — prompts interactively on the TTY via `rpassword` with zero echo (fails cleanly with exit code `2` if stdin is not a TTY).
  4. `HOPPER_MASTER_KEY` environment variable — read via `std::env::var` into `Zeroizing<String>`.
- **Empty-string handling (GitHub Actions fork-PR compatibility):**
  - An empty **`HOPPER_MASTER_KEY=""`** is treated as **unset** (because GitHub Actions sets `HOPPER_MASTER_KEY: ${{ secrets.HOPPER_MASTER_KEY }}` to `""` on external fork PRs).
  - An empty key supplied via an **explicit** flag (`--master-key-stdin`, `--master-key-file`, `--ask-master-key`) still **fails fast** with exit code `1`.
- **Stateless vault lifecycle (no `hopper-cli lock`):** Because Hopper never writes master keys or unlocked session tokens to disk, every CLI invocation starts locked and zeroizes its derived key in memory on process exit. Vault management exposes `vault status`, `vault init`, and `vault verify`.
- **Vault state & safety matrix:**
  - `vault.json` absent + no master key supplied → plaintext reads, execution, and plaintext mutations succeed; encrypting a new `--secret` requires `vault init` first.
  - `vault.json` present + no master key supplied → **Locked Read-Only** for mutations (matching `VaultStatus::LockedReadOnly`), while `browse`, `validate`, public `run`, and `test` (with locked-vault `Inconclusive` degradation) still run cleanly.
  - `vault.json` present + **wrong** master key supplied → **fail fast** with exit code `1` (`incorrect master key`). Never silently fall back to locked mode when a non-empty key was supplied.
  - `vault.json` corrupted → fail with a clear corruption diagnostic and exit code `1`.
  - **`vault init` orphan-secret guard (`UI-015` parity):** Refuses to overwrite an existing `vault.json` **and** refuses to initialize a new vault when collections in the workspace already contain encrypted secrets (`count_collection_encrypted_secrets > 0`), preventing silent permanent un-decryptability.

---

### 4. Demand-Driven Secret Decryption & Locked-Vault `Inconclusive` Degradation (Slice 1)

Codebase inspection uncovered two related gaps that **Slice 1 resolves in `hopper-core`, `hopper-scripting`, and `hopper-ui`** before adding `crates/hopper-cli`:

1. **Demand-driven secret decryption in `hopper-core`:**
   - Currently, `hopper-core::env::resolve_with_overrides` ([env.rs](../crates/hopper-core/src/env.rs)) eagerly decrypts **every** enabled, unshadowed `EnvironmentValue::Secret` in the active environment cascade (`Collection Base → Named Env → Folder Overrides`), even when a request never references that key. That would cause a single Base secret (e.g., `admin_api_key`) to trigger `VaultError::Locked` on a completely public endpoint (`GET {{base_url}}/health`), breaking public sibling tests and fork-PR CI runs.
   - **Fix:** Add selective/demand-driven decryption to `resolve_request_plan_with_overrides` (and `hopper-scripting::runner::resolve_env_for_template_expansion`), decrypting **only** secret keys actually referenced (directly or transitively via plain variables) by the request, effective auth, effective options, effective proxy, or inline/step assertions—while preserving eager `resolve_environment_for_*` semantics for existing `ENV-004` specs. (Bonus: reduces decrypted secret lifetime in RAM even when unlocked.)
2. **Locked-vault `Inconclusive` propagation & zero-side-effect pre-check in `hopper-scripting::runner`:**
   - Upgrade `CaseExecutionOutcome` to carry `status: TestCaseStatus` (instead of `passed: bool`) so `Inconclusive` propagates cleanly through nested `when` invocations.
   - When `!vault.is_unlocked()`, perform a **pre-execution locked-vault reachability check** before running an inline request or multi-step entrypoint:
     - Walk reachable `use` requests and `when` callees while **propagating static `with` override keys** (`entrypoint.with` → `when.with` → `use.with` / `TestStep::WithOverrides`) down the call graph so shadowed-secret workflows (e.g., `use 'Req' with { api_key: 'public-mock' }`, `TST-002`) still execute cleanly while locked.
     - Check effective `AuthConfig` (including OAuth2 `client_secret`), `ProxyConfig::Manual` (encrypted password and templated URL), `RequestOptionsOverrides` templates, and transitively referenced template variables across request fields and suite assertions/bindings.
     - If any unshadowed `EncryptedSecret` is required, mark the case **`TestCaseStatus::Inconclusive`** immediately with **zero HTTP requests sent** and an actionable hint:
       > `vault is locked; provide HOPPER_MASTER_KEY, --master-key-stdin, --master-key-file, or --ask-master-key to run secret-dependent tests`
   - As defense-in-depth, any runtime `VaultError::Locked` encountered during resolution also maps to `TestCaseStatus::Inconclusive` with the same message.
   - Non-secret sibling requests and tests in the same collection continue to execute normally and report `Passed` / `Failed`.

---

### 5. Command Surface & Phased Delivery

#### Slice 2 — `crates/hopper-cli` Read, Validate, Execute, Test, Import & Export (Immediate CI & Agent Value)

| Command | Purpose | Key Flags |
| --- | --- | --- |
| `browse [collection]` | Print workspace tree: collections, folders, requests (`METHOD Name (uuid)`), named envs, runnable test counts, broken-ref & load warnings | `--format text\|json` |
| `validate [collection]` | **Strictly read-only** workspace integrity lint: corrupt `<uuid>.json`, `vault.json` health, cross-collection duplicate IDs, broken test refs, static DSL / cycle validation, unresolved required `{{var}}` diagnostics. Prints an explicit hint pointing to `hopper-cli tree prune --dry-run` when broken refs exist | `--strict` (fail on warnings), `--format text\|json` |
| `run <request>` | Execute one saved request via `hopper-core::runner` and print redacted request summary, status, latency, headers, and body | `-c/--collection`, `-e/--env <name>` \| `--base-only`, `--include-headers`, `--proxy <direct\|system\|url>`, `--no-proxy <hosts>`, `--format text\|json` |
| `test` | Execute bottom-up test suites via `hopper-scripting::run_test_suite` at workspace, collection, folder, or request scope (explicit flags avoid positional collection-vs-folder ambiguity) | `-c/--collection <c>`, `-f/--folder <f>`, `-r/--request <r>`, `-e/--env <name>` \| `--base-only` \| `--all-envs`, `--allow-inconclusive`, `--pass-with-no-tests`, `--proxy <direct\|system\|url>`, `--no-proxy <hosts>`, `--format text\|json\|junit`, `--junit-output <file>`, `-o/--output <file>` |
| `import <source>` | Import OpenAPI 3.0/3.1, Swagger 2.0 (YAML/JSON), cURL, or secret-free `.hopper.json` from a local file, `-` (stdin, e.g., piping a cURL command without tokens in `argv`/disk), or `http(s)://` URL | `--name <name>`, `--source-format auto\|openapi\|curl\|hopper`, `--proxy <direct\|system\|url>`, `--no-proxy <hosts>`, `--dry-run`, `--format text\|json` |
| `export <collection>` | Export a secret-free `.hopper.json` snapshot via `hopper-import` | `-o/--output <file>` (or stdout if omitted) |

**Environment Selection Semantics (`run` & `test`):**
- `-e / --env <name>`, `--base-only`, and `--all-envs` (`test` only) are mutually exclusive:
  - Omitted → `EnvironmentSelection::Default` (uses each collection's default named environment, or Base Only if none is set).
  - `--base-only` → `EnvironmentSelection::BaseOnly` (ignores any default named environment).
  - `-e / --env <name>` → selects that named environment by name or UUID (errors if missing).
  - `--all-envs` (`test` only) → runs every named environment in collection order; if a collection has 0 named environments, runs `BaseOnly` once (matching `hopper-ui`'s Command Palette behavior).

**cURL Import Secret Handling (`UI-018` parity):**
- When importing cURL with literal credentials (`ParsedCurlRequest::extracted_secret_auth`):
  - **Vault unlocked:** encrypts extracted credentials into the vault before saving.
  - **`NoVault`:** leaves secret auth slots as `Secret(None)` and emits a warning on `stderr` / JSON `warnings` noting that credentials were omitted because no vault is initialized.
  - **`LockedReadOnly`:** rejects the import with exit code `1` before writing disk.

**Remote URL Import Guardrails (`import http(s)://...`):**
- Uses `hopper-http` (`HyperHttpExecutor`) with explicit `http` / `https` scheme validation only (rejects `file://` or unknown schemes with exit `2`).
- Sets **both** `with_max_wire_body_bytes(10 MiB)` and `with_max_decompressed_bytes(10 MiB)` to prevent decompression bombs, enforces max 5 redirects and a 30 s timeout, and rejects **`https → http` downgrade redirects** (matching `crates/hopper-ui/src/update.rs`).
- Intentionally **allows `localhost` / private network IPs** so developers can run `hopper-cli import http://localhost:8080/openapi.json` against local services.
- Never attaches workspace cookies, collection auth headers, or vault secrets to spec fetches.

#### Slice 3 — Authoring, DSL Scripting, Environments, Tree Refactoring & Vault

| Command | Purpose | Key Flags |
| --- | --- | --- |
| `collection create \| rename \| delete \| list` | Manage collections in the workspace | `--dry-run`, `--yes` |
| `folder add \| rename \| delete` | Manage folders (including nested `--parent`) | `-c/--collection`, `--parent <folder>`, `--dry-run`, `--force`, `--prune-broken` |
| `request add \| update \| delete \| assert add` | Author & update requests and inline assertions | `-c/--collection`, `-f/--folder`, `-X/--method`, `--url`, `-H/--header`, `--body`, `--body-file`, `--dry-run`, `--force`, `--prune-broken` |
| `env list \| set \| unset \| default` | Manage Base, Named, and Folder Override variables | `-c/--collection`, `-e/--env <name>`, `-f/--folder`, `--value <plain>`, `--secret` + (`--value-stdin` \| `--ask-value`) |
| `script get \| set \| check \| format` | Read, compile/validate, format, and save full multi-step Hopper Test DSL scripts on any Request, Folder, or Collection | `-c/--collection`, `-f/--folder`, `-r/--request`, `--file <path>`, `--stdin` |
| `tree move` | Move a Request or Folder within or across collections via `hopper-core::tree_ops` with destination-first atomic writes and full `MutationImpact` preview (separate destination flags safely handle slash-containing names) | `-c/--collection`, `-f/--folder` \| `-r/--request`, `--to-collection <col>`, `--to-folder <folder>`, `--dry-run`, `--force`, `--prune-broken` |
| `tree prune [collection]` | Preview (`PrunePreview`) or remove broken test references via `hopper-core::tree_ops::prune_broken_test_references` | `--dry-run` |
| `vault status \| init \| verify` | Inspect vault status, initialize `vault.json` (with orphan-secret guard), or verify a master key | `--master-key-stdin`, `--master-key-file`, `--ask-master-key`, `HOPPER_MASTER_KEY` |
| `dsl-help` | Print an embedded quick reference for Hopper's Test DSL grammar & matchers (offline humans & AI agents) | `--format text\|json` |

**Why `validate` stays read-only while `tree prune` mutates:** Unlike whitespace auto-formatters, pruning removes entire `define` cases and top-level `when` entrypoints. Keeping `validate` strictly read-only guarantees CI gates, git hooks, and AI agent inspections never destroy user tests unexpectedly, while `validate` points directly to `hopper-cli tree prune --dry-run`.

---

### 6. Output Contracts (`stdout` / `stderr`, JSON, JUnit XML) & Exit Codes

- **Stream discipline & atomic file outputs:**
  - `stdout`: Pure primary output (formatted text, valid JSON when `--format json`, valid XML when `--format junit`, raw DSL for `script get`, raw JSON for `export` without `-o`).
  - `stderr`: Diagnostics, warnings, progress notices, usage errors, and interactive prompts.
  - `-o / --output <file>` and `--junit-output <file>` automatically create missing parent directories and write atomically (temp file + rename).
  - **`--junit-output <file>`** on `test` allows emitting human-readable `text` (or `json`) to `stdout` for CI logs **and** writing the JUnit XML artifact in the same invocation.
- **Versioned JSON envelopes & structured errors (AI-agent stability):**
  - Top-level `--format json` outputs include `"schema_version": 1` (matching `TestRunReport::schema_version`).
  - When `--format json` is active and a command fails, emit a structured JSON error payload (`{ "schema_version": 1, "error": { "code": "...", "message": "...", "candidates": [...] } }`) so AI agents never need to regex-scrape plain text.
- **Secret redaction:** Every output format (`text`, `json`, `junit`, and error messages) strictly reuses `hopper-core`'s redacted `RequestAttemptSummary`, `TestRunReport`, and `SecretText` types.
- **JUnit XML mapping (`test --junit-output <file>` / `test --format junit`):**
  - Root `<testsuites>` containing one `<testsuite name="<collection> [<env>]" tests="..." failures="..." skipped="..." time="...">` per executed `(collection, environment)` pair.
  - `TestCaseStatus::Passed` → `<testcase classname="..." name="..." time="..."/>`
  - `TestCaseStatus::Failed` → `<testcase ...><failure message="...">...</failure></testcase>`
  - `TestCaseStatus::Inconclusive` → `<testcase ...><skipped type="Inconclusive" message="..."/></testcase>` (renders distinctly from assertion failures in CI test summaries while still failing the exit code unless `--allow-inconclusive` is passed).
  - All XML text nodes and attributes are strictly XML-escaped (`&`, `<`, `>`, `"`, `'`) with invalid XML control characters stripped.
- **Exit codes:**
  - **`0`** — Success (workspace valid; tests ran with ≥1 case and 0 failures, plus 0 inconclusive unless `--allow-inconclusive` is set; or 0 runnable tests with `--pass-with-no-tests`).
  - **`1`** — Expected runtime/domain failure (assertion failure, inconclusive tests without `--allow-inconclusive`, 0 runnable tests without `--pass-with-no-tests`, `validate` errors, HTTP/network error, wrong/missing master key on a vault-required write, blocked move/delete without `--force` / `--prune-broken`, I/O or storage error).
  - **`2`** — CLI argument error, unsupported `--format` for subcommand, ambiguous selector, mutually-exclusive stdin conflict, invalid import URL scheme, or DSL syntax error.

---

### 7. GitHub Actions CI Integration Example

The following workflow illustrates the intended CI ergonomics—strict validation, secret-safe master-key injection via `HOPPER_MASTER_KEY`, readable console output + JUnit XML artifact via `--junit-output`, and graceful degradation on untrusted fork Pull Requests where GitHub Actions sets `HOPPER_MASTER_KEY=""`:

```yaml
name: API Integration Tests

on:
  push:
    branches: [master]
  pull_request:

jobs:
  hopper-tests:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Install hopper-cli
        # Release tarball packages hopper-cli directly at archive root
        run: |
          curl -fsSL https://github.com/Icepickle/hopper/releases/latest/download/hopper-cli-linux-x86_64.tar.gz \
            | tar -xz -C /usr/local/bin hopper-cli
          hopper-cli --version

      - name: Validate Hopper workspace integrity
        run: hopper-cli validate --workspace ./api-tests --strict

      - name: Run Hopper API test suites
        env:
          # Empty string "" on external fork PRs (treated as unset); populated on internal branches & master
          HOPPER_MASTER_KEY: ${{ secrets.HOPPER_MASTER_KEY }}
        run: |
          EXTRA_ARGS=""
          if [ -z "$HOPPER_MASTER_KEY" ]; then
            # Fork PR: run all public tests, allow secret-dependent tests to report Inconclusive
            EXTRA_ARGS="--allow-inconclusive"
          fi
          hopper-cli test \
            --workspace ./api-tests \
            --env Staging \
            --junit-output test-results/hopper-junit.xml \
            $EXTRA_ARGS

      - name: Upload JUnit test report
        if: always()
        uses: actions/upload-artifact@v4
        with:
          name: hopper-test-results
          path: test-results/hopper-junit.xml
```

---

### 8. Failure Modes & Recovery Matrix

| # | Scenario | Behavior & Exit Code | Recovery Path |
| --- | --- | --- | --- |
| 1 | `test` runs with `vault.json` present and `HOPPER_MASTER_KEY` unset or `""` | Demand-driven decryption lets non-secret tests run normally; secret-dependent tests skip pre-execution with `Inconclusive` (zero HTTP side effects). Exit `1` (or `0` with `--allow-inconclusive`). | Supply `HOPPER_MASTER_KEY`, `--master-key-stdin`, `--master-key-file`, or `--ask-master-key`. |
| 2 | `test` / `run` / mutation runs with **wrong** master key supplied (or empty key via explicit flag) | Fails fast during vault unlock (`incorrect master key`). Exit `1`. | Correct the key or omit/unset it to run public tests only. |
| 3 | `--master-key-stdin` combined with `import -`, `script set --stdin`, or `env set --value-stdin` | Rejected up front before reading stdin. Exit `2`. | Supply the master key via `HOPPER_MASTER_KEY` or `--master-key-file` when piping a payload on stdin. |
| 4 | Target name matches multiple Requests or Folders (`run` / `test` / `script` / `tree move`) | Fails before execution with exit `2`, listing every matching relative path and UUID (structured list in `--format json`). | Re-run with the relative path (`Orders/Create Order`), `./Name`, or UUID. |
| 5 | Workspace contains one corrupt `<uuid>.json` file | `browse` and `validate` use `LocalCollectionStore::list_resilient()` so healthy collections still load while reporting the corrupt file path & error (`validate` exits `1`). | Fix or remove the malformed JSON file; healthy collections remain accessible. |
| 6 | Cross-collection duplicate Request/Folder/TestCase UUIDs exist (e.g., manual file copy or crash duplicate) | `validate` and `browse` surface `find_cross_collection_id_collisions` warnings (`validate` exits `1`). | Inspect both collections via `browse --format json` and delete the unintended duplicate. |
| 7 | Remote `import http(s)://...` returns >10 MiB (wire or decompressed), >5 redirects, downgrades `https → http`, times out, or uses non-HTTP(S) scheme | Aborts cleanly before parsing or writing any workspace files. Exit `1` (invalid scheme: exit `2`). | Download/inspect the spec locally or fix the URL. |
| 8 | Mutating command (`import`, `add`, `env set`, `tree move`, `tree prune`) runs while `vault.json` is locked | Rejected with `LockedReadOnly` error before modifying disk. Exit `1`. | Unlock via an approved master-key channel. |
| 9 | `tree move` or `delete` would break ancestor DSL tests and neither `--force` nor `--prune-broken` is passed | Prints the full `MutationImpact` report (affected scopes, cases, env gaps, inheritance changes) and aborts without writing disk. Exit `1`. | Inspect affected tests, or re-run with `--dry-run`, `--force`, or `--prune-broken`. |
| 10 | `test` matches 0 runnable tests (e.g., mistargeted `-f`/`-r` or dormant `define` helpers only) | Warns that 0 runnable tests were found and exits `1` (or `0` with `--pass-with-no-tests`). | Fix the target filter or pass `--pass-with-no-tests` explicitly. |
| 11 | `vault init` runs in a workspace with existing `vault.json` or pre-existing encrypted secrets | Aborts before writing `vault.json` (`UI-015` parity). Exit `1`. | Restore the original `vault.json` or remove orphaned encrypted secrets first. |

---

### 9. Implementation Plan (3 Slices) & Post-Implementation Deliverables

1. **Slice 1 — Core, Scripting & UI Foundations (Zero New Dependencies):**
   - Author Given-When-Then specs: `ENV-009` (`specs/environments/cascading-environments.md`), `DSL-007` (`specs/testing/dsl-scripting.md`), and `UI-028` (`specs/ui/workspace-ui.md`).
   - Implement demand-driven / selective secret decryption in `hopper-core` (`resolve_request_plan_with_overrides` + selective env helpers) and `hopper-ui` (`resolve_env_with_drafts`), decrypting only referenced secret keys (transitively through plain variables).
   - Upgrade `hopper-scripting::runner` to propagate `TestCaseStatus::Inconclusive` on `VaultError::Locked` with a zero-side-effect pre-execution secret-reachability check (including static `with` override shadowing).
2. **Slice 2 — `crates/hopper-cli` Read, Validate, Execute, Test, Import & Export:**
   - Run `dependency-audit` on `clap` and `rpassword` (verifying full transitive `cargo metadata` license allowlist) and register `crates/hopper-cli` in the root `Cargo.toml`.
   - Author Given-When-Then specs (`specs/cli/headless-cli.md`, `CLI-001`–`CLI-006`) covering `browse`, `validate`, `run`, `test` (`--all-envs`, `--base-only`, `--allow-inconclusive`, `--pass-with-no-tests`, `--junit-output`), `import` (file, `-` stdin, local HTTP mock server, wire/decompressed 10 MiB & `https → http` downgrade guards), `export`, versioned JSON envelopes, and exit codes.
   - Implement Slice 2 commands and black-box CLI integration tests mapped to `CLI-*` spec IDs.
3. **Slice 3 — Authoring, DSL Scripting, Tree Refactoring, Vault, Release & Agent Skill:**
   - Author Given-When-Then specs for `collection`/`folder`/`request` CRUD, `env` (`--secret` via stdin/TTY), `script get/set/format/check`, `tree move` / `tree prune`, `vault`, and `dsl-help`.
   - Implement Slice 3 commands and black-box integration tests.
   - Add `hopper-cli` release archives (`hopper-cli-linux-x86_64.tar.gz` with `hopper-cli` at archive root, plus `hopper-cli-windows-x86_64.zip`) to `.github/workflows/release.yml` with `HOPPER_VERSION` injected.
   - Add a **reusable GitHub Actions CI sample** and a **Hopper CLI Authoring Skill** teaching AI agents (and contributors) how to browse, author, validate, and test Hopper workspaces safely using `hopper-cli`.
