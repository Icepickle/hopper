# ADR-0008: Headless CLI (`hopper-cli`) Architecture, Secret-Safe CI Execution, and Agent Ergonomics

**Status:** Proposed  
**Date:** 2027-01-01

## Context

Hopper's core domain, request execution pipeline, HTTP engine, importers, declarative Test DSL, tree mutation engine, secret vault, and JSON storage already live in headless library crates (`hopper-core`, `hopper-http`, `hopper-import`, `hopper-scripting`, `hopper-secrets`, `hopper-storage`). Adding a native headless CLI (`hopper-cli`) unlocks three high-value workflows without duplicating business logic:

1. **CI/CD test execution:** Running Hopper collections and multi-step declarative test suites in GitHub Actions, GitLab CI, Azure DevOps, or local pre-push checks with deterministic exit codes and JUnit XML reports.
2. **Terminal & automation ergonomics:** Browsing collections, validating workspace integrity, importing OpenAPI/cURL specs (from disk or URL), executing ad-hoc requests, and refactoring trees from the shell.
3. **AI-agent-friendly authoring & verification:** Giving AI coding agents a structured (`--format json`), dry-run-capable, secret-safe interface to inspect collections, author requests/environments/DSL scripts, validate references, and verify endpoints without fragile hand-editing of raw JSON files.

Key constraints carried forward from Hopper's invariants (`AGENTS.md`, [ADR-0002](./0002-environments-and-secret-vault.md), [ADR-0006](./0006-declarative-api-testing-and-dsl.md), [ADR-0007](./0007-tree-mutations-impact-analysis-and-spec-sync.md)):

- **Zero plaintext secrets** on disk, in process arguments (`argv`), in shell history, in logs, or in `text` / `json` / `junit` output.
- **100% workspace compatibility** with the desktop GUI (`hopper`): both binaries read and write the exact same `<collection-uuid>.json` files and `vault.json`.
- **Cross-platform (Linux & Windows)**, zero `unsafe`, strict `MIT OR Apache-2.0` direct dependencies.

---

## Decisions

### 1. Crate & Binary Topology (`crates/hopper-cli`)

- Add a dedicated workspace member **`crates/hopper-cli`** producing the **`hopper-cli`** binary, leaving **`hopper`** for the desktop GUI so both binaries can be installed side-by-side in `PATH` and distributed together in GitHub Releases.
- `hopper-cli` depends on `hopper-core`, `hopper-http`, `hopper-import`, `hopper-scripting`, `hopper-secrets`, and `hopper-storage`—**never** on `hopper-ui` or any graphics/windowing crate.
- **Candidate external dependencies** (direct licenses verified on `crates.io`; transitive trees to be verified via `cargo metadata` before committing `Cargo.toml` per `dependency-audit`):
  - **`clap`** (`4.6.x`, `MIT OR Apache-2.0`, `features = ["derive", "env"]`) — POSIX/GNU flag parsing, stacked subcommands, automatic root & per-subcommand `--help` / `--version`, typo suggestions, and environment-variable bindings.
  - **`rpassword`** (`8.0.x`, `Apache-2.0`) — cross-platform (Linux & Windows) hidden TTY master-key prompts with zero echo.
  - All other dependencies (`tokio`, `serde`, `serde_json`, `thiserror`, `uuid`, `url`, `zeroize`) reuse existing `[workspace.dependencies]`.

---

### 2. Workspace Model, Global Flags & Selector Resolution

- **Workspace-first storage model:** `hopper-cli` always operates on a Hopper workspace directory (`<uuid>.json` collections + optional `vault.json`), defaulting to the current working directory (`.`) and overridable globally via `-w / --workspace <dir>` (or `HOPPER_WORKSPACE`). External files (OpenAPI YAML/JSON, cURL, secret-free `.hopper.json`) enter and leave the workspace via `import` and `export`.
- **Standard POSIX / GNU flags & stacked subcommands:**
  - Use `--long` and single-letter `-s` flags everywhere (no single-dash multi-letter flags like `-as` or `-mk`).
  - Keep the highest-frequency daily/CI verbs at top level (`browse`, `validate`, `run`, `test`, `import`, `export`) and stack resource management under `<noun> <verb>` (`collection`, `folder`, `request`, `env`, `script`, `tree`, `vault`).
  - Global flags: `--workspace <dir>` (`-w`), `--format <text|json|junit>`, `--no-color` (also honoring the standard `NO_COLOR` env var), `--quiet` (`-q`).
- **Consistent target selector resolution** (reusing the `DSL-002` resolution semantics from `hopper-scripting`):
  - **Collections:** exact `CollectionId` UUID → exact unique Collection name.
  - **Folders & Requests:** exact UUID → exact relative path (`Orders/Create Order`) → `./Name` (root-level disambiguation) → unique short name (including slash-containing names such as `GET /orders`).
  - **Ambiguity handling:** If a short name matches multiple items, fail with exit code **`2`** and emit every matching item's relative path and UUID so both humans and AI agents can immediately disambiguate.

---

### 3. Runtime Master Key & Secret Input Policy (Zero `argv` Secrets)

- **Hard ban on secret CLI flags:** `hopper-cli` **must never** accept secrets as command-line arguments (no `-mk=<secret>`, no `--master-key <secret>`, no `--value <secret>` when setting `--secret` variables). Command-line arguments leak into shell history, OS process tables (`/proc/<pid>/cmdline`, Windows Task Manager / WMI), echoed CI logs, and AI agent transcripts.
- **Approved master-key input channels** (explicit flags are mutually exclusive; checked in precedence order):
  1. `--master-key-stdin` — reads a single line (stripping trailing `\r?\n`) from `stdin` into `Zeroizing<String>`. Cannot be combined with another `--stdin` payload flag (e.g., `script set --stdin` or `env set --value-stdin`) on the same invocation.
  2. `--master-key-file <path>` — reads a single trimmed line from a permission-restricted file (e.g., Docker/Kubernetes `/run/secrets/hopper_mk`) into `Zeroizing<String>`.
  3. `--ask-master-key` — prompts interactively on the TTY via `rpassword` with zero echo (fails cleanly with exit code `2` if stdin is not a TTY).
  4. `HOPPER_MASTER_KEY` environment variable — primary CI/CD channel (`${{ secrets.HOPPER_MASTER_KEY }}`).
- **Stateless vault lifecycle (no `hopper-cli lock`):** Because Hopper never writes master keys or unlocked session tokens to disk, every CLI invocation starts locked and zeroizes its derived key in memory on process exit. There is no persistent unlocked session to lock; vault management instead exposes `vault status`, `vault init`, and `vault verify`.
- **Vault state matrix:**
  - `vault.json` absent + no master key supplied → plaintext reads, execution, and plaintext mutations succeed; encrypting a new `--secret` requires `vault init` first.
  - `vault.json` present + no master key supplied → **Locked Read-Only** for mutations (matching `VaultStatus::LockedReadOnly`), while `browse`, `validate`, non-secret `run`, and `test` (with locked-vault `Inconclusive` degradation) still run cleanly.
  - `vault.json` present + **wrong** master key explicitly supplied → **fail fast** with exit code `1` (`incorrect master key`). Never silently fall back to locked mode when a user or CI job supplied a bad key.
  - `vault.json` corrupted → fail with a clear corruption diagnostic and exit code `1`.

---

### 4. Locked-Vault `Inconclusive` Test Degradation (Shared `hopper-scripting` Upgrade)

Inspection of `crates/hopper-scripting/src/runner.rs` revealed that `VaultError::Locked` currently records `TestCaseStatus::Failed`, and `CaseExecutionOutcome` tracks `passed: bool` instead of `status: TestCaseStatus`.

To support running test suites without a master key (e.g., locally without unlocking, or in untrusted fork Pull Requests in CI), **Slice 1 upgrades `hopper-scripting::runner`** (benefiting both `hopper-cli` and `hopper-ui`):

1. **Preserve `TestCaseStatus` through `CaseExecutionOutcome`:** Nested `when` calls that hit an inconclusive condition propagate `TestCaseStatus::Inconclusive` cleanly to the caller rather than collapsing into `Failed`.
2. **Pre-execution locked-vault reachability check (zero HTTP side effects):** When `!vault.is_unlocked()`, before executing an inline request or multi-step entrypoint, statically inspect whether the request or any reachable `use` / `when` callee requires an unshadowed `EncryptedSecret` (effective auth, effective collection proxy, or referenced template variable in the request/suite).
   - If a secret is required and not shadowed by an explicit runtime `with` override, mark the case **`TestCaseStatus::Inconclusive`** immediately with **zero HTTP requests sent** and an actionable message:
     > `vault is locked; provide HOPPER_MASTER_KEY, --master-key-stdin, --master-key-file, or --ask-master-key to run secret-dependent tests`
   - As defense-in-depth, any runtime `VaultError::Locked` encountered during resolution also maps to `TestCaseStatus::Inconclusive` with the same guidance.
3. **Non-secret sibling tests still execute:** Requests and workflows that only use plaintext variables and non-secret auth run normally and report `Passed` / `Failed` in the same `TestRunReport`.

---

### 5. Command Surface & Phased Delivery

#### Slice 1 — Read, Validate, Execute, Test, Import & Export (Immediate CI & Agent Value)

| Command | Purpose | Key Flags |
| --- | --- | --- |
| `browse [collection]` | Print workspace tree: collections, folders, requests (`METHOD Name (uuid)`), named envs, runnable test counts, broken-ref & load warnings | `--format text\|json` |
| `validate [collection]` | **Strictly read-only** workspace integrity lint: corrupt `<uuid>.json`, `vault.json` health, cross-collection duplicate IDs, broken test refs, static DSL / cycle validation, unresolved required `{{var}}` diagnostics. Prints an explicit hint pointing to `tree prune --dry-run` when broken refs exist | `--strict` (fail on warnings), `--format text\|json` |
| `run <request>` | Execute one saved request via `hopper-core::runner` and print redacted request summary, status, latency, headers, and body | `-c/--collection`, `-e/--env`, `--include-headers`, `--proxy <direct\|system\|url>`, `--format text\|json` |
| `test [target]` | Execute bottom-up test suites via `hopper-scripting::run_test_suite` at workspace, collection, folder, or request scope | `-c/--collection`, `-f/--folder`, `-r/--request`, `-e/--env <name>`, `--all-envs`, `--allow-inconclusive`, `--format text\|json\|junit`, `-o/--output <file>` |
| `import <source>` | Import OpenAPI 3.0/3.1, Swagger 2.0 (YAML/JSON), cURL, or secret-free `.hopper.json` from a local file or `http(s)://` URL into the workspace | `--name <name>`, `--source-format auto\|openapi\|curl\|hopper`, `--dry-run`, `--format text\|json` |
| `export <collection>` | Export a secret-free `.hopper.json` snapshot via `hopper-import` | `-o/--output <file>` (or stdout if omitted) |

**Remote URL Import Guardrails (`import https://...`):**
- Uses `hopper-http` (`HyperHttpExecutor`) with explicit `http` / `https` scheme validation only (rejects `file://` or unknown schemes).
- Enforces a bounded download size cap (10 MiB), bounded redirect hops (max 5), and a finite timeout (30 s).
- Never attaches workspace cookies, collection auth headers, or vault secrets to spec fetches.

#### Slice 2 — Authoring, DSL Scripting, Environments, Tree Refactoring & Vault

| Command | Purpose | Key Flags |
| --- | --- | --- |
| `collection create \| rename \| delete \| list` | Manage collections in the workspace | `--dry-run`, `--yes` |
| `folder add \| rename \| delete` | Manage folders (including nested `--parent`) | `-c/--collection`, `--parent <folder>`, `--dry-run`, `--force`, `--prune-broken` |
| `request add \| update \| delete \| assert add` | Author & update requests and inline assertions | `-c/--collection`, `-f/--folder`, `-X/--method`, `--url`, `-H/--header`, `--body`, `--body-file`, `--dry-run`, `--force`, `--prune-broken` |
| `env list \| set \| unset \| default` | Manage Base, Named, and Folder Override variables | `-c/--collection`, `-e/--env <name>`, `-f/--folder`, `--value <plain>`, `--secret` + (`--value-stdin` \| `--ask-value`) |
| `script get \| set \| check \| format` | Read, compile/validate, format, and save full multi-step Hopper Test DSL scripts on any Request, Folder, or Collection | `--file <path>`, `--stdin` |
| `tree move <node> --to <dest>` | Move a Request or Folder within or across collections via `hopper-core::tree_ops` with destination-first atomic writes and full `MutationImpact` preview | `--dry-run`, `--force`, `--prune-broken` |
| `tree prune [collection]` | Preview (`PrunePreview`) or remove broken test references via `hopper-core::tree_ops::prune_broken_test_references` | `--dry-run` |
| `vault status \| init \| verify` | Inspect vault status, initialize `vault.json`, or verify a master key | `--master-key-stdin`, `--master-key-file`, `--ask-master-key`, `HOPPER_MASTER_KEY` |
| `dsl-help` | Print an embedded quick reference for Hopper's Test DSL grammar & matchers (offline humans & AI agents) | `--format text\|json` |

**Why `validate` stays read-only while `tree prune` mutates:** Unlike whitespace auto-formatters, pruning removes entire `define` cases and top-level `when` entrypoints. Keeping `validate` strictly read-only guarantees CI gates, git hooks, and AI agent inspections never destroy user tests unexpectedly, while `validate` points directly to `hopper-cli tree prune --dry-run`.

---

### 6. Output Contracts (`stdout` / `stderr`, JSON, JUnit XML) & Exit Codes

- **Stream discipline:**
  - `stdout`: Pure primary output (formatted text, valid JSON when `--format json`, valid XML when `--format junit`, raw DSL for `script get`, raw JSON for `export` without `-o`).
  - `stderr`: Diagnostics, progress notices, usage errors, and interactive prompts.
- **Secret redaction:** Every output format (`text`, `json`, `junit`, and error messages) strictly reuses `hopper-core`'s redacted `RequestAttemptSummary`, `TestRunReport`, and `SecretText` types.
- **JUnit XML mapping (`test --format junit`):**
  - Root `<testsuites>` containing one `<testsuite name="<collection> [<env>]" tests="..." failures="..." skipped="..." time="...">` per executed `(collection, environment)` pair.
  - `TestCaseStatus::Passed` → `<testcase classname="..." name="..." time="..."/>`
  - `TestCaseStatus::Failed` → `<testcase ...><failure message="...">...</failure></testcase>`
  - `TestCaseStatus::Inconclusive` → `<testcase ...><skipped type="Inconclusive" message="..."/></testcase>` (renders distinctly from assertion failures in CI test summaries while still failing the exit code unless `--allow-inconclusive` is passed).
  - All XML text nodes and attributes are strictly XML-escaped (`&`, `<`, `>`, `"`, `'`) with control characters stripped.
- **Exit codes:**
  - **`0`** — Success (all checks valid; all tests passed, or zero failed cases when `--allow-inconclusive` is set).
  - **`1`** — Expected runtime/domain failure (assertion failure, inconclusive tests without `--allow-inconclusive`, `validate` errors, HTTP/network error, wrong/missing master key on a vault-required write, blocked move/delete without `--force`/`--prune-broken`, I/O or storage error).
  - **`2`** — CLI argument error, ambiguous selector, mutually-exclusive stdin conflict, or DSL syntax error.

---

### 7. GitHub Actions CI Integration Example

The following workflow illustrates the intended CI ergonomics—including strict validation, secret-safe master-key injection via `HOPPER_MASTER_KEY`, JUnit XML reporting, and graceful degradation on untrusted fork Pull Requests where repository secrets are unavailable:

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
        # Download from GitHub Releases or build from workspace cache
        run: |
          curl -fsSL https://github.com/Icepickle/hopper/releases/latest/download/hopper-cli-linux-x86_64.tar.gz \
            | tar -xz -C /usr/local/bin hopper-cli
          hopper-cli --version

      - name: Validate Hopper workspace integrity
        run: hopper-cli validate --workspace ./api-tests --strict

      - name: Run Hopper API test suites
        env:
          # Empty on external fork PRs; populated on internal branches & master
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
            --format junit \
            --output test-results/hopper-junit.xml \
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
| 1 | `test` runs with `vault.json` present and no master key supplied | Non-secret tests run normally; secret-dependent tests skip pre-execution with `Inconclusive` (zero HTTP side effects). Exit `1` (or `0` with `--allow-inconclusive`). | Supply `HOPPER_MASTER_KEY`, `--master-key-stdin`, `--master-key-file`, or `--ask-master-key`. |
| 2 | `test` / `run` / mutation runs with **wrong** master key supplied | Fails fast during vault unlock (`incorrect master key`). Exit `1`. | Correct the key or unset `HOPPER_MASTER_KEY` to run public tests only. |
| 3 | `--master-key-stdin` combined with `script set --stdin` or `env set --value-stdin` | Rejected up front before reading stdin. Exit `2`. | Supply the master key via `HOPPER_MASTER_KEY` or `--master-key-file` when piping a payload on stdin. |
| 4 | Target name matches multiple Requests or Folders (`use`/`run`/`test`/`move`) | Fails before execution with exit `2`, listing every matching relative path and UUID (structured list in `--format json`). | Re-run with the relative path (`Orders/Create Order`), `./Name`, or UUID. |
| 5 | Workspace contains one corrupt `<uuid>.json` file | `browse` and `validate` use `LocalCollectionStore::list_resilient()` so healthy collections still load while reporting the corrupt file path & error (`validate` exits `1`). | Fix or remove the malformed JSON file; healthy collections remain accessible. |
| 6 | Cross-collection duplicate Request/Folder/TestCase UUIDs exist (e.g., manual file copy or crash duplicate) | `validate` and `browse` surface `find_cross_collection_id_collisions` warnings (`validate` exits `1`). | Inspect both collections via `browse --json` and delete the unintended duplicate. |
| 7 | Remote `import https://...` returns >10 MiB, >5 redirects, times out, or uses non-HTTP(S) scheme | Aborts cleanly before parsing or writing any workspace files. Exit `1` (scheme error: exit `2`). | Download/inspect the spec locally or fix the URL. |
| 8 | Mutating command (`import`, `add`, `env set`, `tree move`, `tree prune`) runs while `vault.json` is locked | Rejected with `LockedReadOnly` error before modifying disk. Exit `1`. | Unlock via an approved master-key channel. |
| 9 | `tree move` or `delete` would break ancestor DSL tests and neither `--force` nor `--prune-broken` is passed | Prints the full `MutationImpact` report (affected scopes, cases, env gaps, inheritance changes) and aborts without writing disk. Exit `1`. | Inspect affected tests, or re-run with `--dry-run`, `--force`, or `--prune-broken`. |

---

### 9. Implementation Plan & Post-Implementation Deliverables

1. **Dependency Audit & Workspace Wiring:** Run `dependency-audit` on `clap` and `rpassword` (checking full transitive `cargo metadata` license allowlist) and register `crates/hopper-cli` in the root `Cargo.toml`.
2. **Spec-First Slice 1 (`specs/cli/headless-cli.md`):**
   - Author Given-When-Then specs (`CLI-001`–`CLI-006`) covering `browse`, `validate`, `run`, `test` (including locked-vault `Inconclusive` with zero HTTP side effects & `--allow-inconclusive`), `import` (local + HTTP mock server + SSRF/size guards) / `export`, and output formats (`text` / `json` / `junit`) + exit codes.
   - Upgrade `hopper-scripting::runner` for `VaultError::Locked` → `TestCaseStatus::Inconclusive` with pre-execution secret reachability checks.
   - Implement Slice 1 commands and black-box CLI integration tests mapped to `CLI-*` spec IDs.
3. **Spec-First Slice 2:**
   - Author Given-When-Then specs for `collection`/`folder`/`request` CRUD, `env` (including `--secret` via stdin), `script get/set/format/check`, `tree move`/`tree prune`, and `vault` subcommands.
   - Implement Slice 2 commands and black-box integration tests.
4. **Release Pipeline & Docs:**
   - Add `hopper-cli` release archives (Linux + Windows) to `.github/workflows/release.yml`.
   - Add a **reusable GitHub Actions CI sample** and a **Hopper CLI Authoring Skill** (for AI agents and contributors to browse, author, validate, and test Hopper workspaces safely using `hopper-cli`).
