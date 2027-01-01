# Hopper Test DSL & Static Validation

## Overview

Hopper compiles a small, declarative, secret-taint-aware Test DSL (`hopper-scripting`) into the canonical `TestSuite` JSON AST stored on Collections, Folders, and Requests, and formats stored suites back into canonical DSL text.

---

### DSL-001: Lossless DSL parsing, AST compilation, canonical formatting, and ID preservation

- **Given** a Collection containing Requests and nested Folders with Request-, Folder-, and Collection-level Hopper Test DSL scripts covering `expect` (`code`, `contentType`, `size`, `duration`, `headers`, `json`, `xml`), `extract(<format>) ... [as <alias>]`, `define ... end`, `use`, `with`, `when ... as <alias>`, top-level `when` entrypoints, `return`, comments, and numeric/string/context expressions
- **When** each script is compiled via `compile_script`, formatted back to canonical DSL via `format_suite` (both before and after persisting onto the Collection), and re-compiled
- **Then** the compiled AST matches the expected `TestSuite` structure (preserving `ExtractBlock` format/alias), formatting and re-compiling produces an identical `TestSuite` without leaking raw UUIDs for unsaved local cases, and re-compiling an edited script with unchanged `define` case names preserves existing `TestCaseId`s so parent `when` references stay valid

### DSL-002: Downward-only scoping, ambiguity detection, and scope-rule enforcement

- **Given** a Collection with sibling folders (`Auth` and `Orders`), nested subfolders, a request whose name contains `'/'` (e.g., `GET /orders`), and identically named requests/cases across root and nested branches
- **When** scripts reference targets by friendly name, relative path, `./Name` current-scope prefix, or UUID—including upward/sibling targets, ambiguous short names, or Request-only statements (`expect` / `extract` / `with`) at Folder or Collection scope
- **Then** valid downward references (including slash-containing short names and `./Name`) resolve to their stable `RequestId` / `TestCaseId` and format/recompile losslessly, ambiguous short names fail with a diagnostic listing conflicting paths (`./Name` and relative paths), upward and sibling references (by name or UUID) are rejected statically, and Request-only statements at Folder or Collection scope are rejected with line/column spans

### DSL-003: Pre-flight rule validation, duplicate case detection, and static cycle checking

- **Given** DSL scripts and persisted collections containing direct (`a -> a`) or indirect (`a -> b -> a`) `when` recursion cycles, duplicate `define` names, empty `expect {}` blocks, duplicate singular `expect` fields, invalid `ctx` paths, reserved keywords used as user identifiers, out-of-scope persisted `inline_extractions`, 0-based XPath queries, malformed JSONPath queries, or invalid regex patterns
- **When** `compile_script` or `validate_collection_tests` runs
- **Then** all errors are reported statically before execution with descriptive diagnostics (including cycle chains and source line/column spans when compiled from DSL text)

### DSL-004: Multi-step chaining, short-circuit on failure, and end-to-end secret tainting

- **Given** a Folder test workflow invoking a Request-level `define` helper via `when` (both with default `ctx` merge and with `as <alias>` isolation), passing extracted values—including a `secret` JSON field—into subsequent `use <request> with { ... }` calls and assertions
- **When** `run_test_suite` executes both a passing multi-step flow and a flow whose nested `when` fails an `expect` rule (and a flow asserting against a secret `ctx` value that mismatches)
- **Then** returned values merge into `ctx` or `ctx.<alias>` cleanly and expand into subsequent requests via the 4th ephemeral runtime layer, a failed `expect` inside a `when` callee short-circuits immediately without running `return` or subsequent caller steps, and secret values extracted into `ctx` remain redacted (`[REDACTED]`) in serialized `TestRunReport` JSON and failed assertion diffs

### DSL-005: Bottom-up suite execution order and dormant helper skipping

- **Given** a Collection with nested subfolders, requests containing inline assertions and dormant `define` helpers (not called at top level), folder-level `when` entrypoints, and collection-level `when` entrypoints
- **When** `run_test_suite` executes at Collection scope
- **Then** execution runs strictly bottom-up (deepest subfolder requests → subfolder entrypoints → parent folder requests → parent folder entrypoints → collection root requests → collection entrypoints), dormant `define` helpers are not run standalone unless invoked by a `when` entrypoint, and the resulting `TestRunReport` records exact pass/fail case and assertion counts

### DSL-006: Broken test references mark affected cases Inconclusive with zero HTTP side effects while healthy sibling tests still run

- **Given** a Collection containing (a) a healthy Request with inline assertions, (b) a multi-step Folder entrypoint whose step 1 is a valid `use` HTTP request (`POST /charges`) and whose step 2 references a deleted `RequestId` (or calls a `when` helper with a broken reference), and (c) a legacy v1 serialized `TestCaseRunResult` JSON omitting `"status"`
- **When** `run_test_suite` executes at Collection scope and the legacy JSON is deserialized
- **Then** the healthy Request test executes and passes (`TestCaseStatus::Passed`), the broken multi-step Folder entrypoint is caught pre-execution and reported as `TestCaseStatus::Inconclusive` with zero HTTP requests sent for its step 1, `TestRunReport` records `inconclusive_cases == 1` with `all_passed() == false`, and legacy v1 `TestCaseRunResult` JSON deserializes cleanly with `effective_status()` derived from `passed`

### DSL-007: Locked-vault suite execution runs public and shadowed-secret tests while marking secret-dependent cases Inconclusive with zero HTTP side effects

- **Given** a Collection with a locked vault holding an encrypted base secret `api_key`, a plain base variable `base_url`, (a) a public Request with inline assertions referencing only `{{base_url}}`, (b) a Request with encrypted `AuthConfig::Bearer` and inline assertions, (c) a multi-step Folder entrypoint whose step 1 sends a public `POST /charges` request and whose step 2 calls a `when` helper (or `use` request) requiring the unshadowed `{{api_key}}` secret, and (d) a Folder entrypoint invoking a Request referencing `{{api_key}}` while shadowing it via `with { api_key: 'public-mock' }`
- **When** `run_test_suite` executes at Collection scope while the vault is locked
- **Then** the public Request and the shadowed-secret Folder entrypoint execute and pass (`TestCaseStatus::Passed`), the encrypted-auth Request and the unshadowed multi-step Folder entrypoint are caught pre-execution and reported as `TestCaseStatus::Inconclusive` with a vault-locked message and zero HTTP requests sent for `POST /charges`, and `TestRunReport` records exact passed and inconclusive counts with `all_passed() == false`
