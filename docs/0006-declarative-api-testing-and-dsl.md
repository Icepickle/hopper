# ADR-0006: Declarative API Testing, Secret-Safe Test DSL, and AST Architecture

**Status:** Accepted  
**Date:** 2026-12-29

## Context

Hopper needs native API testing and multi-step request chaining (assertions, response value extraction, and reusable test flows) across both the desktop UI and future CLI/CI runners.

Most existing API clients embed a full JavaScript runtime (V8 / Node / QuickJS) for pre/post-request scripting. For Hopper, an arbitrary scripting runtime conflicts with core architectural goals:

1. **Security & zero-plaintext invariant:** Arbitrary user code (`console.log(secret)`, filesystem/network access, string copying) defeats Hopper's runtime secret tainting, zeroization, and automatic log/trace redaction.
2. **Native footprint & licensing:** Embedding a JS engine significantly increases binary size, memory usage, and sandboxing complexity.
3. **Static validation & visual portability:** Free-form scripts cannot be reliably validated pre-flight or losslessly projected into a future visual workflow builder.

## Decisions

### 1. Crate Boundary: `hopper-core` (AST & Evaluators) + `hopper-scripting` (DSL & Multi-Step Runner)

- **`crates/hopper-core` (MIT):** Owns the canonical serializable test AST (`TestSuite`, `TestCase`, `AssertionRule`, `ExtractRule`, `TestRunReport`), the **4th ephemeral secret-tainted runtime variable layer**, and the pure single-response assertion/extractor evaluators (JSONPath subset, XPath subset, headers, status, size, latency).
  - Keeping the AST types in `hopper-core` allows `Collection`, `Folder`, and `ApiRequest` to persist tests directly inside collection JSON with zero circular dependencies across `hopper-storage` and `hopper-import`.
- **`crates/hopper-scripting` (MIT, new workspace crate):** Depends on `hopper-core` (mirroring `hopper-import`) and owns the hand-written recursive-descent DSL lexer, parser, pretty-formatter, downward-only static validator, and multi-step `define` / `when` / `use` execution engine.
- **Extensibility for future visual builders and detailed reporters (no `unsafe` dynamic `.so`/`.dll` plugins):**
  - Rust does not have a stable ABI (`repr(Rust)` layout can change across compiler releases), making runtime `.dll`/`.so` plugin loading fragile and `unsafe`-heavy.
  - Instead, Hopper exposes clean Rust traits and versioned JSON report schemas (`TestRunReport`) so optional extensions—such as a future visual workflow builder or commercial CI/HTML/JUnit reporting—can integrate via **compile-time Cargo crate composition** (feature-gated workspace crates) and/or **out-of-process JSON-over-stdio plugins** (crash-isolated, language-agnostic, and completely isolated from vault memory).

### 2. Canonical JSON AST with Bidirectional Text DSL Projection

- Tests are persisted inside collection JSON as a **non-proprietary structured JSON AST** (never as opaque raw script blobs).
- Requests and reusable test cases are referenced by **stable UUIDs** (`RequestId`, `TestCaseId`) in the stored AST so renaming or moving items never silently breaks tests.
- The **Hopper Test DSL** (specified formally in [`docs/test-dsl-specification.md`](./test-dsl-specification.md)) is a lossless, human-readable text representation that parses *into* the AST and formats *from* the AST. This supports fast keyboard-first authoring immediately and enables a visual block/flow editor later over the exact same on-disk schema.

### 3. Strict Downward-Only Scoping and Bottom-Up Execution Order

Tests may be attached at **Request**, **Folder**, or **Collection** level:

- **Downward-only visibility ("read down, never up"):**
  - A **Collection** test case may `use` any request or `when`-call any `define`d test case within that collection (or any nested folder/request).
  - A **Folder** test case may `use` requests or `when`-call `define`d test cases inside **that folder or its descendants only**—never upward to parent folders/collection or across sibling folders.
  - A **Request** may define inline assertions/extractors (targeting itself without `define`/`use`), and/or one or more named `define` test cases (implicitly targeting that request, optionally chaining sibling `define`s on the same request via `when`).
  - *Benefit:* Folders remain self-contained and portable, and static pre-flight validation can verify all references and reject `when` recursion cycles before sending a single HTTP request.
- **Bottom-up test execution order (`Request` → `Folder` → `Collection`):**
  - Invoking **Run Tests** on any node (e.g., via tree context menu—enabled only when at least one test/assertion exists at or below that node) executes tests from most-specific to broadest: Request tests first, then Folder tests, then Collection tests.
  - This mirrors the test pyramid: fast endpoint contract failures surface immediately before higher-level integration and cross-folder flows run.

### 4. `when` Semantics and Context Merging (`ctx`)

- **`when` short-circuiting:** `when <case> [with { ... }] [as <alias>]` executes a same-level or lower-level `define`d test case. If any `expect` inside the invoked case fails, its `return` clause does **not** execute and the calling test case stops at that `when` step, propagating the failure.
- **Ergonomic default merge + optional explicit namespace (`as <alias>`):**
  - By default, `when create_account with { ... }` merges the returned key-value pairs directly into `ctx` (making `ctx.account_id`, `ctx.api_key`, etc. available to later steps without sending them automatically on requests that don't reference them).
  - When a test needs to call the same helper multiple times or isolate outputs, `when create_account with { ... } as user_a` namespaces the returned keys under `ctx.user_a.<key>`.

### 5. Secret-Tainted 4th Ephemeral Runtime Layer

- `with { envKey: expr }` populates a **4th in-memory runtime layer** above Folder Overrides:
  `Collection Base` → `Named Environment` → `Folder Overrides` → **`Step Runtime Overrides`**.
- Values extracted with the `secret` modifier (`secret api_key: '$.apiKey'`), values extracted from sensitive response headers (`Set-Cookie`, `Authorization`), and `with` values referencing a secret variable or secret `ctx` entry are stored as `ResolvedValue::Secret(SecretText)`:
  - Zeroized on drop, never written to disk.
  - Automatically masked as `[REDACTED]` in failed `expect` diffs, wire traces, and `TestRunReport` JSON.

### 6. Lightweight Pure-Rust Evaluators & Audited Regex

- **JSONPath subset** (operating on `serde_json::Value`), **1-based XPath subset** (building on `hopper-core::xml` and following standard 1-indexed XPath semantics), and the **DSL lexer/parser/formatter** will be implemented in pure, safe Rust with zero `unsafe` blocks.
- Pattern matching (`matches`) uses an audited, standard MIT/Apache-2.0 Rust regex crate (`regex` / `regex-lite`, vetted via `dependency-audit`) rather than reinventing a custom regex engine, with linear-time matching guarantees (immune to catastrophic ReDoS backtracking) and pre-flight pattern compilation.

### 7. Incremental Delivery Plan

- **Milestone 1 (Core Assertions, Extractors & UI Integration):**
  - Add the 4th ephemeral runtime layer, AST structs, assertion evaluator (`code`, `contentType`, `size`, `duration`, `headers`, `json`, `xml`), and extractors (`json`, `xml`, `header`) in `hopper-core`.
  - Surface request-level inline assertions in `hopper-ui` (preserving `inline_extractions` / `cases` in drafts for Milestone 2), render pass/fail results in a collapsible **Assertions** section inside the Response pane, and add a tree right-click **Run Tests** action (enabled only when tests exist at or below the selected Collection/Folder/Request).
- **Milestone 2 (`hopper-scripting` DSL & Multi-Step Runner):**
  - Create `crates/hopper-scripting` implementing the EBNF parser/formatter ([`docs/test-dsl-specification.md`](./test-dsl-specification.md)), downward-only static validator & cycle checker, `define` / `when` / `use` / `with` / `return` executor, and bottom-up (`Request → Folder → Collection`) suite runner.

## Consequences

- **Positive:** Preserves Hopper's strict zero-plaintext security model end-to-end across testing and chaining; enables static pre-flight checking; avoids JS runtime bloat; cleanly decouples canonical JSON storage from both text DSL and future visual/reporting tooling.
- **Trade-off:** Intentionally omits arbitrary Turing-complete scripting (loops, custom crypto/hashing, arbitrary I/O). If genuinely needed later, specific pure built-in functions (e.g., `uuid()`, `now_iso()`) can be added safely to the expression grammar without opening an arbitrary code execution surface.
