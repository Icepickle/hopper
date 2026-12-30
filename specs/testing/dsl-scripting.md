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
