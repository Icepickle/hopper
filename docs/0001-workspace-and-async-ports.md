# ADR-0001: Multi-Crate Workspace, Native Async Ports, and JSON Collection Storage

**Status:** Accepted  
**Date:** 2026-12-22

## Context

Hopper is a cross-platform (Linux and Windows) native desktop API client built in Rust. We are taking a bottom-up, domain-first approach: establishing core domain models, async port traits, persistence, and encrypted secret handling with full test coverage before introducing a UI or CLI frontend.

We also anticipate supporting multiple storage backends over time:
1. `LocalStore` (local JSON files on disk)
2. `DbStore` (local or embedded database)
3. `TeamStore` (external sync service defined by a language-agnostic OpenAPI YAML + JSON Schema contract)

## Decisions

### 1. Multi-Crate Cargo Workspace

We organize the repository as a Cargo workspace under `crates/`:

- `hopper-core`: Pure domain models (`Collection`, `Folder`, `Request`, etc.), domain/port errors, async port traits (`CollectionStore`, and later `SecretVault`, `HttpExecutor`), and application workflows. Has **no** dependency on UI frameworks, filesystem/database drivers, or HTTP client libraries.
- `hopper-storage`: Local JSON implementation (`LocalCollectionStore`) and future storage/sync adapters (`DbStore`, `TeamStore` client) implementing `hopper-core` ports.
- `hopper-secrets`: Isolated crate for runtime master-key derivation (KDF), authenticated encryption (AEAD), and memory zeroization (implemented in Slice C).
- Future crates (`hopper-http`, `hopper-cli`, `hopper-ui`) depend inward on `hopper-core` and wire concrete adapters together.

### 2. Native `async` Port Traits + Enum Dispatch

- Pure domain constructors, validations, and data transformations remain **synchronous**.
- I/O boundary traits (`CollectionStore`, and future `SecretVault`, `HttpExecutor`) are **asynchronous** from day one so future `DbStore` and `TeamStore` implementations do not force signature rewrites across callers.
- Traits use native Rust RPITIT (`-> impl Future<Output = ...> + Send`) instead of macro-based `async-trait` boxing. Runtime backend selection (`LocalStore`, `DbStore`, `TeamStore`) will use explicit `enum` dispatch implementing the port trait.

### 3. One JSON File per Collection (`<uuid>.json`)

- `LocalCollectionStore` persists each collection as an individual pretty-printed JSON file named `<collection-uuid>.json` inside a workspace directory.
- Using UUID filenames avoids cross-platform filename issues (Windows reserved names and forbidden characters) and decouples file identity from user-editable collection names.
- Every persisted document includes an explicit `schema_version` field for deterministic format evolution and uses atomic temp-file write + persist/rename in the target directory.

### 4. External `TeamStore` Contract & Future Team Key Wrapping

- Any future external `TeamStore` service will be specified using **OpenAPI (YAML) + JSON Schema** rather than requiring external servers to consume a Rust crate.
- Encrypted secret envelopes stored inside collection/environment JSON remain opaque to storage backends. Multi-user sharing (`TeamStore` / shared `DbStore`) will require per-user asymmetric key pairs (wrapping per-collection symmetric keys with each member's public key and signing updates) rather than sharing a single personal master key—this will be designed when multi-user sync is scoped.

## Consequences

- **Positive:** Strict compile-time dependency boundaries, fast UI-free unit/spec tests, seamless addition of future CLI/UI frontends and storage backends.
- **Trade-off:** Async tests require an async test runtime (`tokio`), and enum dispatch requires adding a variant when introducing a new backend (explicit and compiler-checked).
