---
name: spec-management
description: >-
  Defines how to author, organize, map to Rust tests, and resolve conflicts in
  Hopper's plain-Markdown Given-When-Then behavior specs under specs/. Use when
  creating specs, checking behavioral coverage, or handling a story that alters
  existing specified behavior.
---

# Spec Management (Given-When-Then)

Hopper captures observable system behavior in plain Markdown files under `specs/`
using **Given-When-Then** scenarios with **one-way traceability** from Rust
black-box integration tests (`crates/<crate>/tests/`) to stable Scenario IDs.

## Authoring a New Spec

1. Place the file under `specs/` using lowercase hyphenated names grouped by
   domain area when needed (e.g., `specs/requests/http-execution.md` or
   `specs/secrets/vault-locking.md`).
2. Follow the template in [spec-template.md](./resources/spec-template.md).
3. Give every scenario a stable, unique ID heading (`### <PREFIX>-<NNN>: ...`,
   e.g., `### REQ-001: ...`, `### SEC-002: ...`).
4. Keep `specs/` focused on **user-observable workflows and security invariants**
   rather than low-level internal helpers.
5. **Never** add reverse code references (such as `**Mapped tests:** ...`) inside
   `specs/*.md`; specs must remain refactor-proof product contracts.

## Mapping Rust Tests to Specs (One-Way Traceability)

- Spec-backed behavioral tests live in black-box crate integration test suites
  (`crates/<crate>/tests/specs.rs` + submodules), exercising only the crate's
  `pub` API surface.
- Internal white-box unit tests (e.g., tokenizers, parsers, slicing helpers)
  belong in `#[cfg(test)]` modules inside `src/` without requiring a spec entry.
- Reference the spec file path and Scenario ID in the integration test's doc
  comment and test name, structured using **AAA (Arrange-Act-Assert)**:
  ```rust
  /// Validates `specs/secrets/secret-vault.md` (SEC-001).
  #[tokio::test]
  async fn sec_001_initialize_unlock_and_round_trip_encryption() {
      // Arrange
      // Act
      // Assert
  }
  ```
- The automated traceability test (`spec_traceability` in `hopper-core`'s
  integration tests) scans every `### <PREFIX>-<NNN>:` heading across `specs/`
  and asserts that every Scenario ID is unique and referenced by at least one
  integration test under `crates/*/tests/`.

## Handling Spec Conflicts

When implementing a new story changes the outcome of an existing spec:

1. **Identify the exact conflict:** Cite the spec file, scenario ID, current
   expected outcome, and the new behavior introduced by the story.
2. **Determine intent:**
   - If the change is an **unintended regression**, fix the implementation so
     the existing spec and its tests continue to pass untouched.
   - If the story **intentionally alters behavior**, do not silently rewrite the
     spec. Present the proposed spec update to the user and confirm whether to
     update the spec or adjust the story implementation.
3. **Sync tests and specs together:** Once aligned, update the Markdown spec and
   its Rust integration test in the same change.

## Validation

- Confirm every scenario ID in `specs/` is unique and uses clear **Given / When / Then** clauses.
- Run `cargo test --workspace` and verify the automated `spec_traceability` check
  and all black-box integration tests pass.
