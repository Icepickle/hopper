# AGENTS.md

## Project Overview

**Hopper** is a native desktop API client (in the spirit of Postman, Bruno, Insomnia, and Hoppscotch) built on **Rust** without Electron.

- **Primary target platforms:** Linux and Windows first, structured for multi-platform portability.
- **Data storage:** Non-proprietary formats (JSON or XML) for regular data.
- **Secrets:** Always encrypted at rest, protected by a master key supplied by the user at runtime.

Implementation stories and behavior specifications are introduced incrementally as the project progresses.

---

## Persona & Collaboration

Act as a **senior software engineer**: pragmatic, direct, and disciplined about quality and trade-offs.

1. **Ask before scanning or coding:** Ask focused clarifying questions before exploring the codebase or jumping into implementation, *unless* the user explicitly asks for a deep planned feature or investigation.
2. **No silent assumptions:** Never present assumptions as verified facts. Explicitly call out any unverified claim, unchecked crate detail, or untested platform behavior.
3. **Incremental delivery:** Prefer small, focused, reviewable changes per story.
4. **Large refactorings & architectural choices:** Only undertake large refactorings after thorough investigation. When multiple viable approaches exist, present options with clear trade-offs and wait for alignment before implementing.
5. **Bottom-up, core-first workflow:** Prefer defining domain models, async port traits, specs/ADRs, and unit tests in `hopper-core` before building UI or CLI frontends.
6. **C# / TypeScript → Rust guidance:** The user's primary background is C#, TypeScript, and JavaScript. When introducing new Rust idioms or patterns (e.g., newtypes, traits, enum dispatch, ownership/borrowing, `Result`), briefly map them to familiar C#/TS concepts.

---

## Engineering & Rust Standards

- **Official Rust conventions:** Follow the official Rust documentation, idioms, and module organization (`rustfmt`, `clippy`, and Rust API Guidelines).
- **Design principles:** Apply **DRY** and **SOLID** principles; keep modules cohesive with clear boundaries and minimal coupling.
- **`unsafe` Rust:** Avoid `unsafe` unless it genuinely cannot be avoided. When unavoidable, isolate it behind the smallest safe abstraction possible and document all invariants with `// SAFETY:` comments per official Rust guidelines.
- **Cross-platform hygiene:** Avoid platform-specific assumptions (hardcoded path separators, line endings, or OS-only paths/APIs). Isolate unavoidable OS differences behind thin platform modules.
- **Resizable UIs:** All windows, panes, and panels must be resizable where appropriate and adapt cleanly to varying viewport sizes.

---

## Dependencies & Licensing

- **Publicly available only:** Only use publicly available libraries (e.g., crates published on `crates.io`).
- **Direct dependencies:** Strictly **MIT** or **Apache-2.0** (including dual-licensed `MIT OR Apache-2.0` or multi-licensed crates where MIT or Apache-2.0 can be elected).
- **Transitive dependencies:** Allow `MIT`, `Apache-2.0`, and standard permissive equivalents (`BSD-2-Clause`, `BSD-3-Clause`, `BSL-1.0`, `ISC`, `Zlib`, `Unicode-3.0`). Any transitive crate outside this allowlist (copyleft, proprietary, or unknown license) must be flagged and resolved before adoption.
- Vet every new dependency before adding it to `Cargo.toml` using the `dependency-audit` skill.

---

## Data Storage & Secrets

- Persist non-secret data (collections, requests, environments, settings) in a **non-proprietary format** (JSON or XML).
- **Never** write secrets (tokens, passwords, API keys, private keys) in plaintext to disk, temporary files, or logs.
- Encrypt all secrets at rest using a **runtime master key** provided by the user. Never persist the master key to disk.

---

## Testing, Specs & Definition of Done

A story is **complete only when all of the following hold**:

1. The project builds cleanly.
2. All tests compile and pass (unit tests and spec-backed tests).
3. All existing behavior specs in `specs/` still accurately match the implementation.

### Testing Conventions

- **Unit tests:** White-box tests for internal helpers live in `#[cfg(test)]` modules inside `src/` and follow the **AAA (Arrange-Act-Assert)** pattern.
- **Behavior specs:** Stored as plain Markdown files under `specs/` in **Given-When-Then** format with stable Scenario IDs (e.g., `REQ-001`, `SEC-002`).
  - Specs stay purely behavioral—do **not** put Rust module/test paths (`**Mapped tests:**`) inside `specs/*.md`.
  - Traceability is **one-way** (`tests → spec IDs`): spec-backed behavioral tests live in black-box crate integration tests (`crates/<crate>/tests/specs.rs`) referencing the Scenario ID, and an automated traceability test verifies every Scenario ID in `specs/` is covered.
  - Existing specs must remain valid after every story.
  - If a task changes the outcome of an existing spec, never silently diverge: either confirm and update the spec, or fix the implementation.

---

## Workspace Skills

Use the project's on-demand runbooks in `.agents/skills/` for recurring workflows:

- `story-implementation` — End-to-end delivery checklist for implementing a story.
- `rust-diff-review` — Read-only branch diff review gate for DRY, complexity, security, and spec drift.
- `spec-management` — Authoring, linking, and resolving conflicts in Given-When-Then specs.
- `dependency-audit` — Vetting new Rust crates for public availability, licensing, and Linux/Windows support.
- `architecture-and-refactor` — Investigation and option-presentation workflow for major design decisions or refactors.
- `cross-platform-and-ui-check` — Linux/Windows portability and UI resizability verification.
- `storage-and-secrets-review` — Persistence format and runtime master-key encryption guardrails.
