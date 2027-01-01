---
name: story-implementation
description: >-
  Guides incremental implementation of a Hopper user story or bug fix from
  clarification through AAA unit tests, Given-When-Then spec alignment, and
  final build/test verification. Use when the user asks to implement a story,
  feature, or fix.
---

# Story Implementation

Follow this procedure for every feature story or bug fix to keep changes small,
verifiable, and aligned with Hopper's specs and standards.

## Steps

1. **Clarify before scanning or coding**
   - Review the story requirements for ambiguities, edge cases, or unstated
     constraints.
   - Ask concise clarifying questions *before* scanning the codebase or writing
     code, unless the user explicitly requested a deep planned feature or has
     already answered the open questions.

2. **Check impacted specs and boundaries**
   - Inspect relevant Given-When-Then specs in `specs/` that touch the story's
     domain.
   - Identify if the story requires:
     - A new crate -> run the `dependency-audit` skill first.
     - A large refactor or multi-option architectural choice -> run the
       `architecture-and-refactor` skill first.
     - Changes to persisted files or secrets -> apply the
       `storage-and-secrets-review` skill.
     - UI or OS-dependent changes -> apply the `cross-platform-and-ui-check`
       skill.

3. **Implement incrementally**
   - Keep the diff tightly scoped to the story; avoid unrelated cleanup.
   - Follow DRY, SOLID, and official Rust module/API idioms.
   - Keep `unsafe` out unless unavoidable; if required, isolate it and add a
     `// SAFETY:` comment documenting the exact invariants.

4. **Write tests and align specs**
   - Write unit tests structured explicitly with **Arrange**, **Act**, and
     **Assert** (AAA).
   - Add or update Rust tests mapped to the story's Given-When-Then scenarios in
     `specs/`.
   - If the story changes any existing spec's outcome, stop and follow the
     conflict protocol in `spec-management`.

5. **Run the Definition-of-Done gate**
   Execute all applicable checks (once Cargo is initialized):
   ```bash
   cargo fmt --all -- --check
   cargo clippy --workspace --all-targets -- -D warnings
   cargo clippy --workspace --lib --bins -- -W clippy::cognitive_complexity -W clippy::too_many_lines
   cargo test --workspace
   ```
   Also check for code duplication in any modified files if `cargo-dupes` is installed (skip and note if unavailable):
   ```bash
   cargo dupes report --min-lines 15 --threshold 0.85 --exclude-tests --exclude tests
   ```
   Resolve any complexity or duplication findings introduced in files touched by the story (and optionally run the `rust-diff-review` skill as a read-only gate before opening a PR).
   A story is **not complete** if the build fails, any test fails, or any spec
   in `specs/` is out of sync with the implementation.

6. **Report accurately**
   - Summarize what changed, which specs and tests were added or updated, and
     the exact verification commands run.
   - Explicitly flag anything that could not be verified locally (for example,
     Windows builds or runtime UI checks when working on Linux).
