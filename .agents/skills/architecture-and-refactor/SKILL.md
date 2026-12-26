---
name: architecture-and-refactor
description: >-
  Guides deep investigation and structured option analysis before executing
  large refactorings or major architectural decisions (such as selecting the UI
  framework, HTTP stack, storage schema, or crypto design). Use whenever a task
  involves a major refactor or multiple viable architectural paths.
---

# Architecture & Refactoring Proposal

Large refactorings and foundational architectural choices must be investigated
thoroughly and aligned with the user before implementation begins.

## Steps

1. **Investigate before proposing**
   - Inspect all relevant modules, existing `specs/` files, and dependencies
     affected by the change.
   - Identify concrete pain points, coupling issues, or constraints driving the
     proposal—avoid speculative refactors.

2. **Check against Hopper's invariants**
   Evaluate every option against:
   - DRY and SOLID boundaries.
   - Official Rust idioms and minimal `unsafe` footprint.
   - Public availability and MIT/Apache-2.0 license policy (run
     `dependency-audit` for any newly introduced crates).
   - Linux and Windows portability.
   - UI resizability (for UI architecture choices).
   - Non-proprietary data storage and runtime master-key secret encryption (for
     storage/security choices).
   - Impact on existing Given-When-Then specs in `specs/`.

3. **Separate facts from assumptions**
   - Ground claims in verified code, tool output, or documentation.
   - Explicitly label any unverified claim, benchmark assumption, or unchecked
     platform detail as **unverified**.

4. **Present options when multiple paths exist**
   For each viable option, provide:
   - **Summary:** What changes structurally.
   - **Pros & Cons:** Practical engineering trade-offs.
   - **Spec & Test Impact:** Which `specs/` or tests are affected.
   - **Incremental Path:** How it can be rolled out in small, green-build steps.
   Conclude with a clear senior-engineer recommendation and rationale.

5. **Wait for alignment**
   - Do not begin modifying code until the user selects an option or approves
     the refactoring plan.

6. **Execute incrementally**
   - Break approved work into small commits/steps where `cargo build` and
     `cargo test` pass at each step.
   - Consider recording lasting architectural decisions as short ADRs under
     `docs/`.
