# Behavior Specifications

This directory holds Hopper's **Given-When-Then** behavior specifications as plain Markdown files.

## Conventions

- Organize specs by feature or domain area (e.g., `specs/requests/`, `specs/storage/`, `specs/secrets/`, `specs/ui/`).
- Assign each scenario a stable, unique ID (e.g., `REQ-001`, `SEC-001`).
- Map every scenario to one or more Rust tests structured with the **AAA (Arrange-Act-Assert)** pattern.
- All specs in this directory must remain valid after each story is implemented. If a story changes expected behavior, align on updating the spec or fix the implementation.

See `.agents/skills/spec-management/SKILL.md` and `.agents/skills/spec-management/resources/spec-template.md` for the authoring workflow and template.
