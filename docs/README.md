# Project Documentation

This directory holds design notes, user guides, and Architecture Decision Records (ADRs) created as Hopper evolves.

## Guides & Specifications

- [Hopper API Testing Guide](./testing-guide.md) — Visual overview (with Mermaid diagrams) of how declarative testing, scoping, bottom-up execution, and secret-safe chaining work.
- [Hopper Test DSL & AST Specification (v1)](./test-dsl-specification.md) — Formal EBNF grammar, canonical JSON AST schema, and query subsets.
- [GitHub Actions CI Workflow Sample](./examples/github-actions-hopper-cli.yml) — Copy-pasteable CI workflow for `hopper-cli validate`, `hopper-cli test` with `HOPPER_MASTER_KEY`, fork-PR `--allow-inconclusive`, and JUnit XML upload.

## Architecture Decision Records (ADRs)

- [ADR-0001: Workspace and Async Ports](./0001-workspace-and-async-ports.md)
- [ADR-0002: Environments and Secret Vault](./0002-environments-and-secret-vault.md)
- [ADR-0003: Request Execution and Templates](./0003-request-execution-and-templates.md)
- [ADR-0004: Hyper HTTP Executor and Telemetry](./0004-hyper-http-executor-and-telemetry.md)
- [ADR-0005: Native UI Framework and Workspace UX](./0005-ui-framework-and-workspace-ux.md)
- [ADR-0006: Declarative API Testing, Secret-Safe Test DSL, and AST Architecture](./0006-declarative-api-testing-and-dsl.md)
- [ADR-0007: Tree Mutations, Referential Impact Analysis, `Inconclusive` Test Outcomes, and Corruption Recovery](./0007-tree-mutations-impact-analysis-and-spec-sync.md)
- [ADR-0008: Headless CLI (`hopper-cli`) Architecture, Secret-Safe CI Execution, and Agent Ergonomics](./0008-headless-cli-architecture.md)
