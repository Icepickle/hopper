# Hopper Demo Workspace (`HTTPBin Showcase`)

This directory is a ready-to-load, secret-free Hopper workspace authored with `hopper-cli` so you can explore Hopper immediately without configuring a vault or building a collection from scratch.

## What's Inside

- **Collection:** `HTTPBin Showcase` (targets `https://httpbin.org`)
- **Cascading Environments:**
  - **Base Environment:** `base_url`, `client_name`, `region`
  - **Named Environments:** `Dev` (default), `Staging`, `Prod`
  - **Folder Override:** `service_tag` inside `Orders & Payloads`
- **Requests & Inline Assertions:** JSON payloads, query parameters, custom headers, gzip decompression, redirect following, response-header checks, and JSONPath assertions.
- **Declarative Multi-Step Test DSL:**
  - Folder `Orders & Payloads` defines `create_demo_order(ctx)` and `order_lifecycle(ctx)` (extracting `$.json.order_id` & `$.json.region` and chaining them into subsequent requests via `with { ... }` and `ctx.created.*`).
  - Collection `HTTPBin Showcase` defines `smoke_showcase(ctx)` calling `when order_lifecycle` and `use 'Public Health Check'` downward across folders.

## Try It Out

### Desktop App (`hopper`)

1. Launch Hopper (from the [latest release](https://github.com/Icepickle/hopper/releases/latest) or `cargo run -p hopper-ui`).
2. Click **Open Folder** (`Ctrl+O`) and select this `demo/` directory.
3. Try switching environments (`Dev` / `Staging` / `Prod`), sending requests, or running **Run All Tests** from the Command Palette (`Ctrl+P`).

### Headless CLI (`hopper-cli`)

```bash
# Inspect structure, environments, and runnable test counts
hopper-cli -w ./demo browse

# Run strict read-only workspace validation
hopper-cli -w ./demo validate --strict

# View the Folder Test DSL workflow
hopper-cli -w ./demo script get -f "Orders & Payloads"

# Execute a single request
hopper-cli -w ./demo run "Create Order"

# Execute the full bottom-up test suite (requires internet access to httpbin.org)
hopper-cli -w ./demo test
```

## Authoring Your Own Workspace (Humans & AI Agents)

This demo collection was authored end-to-end with `hopper-cli` (zero hand-edited JSON). If you use AI coding agents to build or maintain API collections, this repository also ships a ready-to-use agent skill at [`.agents/skills/hopper-cli-authoring/SKILL.md`](../.agents/skills/hopper-cli-authoring/SKILL.md) that you can copy directly into your own project's `.agents/skills/` folder.

