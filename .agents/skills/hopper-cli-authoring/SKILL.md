---
name: hopper-cli-authoring
description: >-
  Guides AI agents and developers in safely inspecting, authoring, refactoring,
  validating, and testing Hopper API workspaces using `hopper-cli` without
  exposing plaintext secrets or hand-editing raw collection JSON files.
---

# Authoring & Testing Hopper Workspaces with `hopper-cli`

Use `hopper-cli` instead of hand-editing `<collection-uuid>.json` files so UUIDs,
schema versions, revisions, encrypted secrets, and Test DSL references remain
valid and compatible with the Hopper desktop app (`hopper`).

## Non-Negotiable Security Rules

1. **Never pass secrets in CLI arguments (`argv`):**
   - Never pass a master key or secret variable value as a CLI flag.
   - Supply master keys via `HOPPER_MASTER_KEY`, `--master-key-stdin`,
     `--master-key-file <path>`, or `--ask-master-key` (TTY).
   - Supply encrypted environment values via `env set <key> --secret --value-stdin`
     (never `--value`).
   - Do not combine `--master-key-stdin` with another stdin input (`import -`,
     `script set --stdin`, or `env set --value-stdin`) on the same command; use
     `HOPPER_MASTER_KEY` or `--master-key-file` when piping a payload on stdin.
2. **Never pass `user:pass@` credentials in `--proxy <url>`.**
3. **Never print or log secret values** from environment files or vault inputs.

---

## Recommended Agent Workflow

### 1. Orient Yourself First (Always Read-Only)

Use `--format json` (`schema_version: 1`) so you receive exact UUIDs, paths,
environments, runnable test counts, and warnings without scraping text:

```bash
hopper-cli -w <dir> --format json browse
hopper-cli -w <dir> --format json vault status
hopper-cli -w <dir> --format json validate
```

### 2. Target Selector Rules

Collections, folders, and requests resolve using Hopper's 4-step precedence:
1. Exact UUID (`550e8400-e29b-41d4-a716-446655440000`)
2. Direct root prefix (`./Ping`) — disambiguates root items from nested items
3. Nested relative path (`Orders/Ping`, `Orders/GET /orders`)
4. Unique short name (including slash-containing names such as `GET /orders`)

If a selector is ambiguous, `hopper-cli` exits `2` and returns structured
`error.candidates` (`path` + `id`) in `--format json` mode.

### 3. Author Collections, Folders, Requests & Environments

```bash
# Bootstrap structure
hopper-cli -w <dir> collection create "Orders API"
hopper-cli -w <dir> folder add "Orders" -c "Orders API"
hopper-cli -w <dir> request add "Create Order" \
  -c "Orders API" -f "Orders" \
  -X POST --url "{{base_url}}/orders" \
  -H "Accept: application/json" \
  --body '{"item":"widget"}'

# Quick inline request assertions
hopper-cli -w <dir> request assert add "Create Order" -c "Orders API" --status 200..299
hopper-cli -w <dir> request assert add "Create Order" -c "Orders API" --json "$.id" --not-null

# Environments (Base, Named, Folder Overrides)
hopper-cli -w <dir> env set base_url --value "https://api.example.com" -c "Orders API"
hopper-cli -w <dir> env create "Staging" -c "Orders API"
hopper-cli -w <dir> env set base_url -e "Staging" --value "https://staging.example.com" -c "Orders API"
hopper-cli -w <dir> env default "Staging" -c "Orders API"

# Encrypted secret (requires unlocked vault via HOPPER_MASTER_KEY or --master-key-file)
printf '%s\n' "$API_KEY" | hopper-cli -w <dir> env set api_key --secret --value-stdin -c "Orders API"
```

### 4. Author Multi-Step Declarative Tests (`script`)

Inspect syntax offline anytime with:

```bash
hopper-cli dsl-help
```

Write multi-step workflows via `--stdin` or `--file` (remember: scoping is
strictly **downward-only**—Folder/Collection scripts may only reference items at
their own level or below):

```bash
hopper-cli -w <dir> script set -c "Orders API" -f "Orders" --stdin <<'EOF'
define checkout_flow(ctx)
  use 'Create Order'
  expect { code: 200..299, contentType: 'json' }
  extract(json) { order_id: '$.id' }
end

when checkout_flow
EOF

# Inspect or verify without saving
hopper-cli -w <dir> script get -c "Orders API" -f "Orders"
hopper-cli -w <dir> script check -c "Orders API" -f "Orders"
```

### 5. Import External Specs & Refactor Safely (`tree`)

```bash
# Preview before importing OpenAPI YAML/JSON, cURL, or .hopper.json
hopper-cli -w <dir> import ./openapi.yaml --dry-run
hopper-cli -w <dir> import https://api.example.com/openapi.json --name "Public API"

# Always dry-run moves or deletes first to inspect MutationImpact
hopper-cli -w <dir> --format json tree move \
  -c "Orders API" -r "Create Order" \
  --to-collection "Archive API" --to-folder "Legacy" --dry-run

# Preview and prune broken test references after a forced move/delete
hopper-cli -w <dir> tree prune --dry-run
hopper-cli -w <dir> tree prune
```

### 6. Validate & Execute Before Finishing

```bash
# Strictly read-only integrity check (corrupt JSON, duplicate IDs, broken refs, missing vars)
hopper-cli -w <dir> validate --strict

# Execute one request
hopper-cli -w <dir> --format json run "Create Order" -c "Orders API" --env Staging

# Execute tests (CI-ready JUnit XML + readable stdout)
hopper-cli -w <dir> test --env Staging --junit-output test-results/hopper-junit.xml
```

### Exit Code Reference

| Code | Meaning |
| :--- | :--- |
| `0` | Success (valid workspace / all tests passed / `--allow-inconclusive` with 0 failures) |
| `1` | Domain/runtime failure (assertion failed, inconclusive without `--allow-inconclusive`, 0 runnable tests without `--pass-with-no-tests`, validation errors, locked/bad vault, blocked move/delete, HTTP/I/O error) |
| `2` | Usage error, ambiguous selector, stdin conflict, invalid URL/proxy scheme, or DSL syntax error |
