# Hopper API Testing Guide

> **Implementation Status:**
> - **Implemented (`Milestone 1`):** Canonical JSON AST (`TestSuite`, `TestCase`, `AssertionRule`, `ExtractBlock`, `TestInvocation`, `TestRunReport`) persisted on Collections/Folders/Requests, ID-remapping on duplicate/import, 4th ephemeral secret-tainted runtime layer (`RuntimeOverrides`), secret-safe assertion/extractor evaluators (JSONPath, 1-based XPath, headers, `regex-lite`), Request inline **Assertions** UI editor with presets, collapsible **Assertions** results & **Test Run** report in the Response pane, and tree right-click bottom-up **Run Tests**.
> - **Implemented (`Milestone 2`):** Pure-Rust `hopper-scripting` DSL lexer, parser, downward-only static validator & cycle checker, canonical formatter, multi-step `define` / `when` / `use` / `with` / `extract` / `return` workflow runner, and syntax-highlighted **Test Script (DSL)** editors with live diagnostics & formatting across Request, Folder, and Collection tabs.

---

## 1. How Testing Works in Hopper

Hopper treats API tests as **declarative, secret-safe data** stored directly in your collection JSON—never arbitrary JavaScript that could accidentally `console.log` a vault secret into CI logs.

Tests can live at three levels of your workspace tree:

| Level | Best Used For | What You Can Write Here |
| :--- | :--- | :--- |
| **Request** | Endpoint contract & smoke checks (status, headers, JSON/XML fields, latency) | Inline `expect` / `extract` rules (run automatically on **Send**) and/or reusable `define` cases targeting that request |
| **Folder** | Feature-level flows (e.g., `Orders`: create → fetch → update → delete) | Named `define` test cases chaining requests and `define` cases inside that folder or its subfolders |
| **Collection** | Cross-folder end-to-end workflows (e.g., `Auth` login → `Orders` create → `Billing` charge) | Named `define` test cases chaining anything in the collection |

---

## 2. Scoping Rules ("Read Down, Never Up")

A test case can only reference requests (`use`) or other test cases (`when`) at **its own level or strictly below it**. It can never reach upward to a parent folder/collection or sideways into a sibling folder.

```mermaid
flowchart TD
    COL["Collection: Storefront API"]
    F_AUTH["Folder: Auth"]
    F_ORDERS["Folder: Orders"]
    F_ADMIN["Subfolder: Orders / Admin"]
    R_LOGIN["Request: Login"]
    R_CREATE["Request: Create Order"]
    R_AUDIT["Request: Audit Order"]

    COL --> F_AUTH
    COL --> F_ORDERS
    F_AUTH --> R_LOGIN
    F_ORDERS --> R_CREATE
    F_ORDERS --> F_ADMIN
    F_ADMIN --> R_AUDIT

    COL -.->|"ALLOWED: use / when (downward)"| R_LOGIN
    COL -.->|"ALLOWED: use / when (downward)"| R_CREATE
    F_ORDERS -.->|"ALLOWED: use / when (downward)"| R_AUDIT
    F_ORDERS --x|"FORBIDDEN: sibling folder"| R_LOGIN
    F_ADMIN --x|"FORBIDDEN: upward to parent"| F_ORDERS
```

Why this rule matters:
- **Portable folders:** Duplicating or moving a folder keeps all of its internal tests valid and self-contained.
- **Pre-flight static checks:** Hopper validates every reference and catches recursion cycles (`A -> B -> A`) before sending a single HTTP request.
- **Rename-safe storage:** Inside the collection JSON, `use` and `when` store stable UUIDs (`RequestId`, `TestCaseId`), so renaming a request never breaks tests.

---

## 3. Execution Chain ("Bottom-Up" Test Pyramid)

When you run tests on a node (via right-click **Run Tests** in the Collections tree or via the **Command Palette** (`Ctrl+P`)—enabled only when at least one runnable assertion or top-level `when` entrypoint exists at or below that node), Hopper executes **bottom-up**: **Request → Folder → Collection**.

```mermaid
flowchart LR
    START["User clicks Run Tests on Collection"]
    S1["1. Request Tests (Inline Expect + Request define cases)"]
    S2["2. Subfolder Tests (Innermost folders first)"]
    S3["3. Parent Folder Tests (Feature integration flows)"]
    S4["4. Collection Tests (Cross-folder E2E workflows)"]
    REP["5. Aggregate TestRunReport (Redacted JSON + UI Panel)"]

    START --> S1 --> S2 --> S3 --> S4 --> REP
```

Why bottom-up:
- If a basic endpoint check fails in Step 1 (e.g., `Login` returns `500`), you see the root cause immediately rather than chasing a mysterious failure inside a high-level Collection workflow.

---

## 4. Multi-Step Chaining (`when`, `use`, `with`, and `ctx`)

When a Folder or Collection test case chains steps together, `when` runs a lower-level `define` case and **short-circuits immediately** if any `expect` fails (so `return` never runs). On success, returned fields merge into `ctx` (or into `ctx.<alias>` if you pass `as <alias>`).

```mermaid
sequenceDiagram
    participant Flow as Folder Test
    participant Sub as Request Case
    participant Http as Core Runner
    participant Ctx as Ephemeral ctx

    Flow->>Sub: when create_account with email
    Sub->>Http: POST /accounts with runtime overrides
    Http-->>Sub: HTTP 201 and JSON body

    alt All expect rules pass
        Sub->>Sub: return extract json account_id and secret api_key
        Sub-->>Ctx: Merge account_id plain and api_key SecretText
        Sub-->>Flow: Step Passed
        Flow->>Http: use Get Account with ctx.account_id and ctx.api_key
        Http-->>Flow: HTTP 200 and JSON body
        Flow->>Flow: Evaluate expect status 200 and $.id match
    else Any expect rule fails
        Sub--xFlow: Short-circuit - return skipped and failures redacted
    end
```

### Default Merge vs. Explicit Alias (`as`)

- **Default merge (minimal boilerplate):**
  ```text
  when create_account with { email: 'smoke@example.com' }
  use 'Get Account' with { id: ctx.account_id, api_key: ctx.api_key }
  ```
  Values merged into `ctx` are only *available*—they are never sent automatically on requests unless referenced via `with { ... }` or `{{var}}`.
- **Explicit alias (no key collisions when calling the same helper twice):**
  ```text
  when create_account with { email: 'a@example.com' } as user_a
  when create_account with { email: 'b@example.com' } as user_b
  use 'Get Account' with { id: ctx.user_a.account_id, api_key: ctx.user_b.api_key }
  expect { code: 403 }
  ```

---

## 5. Variable Cascade & Secret Safety (4-Layer Model)

Every `with { key: expr }` override feeds into a **4th ephemeral runtime layer** strictly in RAM, sitting above Hopper's persisted 3-layer environment cascade:

```mermaid
flowchart TD
    L1["Layer 1: Collection Base Environment (Persisted JSON + Vault Secrets)"]
    L2["Layer 2: Active Named Environment or Base Only (Persisted JSON + Vault Secrets)"]
    L3["Layer 3: Ancestor Folder Overrides (Persisted JSON + Vault Secrets)"]
    L4["Layer 4: Ephemeral Runtime Overrides (with / ctx — RAM Only, Zeroized on Drop)"]
    ENV["ResolvedEnvironment (Plain + SecretText)"]
    REQ["PreparedHttpRequest (Secret-Tainted Headers / URL / Body)"]
    EVAL["Assertion & Extractor Evaluator"]
    OUT["UI Collapsible Assertions Panel / TestRunReport JSON"]

    L1 --> L2 --> L3 --> L4 --> ENV
    ENV --> REQ --> EVAL --> OUT
```

Security invariants preserved automatically:
1. **Shadowed secrets stay untouched:** If Layer 4 overrides a persisted secret key (e.g., `with { api_key: 'mock-test-key' }`), Hopper skips decrypting the shadowed persisted secret—even if the vault is locked.
2. **Secret tainting propagates:** Fields extracted with `secret` (`secret api_key: '$.apiKey'`) or from sensitive response headers (`Set-Cookie`, `Authorization`) stay `ResolvedValue::Secret(SecretText)` in memory and zeroize when the test run finishes.
3. **Redacted failure diffs:** If an `expect` assertion fails against a secret-tainted expected or actual value, the diff and `TestRunReport` emit `[REDACTED]` instead of plaintext.

---

## 6. How a User Creates & Runs Tests

### A. Quick Endpoint Checks (Request Level — Milestone 1 UI)

1. Open any HTTP Request tab in the center workspace pane.
2. Expand the **Assertions** collapsible section and add rules (e.g., `Status Code == 200`, `Content-Type contains application/json`, `JSONPath $.status == "healthy"`, `Header X-Request-Id exists`). *(For multi-step extraction and `ctx` chaining, use the collapsible **Test Cases (DSL)** editor directly below.)*
3. Press **Save** (`Ctrl+S`) to persist the rules into the collection JSON.
4. Click **Send** (`Ctrl+Enter`): Hopper runs the request and evaluates all inline assertions automatically, displaying pass/fail badges and diffs in a collapsible **Assertions** section inside the right-hand **Response & Trace** pane.

### B. Reusable Cases & Multi-Step Flows (Request / Folder / Collection — Milestone 2 DSL)

1. Open a Request, Folder, or Collection tab and author one or more `define <name>(ctx) ... end` blocks, plus top-level `when <name>` entrypoints for any workflow you want executed directly (validated live for syntax, downward-only references, and cycle checks; dormant `define` helpers without a top-level `when` stay callable from parent scopes without enabling **Run Tests** on their own).
2. Save (`Ctrl+S`)—Hopper parses the DSL into the canonical JSON AST (`RequestId` / `TestCaseId` UUIDs).
3. Right-click any **Request**, **Folder**, or **Collection** in the left tree and choose **Run Tests**, or open the **Command Palette** (`Ctrl+P`) to run tests for the selected item or **Run All Tests** on a collection with any named environment or `Base Only`.

---

## 7. Related Specifications

- [ADR-0006: Declarative API Testing, Secret-Safe Test DSL, and AST Architecture](./0006-declarative-api-testing-and-dsl.md)
- [Hopper Test DSL & AST Specification (v1)](./test-dsl-specification.md)
- [Testing Behavior Specs (`specs/testing/declarative-tests.md`)](../specs/testing/declarative-tests.md)
