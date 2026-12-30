# Hopper Test DSL & AST Specification (v1)

**Status:** Active (v1)  
**Related ADR:** [ADR-0006: Declarative API Testing, Secret-Safe Test DSL, and AST Architecture](./0006-declarative-api-testing-and-dsl.md)

---

## 1. Overview

The **Hopper Test DSL** is a small, declarative, secret-taint-aware language for defining API assertions, response extractors, and multi-step request flows at **Request**, **Folder**, or **Collection** scope.

Key properties:
- **AST-canonical:** The persisted representation inside Hopper's collection JSON is a structured, non-proprietary JSON AST (Section 4). The text DSL parses losslessly into the AST and formats cleanly back from it.
- **Zero arbitrary code execution:** No `print`/`console.log`, filesystem access, or dynamic code evaluation. Every secret value remains tracked (`SecretText`) in memory and redacted in diffs and reports.
- **Downward-only scoping:** Tests can only reference requests or `define`d cases at their own level or strictly below them—never upward or across sibling folders.
- **All-at-once assertion reporting:** Every rule inside an `expect { ... }` block is evaluated so users see all failures in one run.

---

## 2. Formal EBNF Grammar

Whitespace (spaces, tabs, newlines) separates tokens; line comments start with `#` or `//` and run to end-of-line. Trailing commas inside `{ ... }` and `[ ... ]` are permitted.

```ebnf
(* ========================================================================== *)
(* Top-level script attached to a Collection, Folder, or Request              *)
(* ========================================================================== *)

script          = { item } ;

item            = test_case_def
                | when_stmt                      (* top-level entrypoint: invokes a define case on Run Tests *)
                | inline_stmt ;                  (* inline_stmt allowed at Request level only *)

inline_stmt     = expect_stmt
                | extract_stmt ;

(* ========================================================================== *)
(* Named test case definition                                                 *)
(* ========================================================================== *)

test_case_def   = "define" , ident , "(" , [ ident ] , ")" ,
                    { step_stmt } ,
                    [ return_stmt ] ,
                  "end" ;

(* ========================================================================== *)
(* Statements inside a define block                                           *)
(* ========================================================================== *)

step_stmt       = when_stmt
                | use_stmt
                | with_stmt                      (* Request-level define only: targets self *)
                | expect_stmt
                | extract_stmt ;

when_stmt       = "when" , target_ref , [ with_clause ] , [ "as" , ident ] ;

use_stmt        = "use" , target_ref , [ with_clause ] ;

with_stmt       = with_clause ;
with_clause     = "with" , "{" , [ map_entry , { "," , map_entry } , [ "," ] ] , "}" ;

return_stmt     = "return" , ( extract_expr | object_expr ) ;

(* ========================================================================== *)
(* Assertions (expect)                                                        *)
(* ========================================================================== *)

expect_stmt     = "expect" , "{" ,
                    expect_field , { "," , expect_field } , [ "," ] ,
                  "}" ;                          (* non-empty; singular fields code/contentType/size/duration at most once per block *)

expect_field    = "code"        , ":" , status_matcher
                | "contentType" , ":" , string_matcher
                | "size"        , ":" , numeric_matcher
                | "duration"    , ":" , duration_matcher
                | "headers"     , ":" , "[" , [ header_expect , { "," , header_expect } , [ "," ] ] , "]"
                | "json"        , ":" , "{" , [ path_expect , { "," , path_expect } , [ "," ] ] , "}"
                | "xml"         , ":" , "{" , [ path_expect , { "," , path_expect } , [ "," ] ] , "}" ;

status_matcher  = integer
                | integer , ".." , integer       (* inclusive range, e.g. 200..299 *)
                | "[" , integer , { "," , integer } , [ "," ] , "]" ;

string_matcher  = expr                           (* media-type substring shorthand for contentType *)
                | "==" , expr
                | "contains" , expr
                | "startsWith" , expr
                | "endsWith" , expr
                | "matches" , string_lit ;       (* standard Rust regex — compiled & validated pre-flight *)

numeric_matcher = integer
                | ( "==" | "!=" | "<" | "<=" | ">" | ">=" ) , integer
                | "{" , bound_entry , { "," , bound_entry } , [ "," ] , "}" ;

bound_entry     = ( "min" | "max" ) , ":" , integer ;

duration_matcher = duration_lit                  (* shorthand for <= duration_lit *)
                 | ( "<" | "<=" | ">" | ">=" ) , duration_lit ;

header_expect   = string_lit                     (* "HeaderName" (exists) or "HeaderName=expected" *)
                | key_name , ":" , value_matcher ; (* optional structured form *)

path_expect     = string_lit , ":" , value_matcher ;

value_matcher   = "exists"
                | "notExists"
                | "null"
                | "notNull"
                | ( "==" | "!=" | "<" | "<=" | ">" | ">=" ) , expr
                | "contains" , expr
                | "startsWith" , expr
                | "endsWith" , expr
                | "matches" , string_lit
                | expr ;                         (* shorthand for equality: == expr *)

(* ========================================================================== *)
(* Extraction (extract)                                                       *)
(* ========================================================================== *)

extract_stmt    = extract_expr , [ "as" , ident ] ;

extract_expr    = "extract" , "(" , extract_format , ")" , "{" ,
                    [ extract_entry , { "," , extract_entry } , [ "," ] ] ,
                  "}" ;

extract_format  = "json" | "xml" | "header" ;

extract_entry   = [ "secret" ] , key_name , ":" , string_lit ;

(* ========================================================================== *)
(* Expressions, references, and lexical tokens                                *)
(* ========================================================================== *)

map_entry       = key_name , ":" , expr ;
object_expr     = "{" , [ map_entry , { "," , map_entry } , [ "," ] ] , "}" ;

expr            = string_lit                     (* may contain {{var}} / {{?var}} templates *)
                | number_lit
                | bool_lit
                | "null"
                | ctx_path ;                     (* e.g. ctx.account_id or ctx.user_a.token *)

ctx_path        = ident , "." , ident , [ "." , ident ] ; (* 2- or 3-segment path rooted at the case's ctx parameter *)

target_ref      = string_lit                     (* friendly name/path e.g. 'Get Account', './Ping', or 'Orders/Get' *)
                | ident                          (* identifier e.g. create_account *)
                | uuid_lit ;                     (* bare hyphenated UUID *)

key_name        = ident | string_lit ;

ident           = ( letter | "_" ) , { letter | digit | "_" | "-" } ;
hex_digit       = digit | "a".."f" | "A".."F" ;
uuid_lit        = 8 * hex_digit , "-" , 4 * hex_digit , "-" , 4 * hex_digit , "-" , 4 * hex_digit , "-" , 12 * hex_digit ;
string_lit      = "'" , { char_except_sq | escape } , "'"
                | '"' , { char_except_dq | escape } , '"' ;
integer         = [ "-" ] , digit , { digit } ;
number_lit      = integer , [ "." , digit , { digit } ] ;
duration_lit    = digit , { digit } , ( "ms" | "s" ) ;
bool_lit        = "true" | "false" ;
```

---

## 3. Semantics & Security Invariants

### 3.1 Scoping ("Read Down, Never Up")

| Defined On | `use <request>` can target | `when <case>` can target |
| :--- | :--- | :--- |
| **Request** | Implicitly targets **self** (omitting `use` is valid) | Other `define`d cases on the **same Request** |
| **Folder** | Any Request in **this Folder or descendant Subfolders** | Any `define`d case in **this Folder, descendant Subfolders, or their Requests** |
| **Collection** | Any Request in **this Collection (root or any Folder)** | Any `define`d case in **this Collection, any Folder, or any Request** |

- References upward to parent folders/collection or sideways to sibling folders are **static validation errors**.
- Direct or indirect recursion (`A` → `B` → `A`) is rejected statically before execution.
- When resolving a friendly name (e.g., `'Get Account'`) in the DSL editor, ambiguity between two identically named descendant items requires a relative path (`'Orders/Get Account'`), a current-scope prefix (`'./Get Account'` when a direct child collides with a nested descendant), or a UUID; once parsed into the AST, the reference is stored by stable `RequestId` / `TestCaseId`.

### 3.2 Execution Order ("Bottom-Up")

When **Run Tests** is triggered on a node:
1. **Request:** Runs its inline assertions (if any), followed by any top-level `when` entrypoints declared on that Request in declaration order. Dormant `define` cases that are not invoked at top level remain reusable building blocks callable from higher scopes.
2. **Folder:** Recursively runs tests of descendant Requests and Subfolders first, then runs this Folder's top-level `when` entrypoints.
3. **Collection:** Runs all root Request and Folder tests first, then runs Collection-level top-level `when` entrypoints.

In the UI tree, the right-click **Run Tests** menu item is enabled if and only if at least one runnable inline assertion or top-level `when` entrypoint exists at or below the selected node.

### 3.3 `when`, `use`, `with`, and `ctx` Merging

- **`with { k: expr }`:** Evaluates each `expr` against the current `ctx` and active cascading environment, inserting the results into the **4th ephemeral runtime variable layer** (`Step Runtime Overrides`) for that request or invoked `define` case only.
- **Request-level default `expect` vs caller `expect`:**
  - Running a request directly (**Send** or Request test) runs the request's inline `expect` rules.
  - Inside a `define` case, `use <request>` executes the request and evaluates the step's `expect { ... }` block (allowing negative tests such as `expect { code: 404 }` without clashing with a default `200`).
- **`when <case> [with { ... }] [as <alias>]`:**
  - Runs `<case>` with the caller's `ctx` (plus any `with` overrides).
  - If **any** `expect` inside `<case>` fails, execution of `<case>` stops immediately, **`return` does not run**, and the calling test case stops at that `when` step with a failure pointing to the failed expectation(s).
  - On success, returned values are **merged into `ctx`** by default (`ctx.account_id`), or placed under a namespace when `as <alias>` is specified (`ctx.<alias>.account_id`).
- **`extract(...)` without `return`:** Stores extracted values directly into the current `ctx` (or under `ctx.<alias>` if `as <alias>` is given) for subsequent steps in the same `define` block.

### 3.4 Secret Tainting & Zeroization

- Any value extracted with the `secret` keyword (`secret api_key: '$.apiKey'`) is wrapped in `ResolvedValue::Secret(SecretText)` inside `ctx`.
- Extracting from inherently sensitive response headers (`Set-Cookie`, `Set-Cookie2`, `Authorization`, `Proxy-Authorization`) is **automatically secret-tainted** even if the user omits `secret`.
- Passing a secret `ctx` value or `{{secret_var}}` through `with { ... }` preserves its secret taint in the 4th runtime layer.
- When an `expect` assertion fails against a secret-tainted expected or actual value, the failure diff displays `[REDACTED]` rather than plaintext.
- All `ctx` secret values live strictly in memory for the duration of the test run and are zeroized on drop.

---

## 4. Canonical JSON AST Format

Tests are persisted on `Collection`, `Folder`, and `ApiRequest` as optional fields (`#[serde(default, skip_serializing_if = "TestSuite::is_empty")]`) so existing v1 collection JSON files remain 100% backward-compatible.

### 4.1 Rust / JSON Structure Sketch (`hopper-core::testing`)

```json
{
  "tests": {
    "inline_assertions": [
      { "kind": "status_code", "matcher": { "exact": 201 } },
      { "kind": "content_type", "matcher": { "contains": { "string": "json" } } }
    ],
    "inline_extractions": [],
    "entrypoints": [],
    "cases": [
      {
        "id": "8f2a9c40-6b7e-4b33-9b81-2e5a1d9c4401",
        "name": "create_account",
        "ctx_param": "ctx",
        "steps": [
          {
            "kind": "with_overrides",
            "entries": [
              { "key": "email", "value": { "ctx_path": ["ctx", "email"] } },
              { "key": "role", "value": { "string": "member" } }
            ]
          },
          {
            "kind": "expect",
            "assertions": [
              { "kind": "status_code", "matcher": { "exact": 201 } },
              { "kind": "content_type", "matcher": { "contains": { "string": "json" } } },
              { "kind": "header", "name": "Location", "matcher": "exists" },
              { "kind": "json_path", "path": "$.id", "matcher": "exists" }
            ]
          }
        ],
        "return_value": {
          "kind": "extract",
          "format": "json",
          "entries": [
            { "key": "account_id", "path": "$.id", "secret": false },
            { "key": "api_key", "path": "$.apiKey", "secret": true }
          ]
        }
      }
    ]
  }
}
```

At Folder or Collection level, a `when` or `use` step stores the target's stable UUID:

```json
{
  "kind": "when",
  "target_case_id": "8f2a9c40-6b7e-4b33-9b81-2e5a1d9c4401",
  "with": [
    { "key": "email", "value": { "string": "smoke@example.com" } }
  ],
  "alias": "primary"
}
```

```json
{
  "kind": "use_request",
  "request_id": "3c1e7b10-9a44-4d0e-8d12-55aa99110022",
  "with": [
    { "key": "id", "value": { "ctx_path": ["ctx", "primary", "account_id"] } },
    { "key": "api_key", "value": { "ctx_path": ["ctx", "primary", "api_key"] } }
  ]
}
```

---

## 5. Query Path Subsets (v1, Zero-Dependency)

### 5.1 JSONPath Subset (`extract(json)` & `expect { json: ... }`)

| Syntax | Meaning | Example |
| :--- | :--- | :--- |
| `$` | Document root | `$` |
| `.field` | Object property | `$.user.email` |
| `['quoted.key']` | Property with special chars/spaces | `$['x-trace-id']` |
| `[0]`, `[-1]` | Array index (non-negative or from end) | `$.items[0].id`, `$.items[-1]` |
| `.length()` | Length of array, object, or string | `$.items.length()` |

### 5.2 XPath Subset (`extract(xml)` & `expect { xml: ... }`)

Follows standard **1-based** XPath indexing (`[1]` selects the first matching element).

| Syntax | Meaning | Example |
| :--- | :--- | :--- |
| `/root/child` | Absolute element path | `/order/customer/name` |
| `/root/item[1]` | 1-indexed child element (standard XPath) | `/order/item[1]` |
| `/root/item/@attr` | Attribute value | `/order/item[1]/@sku` |
| `/root/item/text()` | Inner text content | `/order/item[1]/text()` |

### 5.3 Header Extraction (`extract(header)`)

- Case-insensitive header lookup (e.g., `location: 'Location'`, `etag: 'ETag'`).

---

## 6. Worked Examples

### 6.1 Request Level — Simple Inline Assertions (No `define` Required)

```text
expect {
  code: 200,
  contentType: 'json',
  duration: < 500ms,
  headers: ['X-Request-Id'],
  json: {
    '$.status': 'healthy',
    '$.workers.length()': >= 1
  }
}
```

### 6.2 Request Level — Reusable `define` Cases (Happy Path + Negative Path)

```text
define create_account(ctx)
  with { email: ctx.email, role: 'member' }
  expect {
    code: 201,
    contentType: 'json',
    headers: ['Location'],
    json: { '$.id': exists }
  }
  return extract(json) {
    account_id: '$.id',
    secret api_key: '$.apiKey'
  }
end

define reject_invalid_email(ctx)
  with { email: 'not-an-email' }
  expect {
    code: 400,
    contentType: 'json',
    json: { '$.error': contains 'email' }
  }
end
```

### 6.3 Folder Level — Chaining with Default Merge & Explicit Alias

```text
define account_lifecycle(ctx)
  # Default merge: ctx.account_id and ctx.api_key become available directly
  when create_account with { email: 'smoke@example.com' }

  use 'Get Account' with { id: ctx.account_id, api_key: ctx.api_key }
  expect {
    code: 200,
    contentType: 'json',
    size: { min: 2 },
    json: { '$.id': ctx.account_id }
  }

  use 'Delete Account' with { id: ctx.account_id, api_key: ctx.api_key }
  expect { code: 204 }
end

define two_accounts_isolated(ctx)
  # Explicit aliases avoid collisions when reusing the same helper twice
  when create_account with { email: 'a@example.com' } as user_a
  when create_account with { email: 'b@example.com' } as user_b

  use 'Get Account' with { id: ctx.user_a.account_id, api_key: ctx.user_b.api_key }
  expect { code: 403 }
end
```
