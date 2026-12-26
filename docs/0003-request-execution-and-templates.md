# ADR-0003: Template Expansion, Pre-Flight Validation, and `HttpExecutor` Port

**Status:** Accepted  
**Date:** 2026-12-23

## Context

Before introducing a concrete HTTP client crate (`hopper-http`), Hopper needs a deterministic, UI-independent pipeline in `hopper-core` that turns a saved `ApiRequest` + cascading `ResolvedEnvironment` + cascading `ResolvedAuth` into an executable HTTP request—while catching configuration mistakes upfront and keeping decrypted secrets out of logs and error messages.

## Decisions

### 1. Template Expansion (`{{var}}` and `{{?var}}`)

- **Required placeholders (`{{key}}`):** Resolved recursively against the active `ResolvedEnvironment`. Missing keys or unset (`None`) values produce `ValidationIssue::MissingVariable`.
- **Optional placeholders (`{{?key}}`):** Resolve recursively when present with a value, and expand cleanly to `""` without error when missing or `None`. This allows URLs like `https://{{baseUrl}}{{?environment}}.domain.cloud/api` to omit `-dev`/`-qa` suffixes in production without defining empty variables.
- **Cycle & Syntax Protection:** Recursive variable expansion tracks an active resolution stack and reports `ValidationIssue::CyclicVariableReference` on cycles (`a -> b -> a`). Unclosed or empty placeholders report `ValidationIssue::MalformedTemplate`.
- **Secret Literal Boundary:** Plain variables and request fields may interpolate secret variables via `{{secret_key}}` (marking the resulting output as sensitive), whereas decrypted secret values themselves (`ResolvedValue::Secret` and `ResolvedAuthValue::Secret`) are treated as **literal** strings and are not re-parsed for `{{...}}` placeholders. This prevents literal characters in passwords/tokens from breaking parsing or leaking fragments into template error messages.

### 2. Multi-Issue Pre-Flight Validation (`Vec<ValidationIssue>`)

- Request preparation runs a standalone validation step (`prepare_request` / `WorkspaceService::validate_request`) that collects **all** issues into a `Vec<ValidationIssue>` rather than failing on the first error.
- Validated dimensions:
  - Template expansion across URL, enabled query parameters, enabled headers, body, and resolved authentication.
  - WHATWG URL validation (`url` crate): requires `http` or `https` scheme with a valid host, and percent-encodes enabled query parameters (plus `ApiKeyLocation::Query`).
  - Header safety: rejects empty header names and CR/LF (`\r`, `\n`) characters.
  - Body formatting: validates JSON syntax via `serde_json` whenever the effective `Content-Type` is `application/json` or `application/*+json`.
- Sensitive fields (interpolated secrets or auth headers/query keys) are tracked on `PreparedHttpRequest` and redacted (`[REDACTED]`) in `Debug` output and URL validation errors.

### 3. `HttpExecutor` Async Port Trait

- `hopper-core` defines `PreparedHttpRequest`, `HttpResponse`, `HttpError`, and the native async `HttpExecutor` trait (`-> impl Future<Output = Result<HttpResponse, HttpError>> + Send`).
- `MockHttpExecutor` lives in `hopper-core` so end-to-end orchestration (`CollectionStore` + `SecretVault` + cascading env/auth + validation + execution) is tested without network I/O.
- Real network execution will be implemented in a separate `hopper-http` crate in a follow-up story.

## Consequences

- **Positive:** UI and CLI can display a complete checklist of validation issues before sending (especially helpful after importing secret-free collections); secrets stay redacted across `Debug` and error reporting; HTTP transport remains cleanly decoupled behind `HttpExecutor`.
- **Trade-off:** `hopper-core` takes on `url`, `serde_json`, and `base64` (all pure Rust, `MIT OR Apache-2.0`, already audited).
