# Feature: Request Template Expansion, Validation, and Execution

**Area:** requests  
**Status:** Active

## Context

Before executing an `ApiRequest`, `hopper-core` resolves its cascading environment and authentication, expands `{{var}}` (required) and `{{?var}}` (optional) templates recursively, validates URLs, headers, and JSON bodies (collecting all issues into a `Vec<ValidationIssue>`), and delegates the resulting `PreparedHttpRequest` to an async `HttpExecutor`.

## Scenarios

### REQ-001: Required and optional placeholders expand across URL, query params, headers, and body

- **Given** a collection base environment (`baseUrl = "api"`), a `"Dev"` environment (`environment = "-dev"`), a `"Prod"` environment (no `environment` key), and a request targeting `https://{{baseUrl}}{{?environment}}.domain.cloud/items`
- **When** `prepare_request` is run under `"Dev"` and under `"Prod"`
- **Then** `"Dev"` prepares `https://api-dev.domain.cloud/items` and `"Prod"` prepares `https://api.domain.cloud/items` with zero validation issues

### REQ-002: Chained environment variables resolve recursively and cycles report CyclicVariableReference

- **Given** an environment with chained variables (`host = "api.example.com"`, `origin = "https://{{host}}"`, `endpoint = "{{origin}}/v1"`) and another with a cycle (`a = "{{b}}"`, `b = "{{a}}"`)
- **When** templates referencing `{{endpoint}}` and `{{a}}` are expanded
- **Then** `{{endpoint}}` resolves to `"https://api.example.com/v1"` and `{{a}}` produces a `ValidationIssue::CyclicVariableReference`

### REQ-003: Pre-flight validation collects all missing variables, malformed URLs, header errors, and invalid JSON bodies

- **Given** a request with an unresolvable URL variable `{{missing_host}}`, a malformed header name containing `\r\n`, and an `application/json` body containing invalid JSON `{ broken`
- **When** `prepare_request` is called
- **Then** preparation fails with a `Vec<ValidationIssue>` containing all three distinct issues (`MissingVariable`, `InvalidHeader`, `InvalidBodyFormat`)

### REQ-004: Malformed URLs without valid HTTP/HTTPS scheme or host are rejected

- **Given** a request whose expanded URL is `"not-a-valid-url"` or `"ftp://example.com/file"`
- **When** `prepare_request` is called
- **Then** preparation returns `ValidationIssue::InvalidUrl`

### REQ-005: Cascading auth (Bearer, Basic, ApiKey) is applied, unset secret auth fails validation, and secret values are redacted in Debug output

- **Given** requests configured with `Bearer` (secret token), `Basic` (username + secret password), `ApiKey` (query/header secret), and an unset secret `Bearer` (`ResolvedAuthValue::Secret(None)`)
- **When** `prepare_request` runs
- **Then** `Authorization: Bearer ...`, `Authorization: Basic ...`, and API key headers/query params are populated accurately while `redacted_url()` and `Debug` output of `PreparedHttpRequest` never reveal any secret values, and an unset secret credential fails with `ValidationIssue::MissingSecretCredential`

### REQ-006: Decrypted secrets containing template-like characters are treated literally and host/path secrets are redacted in redacted_url() and Debug output

- **Given** secret environment variables `raw_secret = "p@ss{{not_a_var"`, `tenant_host`, and `webhook_secret` referenced in a header and in the URL host and path (`https://{{tenant_host}}.example.com/services/{{webhook_secret}}`)
- **When** `prepare_request` runs
- **Then** the header value equals `"p@ss{{not_a_var"` with zero template errors, `redacted_url()` equals `"https://[REDACTED].example.com/services/[REDACTED]"`, and `Debug` output never exposes any plaintext secret

### REQ-007: WorkspaceService executes validated requests through HttpExecutor and blocks invalid requests

- **Given** a `WorkspaceService` wired with a persisted collection, unlocked `SecretVault`, and `MockHttpExecutor`
- **When** `execute_request` is called for a valid request (under a chosen named environment) and for an invalid request with missing variables
- **Then** the valid request is sent to `MockHttpExecutor` and returns its `HttpResponse`, while the invalid request fails with `ServiceError::Validation` without invoking `HttpExecutor`

### REQ-008: Explicit Content-Type and Authorization headers override body defaults and inherited auth without duplicates

- **Given** a request with an explicit `Content-Type: text/plain` header, a `RequestBody::Text` with `content_type: Some("application/json")` and non-JSON text `"hello"`, plus an explicit `Authorization` header while inheriting `Bearer` auth
- **When** `prepare_request` runs
- **Then** the explicit `Content-Type: text/plain` header wins for both headers and `PreparedBody::content_type()` (skipping JSON validation), and only the single explicit `Authorization` header is emitted

### REQ-009: HTTP header names, control characters, and custom HTTP methods follow RFC 9110 token rules

- **Given** requests with a space in a header name (`"Bad Header"`), a NUL byte in a header value, and an invalid custom method (`HttpMethod::Custom("BAD METHOD")` or `HttpMethod::Custom("")`)
- **When** `prepare_request` runs
- **Then** validation fails with `ValidationIssue::InvalidHeader` and `ValidationIssue::InvalidMethod`, while a valid custom method such as `HttpMethod::Custom("PURGE")` succeeds

### REQ-010: Request execution options cascade across collection, folder, and request and support environment templates

- **Given** a collection setting `verify_tls = "{{?verify_tls}}"` and `timeout_ms = 10000`, a folder overriding `follow_redirects = true`, a `"Dev"` environment setting `verify_tls = "false"`, and a `"Prod"` environment omitting `verify_tls`
- **When** `prepare_request` runs under `"Dev"`, under `"Prod"`, and with an invalid `"maybe"` value
- **Then** `"Dev"` resolves `verify_tls = false`, `follow_redirects = true`, `timeout = 10s`, `max_redirects = 3`; `"Prod"` inherits the safe default `verify_tls = true`; and `"maybe"` reports `ValidationIssue::InvalidOption`

### REQ-011: Form URL-encoded and multipart/form-data file upload bodies expand templates, encode RFC 7578 parts, and report missing files pre-flight

- **Given** requests configured with `RequestBody::FormUrlEncoded` (containing a secret template variable) and `RequestBody::MultipartForm` (containing a text field and a templated file path, plus a missing file path)
- **When** `prepare_request` executes
- **Then** `FormUrlEncoded` sets `application/x-www-form-urlencoded`, percent-encodes values, and taints `PreparedBody` as sensitive; `MultipartForm` generates a boundary, attaches `Content-Disposition` + inferred `Content-Type` + file bytes; and a missing upload file fails pre-flight with `ValidationIssue::InvalidBodyFormat`

### REQ-012: XML bodies are validated for well-formedness and formatted cleanly with 2-space indentation

- **Given** a compact well-formed XML document (`<?xml version="1.0"?><order id="42"><item sku="A1">Widget</item><empty/></order>`) and a malformed XML document with mismatched closing tags (`<order><item>Widget</order>`)
- **When** `validate_xml` and `format_xml_pretty` execute (and when `prepare_request` validates an `application/xml` body)
- **Then** the valid XML passes validation and formats with 2-space indentation while keeping leaf elements inline, and malformed XML fails with a mismatched-tag diagnostic

### REQ-013: Core diagnostics redact jar-injected cookies in attempt summaries and traces, inspect variable layers safely, and decode response previews

- **Given** a prepared HTTP request with an attached `CookieJar` holding a matching session cookie, a collection with cascading base/named/folder variables (including secrets and `{{?optional}}` tokens), and UTF-8/JSON/Latin-1 HTTP responses
- **When** `RequestAttemptSummary::from_prepared`, `format_outcome_trace`, `inspect_request_variables`, and `build_response_preview` run
- **Then** the attempt summary and Markdown/JSON trace report include `Cookie: [REDACTED]` without leaking cookie values, `inspect_request_variables` reports each token's winning source layer and masks secrets as `"[SECRET]"`, and response preview decoding safely preserves UTF-8 char boundaries and JSON formatting

### REQ-014: Unified core runner executes requests with BaseOnly selection, CookieJar, layered proxy, and OAuth2 token proxy

- **Given** a persisted collection with `cookie_jar_enabled = true`, a base variable `host = "base.example.com"`, a default `"Dev"` environment overriding `host = "dev.example.com"`, collection-level OAuth2 Client Credentials, and an `ExecutionContext` with a `GlobalProxyConfig` and active `CookieJar` session cookie
- **When** `WorkspaceService::execute_request_in_context` runs with `EnvironmentSelection::BaseOnly`
- **Then** the executed request resolves `host = "base.example.com"`, attaches the collection's layered proxy and `CookieJar`, acquires and caches the OAuth2 access token through `ExecutionContext`, and returns `ExecutionOutcome::Success` whose attempt summary contains redacted `Authorization` and `Cookie` headers

### REQ-015: API Key header authentication supports optional value prefixes (including templates) while ignoring prefixes for query parameters

- **Given** requests configured with `ResolvedAuth::ApiKey` targeting `Header` (`key = "Authorization"`, `prefix = Some("ApiKey")`, secret value), a templated header prefix (`prefix = Some("{{scheme}}")`), `Query` placement with `prefix = Some("ApiKey")`, and a legacy collection JSON `AuthConfig::ApiKey` omitting `"prefix"`
- **When** `prepare_request` executes on each request and the legacy JSON is deserialized
- **Then** header placement emits `Authorization: ApiKey <value>` marked sensitive and redacted in `Debug` output, templated prefixes expand cleanly against the active environment, query placement ignores the prefix and sends only the raw key/value redacted in `redacted_url()`, and legacy JSON deserializes cleanly with `prefix = None`
