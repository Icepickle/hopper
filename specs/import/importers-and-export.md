# Feature: Open-Standard Importers & Secret-Free Collection Export

**Area:** import  
**Status:** Active

## Context

`hopper-import` provides vendor-neutral, open-standard import and export capabilities (cURL, OpenAPI 3.0/3.1 & Swagger 2.0 in JSON/YAML, and Hopper's secret-free native JSON format) while strictly preserving Hopper's zero-plaintext-secrets invariant.

## Scenarios

### IMP-001: Parsing cURL commands extracts method, URL, query params, headers, JSON body, options, and isolates literal secrets

- **Given** multi-line POSIX `curl` commands using both space-separated (`-H`, `-X`, `--max-time 15`) and `=`-joined (`--header=`, `--data-raw=`, `--max-time=15`, `--user=`, `--url=`) flags, query parameters, `Authorization: Bearer <literal-token>`, sensitive headers (`X-API-Key`, `Cookie`, `Proxy-Authorization`), URL userinfo (`https://user:pass@host`), `-k`, `-L`, and a JSON payload
- **When** `parse_curl` parses the command
- **Then** the resulting `ApiRequest` has the expected method, split query params, non-secret headers, `application/json` body, `verify_tls = false`, `follow_redirects = true`, `timeout_ms = 15000`, `AuthConfig::Bearer`/`ApiKey`/`Basic` with `AuthValue::Secret(None)` (never plaintext), strips/redacts literal `Cookie`/`Proxy-Authorization` headers and URL userinfo with warnings, and holds any extracted literal auth credential in zeroizing `extracted_secret_auth` redacted from `Debug`

### IMP-002: Exporting a request as cURL supports POSIX, PowerShell, and Windows cmd while redacting credentials and preserving templates

- **Given** an `ApiRequest` with query parameters, headers, JSON body, TLS/redirect options, and either a literal/secret Bearer auth or a `{{api_token}}` template Bearer auth
- **When** `export_request_as_curl` and `export_request_as_curl_for_shell` (`Posix`, `PowerShell`, `Cmd`) format the command
- **Then** the literal/secret token is emitted as `Authorization: Bearer [REDACTED]` (never exposing plaintext), `{{api_token}}` is preserved verbatim, `PowerShell` emits `curl.exe` with single-quote escaping, and `Cmd` emits `curl.exe` with double-quote escaping

### IMP-003: Importing an OpenAPI 3.x YAML spec derives named environments from servers, groups by tags, maps auth skeletons, and synthesizes JSON bodies

- **Given** an OpenAPI 3.0.3 YAML document defining two `servers[]` (`Dev`, `Prod`) with distinct per-server `variables` defaults, multiple `securitySchemes` with top-level `security: [...]` ordering, a `$ref` request body schema, and tagged endpoints with path-level parameters overridden by operation-level parameters of the same `(name, in)`
- **When** `parse_openapi_preview` and `build_collection` execute
- **Then** the collection contains `Dev` and `Prod` named environments with their own scoped server variables and `base_url` (with `Dev` as default), selects the top-level `security` scheme skeleton as `AuthValue::Secret(None)`, deduplicates overridden parameters by `(name, in)`, groups endpoints under tag folders targeting `{{base_url}}/vehicles/{{vehicleId}}`, and synthesizes a sample JSON request body

### IMP-004: Importing a Swagger 2.0 JSON spec with relative basePath supports BOM stripping, warnings, and in-place base_url/name overrides

- **Given** a UTF-8 BOM-prefixed Swagger 2.0 JSON document defining `basePath: "/api/v1"` with no `host`, an unsupported `in: "cookie"` API key scheme or unresolvable external `$ref`, and a `GET /health` path
- **When** `parse_openapi_preview` parses the document and `build_collection` applies custom `collection_name` and `base_url_override` (including Hopper `{{service}}{{?env}}` templates)
- **Then** preview strips the BOM cleanly, emits actionable warnings for the missing host and unsupported/unresolvable constructs, and the materialized collection uses the custom name, sets `base_url` in Base Environment (trailing slash normalized), and targets `{{base_url}}/health`

### IMP-005: Secret-free native Hopper export preserves IDs deterministically while stripping secrets and local file paths, and re-import preserves network config and mints fresh IDs

- **Given** a `Collection` containing encrypted secret base/named env vars, encrypted Bearer auth, an enabled Cookie Jar, a manual proxy with encrypted password, a default named environment, and a folder request with a `MultipartForm` local file path
- **When** `export_collection_secret_free` runs (with and without `include_named_environments`) and `import_hopper_collection_json` re-imports the JSON
- **Then** exported JSON contains zero ciphertext and zero local file paths, reports exact stripped secret and file-path counts, preserves original `CollectionId`/`FolderId`/`RequestId`/`EnvironmentId` deterministically for clean Git diffs, preserves secret variable keys and `AuthValue::Secret(None)` slots, and re-importing preserves `cookie_jar_enabled` and `ProxyConfig` (with password stripped to `None`) while minting fresh non-colliding `CollectionId`, `FolderId`, `RequestId`, and remapped `default_environment_id`

### IMP-006: Exporting API Key header auth as cURL includes optional prefixes while keeping secrets redacted

- **Given** an `ApiRequest` with `AuthConfig::ApiKey` targeting `Header` (`key = "Authorization"`, `prefix = Some("ApiKey")`) using either a secret value or a `{{api_key}}` template, and another targeting `Query` with `prefix = Some("ApiKey")`
- **When** `export_request_as_curl` runs
- **Then** header export emits `Authorization: ApiKey [REDACTED]` for secret values and `Authorization: ApiKey {{api_key}}` for template values, while query export omits the prefix
