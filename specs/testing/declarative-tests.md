# Feature: Declarative API Testing & Ephemeral Runtime Layer

**Area:** testing  
**Status:** Active

## Context

Hopper models declarative API tests as a non-proprietary JSON AST (`TestSuite`, `TestCase`, `AssertionRule`, `ExtractRule`, `TestRunReport`) attached to Collections, Folders, and Requests, backed by a 4th ephemeral secret-tainted runtime variable layer (`RuntimeOverrides`) above Collection Base, Named Environment, and Folder Overrides.

## Scenarios

### TST-001: TestSuite AST round-trips in Collection JSON, preserves backward compatibility, and remaps IDs on duplicate/import

- **Given** a Collection with Request-level inline assertions and a named `define` case, a Folder-level `define` case referencing that Request (`UseRequest`) and Request test case (`When`), and a legacy Collection JSON omitting the `"tests"` field
- **When** the Collection is serialized/deserialized, the legacy JSON is deserialized, and the Folder is duplicated
- **Then** empty test suites omit `"tests"` from JSON, legacy JSON loads with empty `TestSuite`s, populated `TestSuite`s round-trip losslessly, `has_any_tests()` reports true up the ancestor chain, and duplicating the Folder mints fresh `RequestId`s and `TestCaseId`s while remapping downward `UseRequest` and `When` references to the cloned IDs

### TST-002: Ephemeral 4th runtime layer overrides folder/env variables, skips decrypting shadowed secrets, and preserves secret tainting

- **Given** a Collection with a locked vault holding an encrypted base secret `api_key`, a named environment setting `host = "dev.example.com"`, and a folder overriding `version = "v1"`
- **When** the request environment and execution plan are resolved with `RuntimeOverrides` overriding `api_key` with a secret `SecretText("ephemeral-tok")` and `version = "v2"`
- **Then** resolution succeeds while the vault is locked (shadowed base secret is not decrypted), `version` resolves to `"v2"`, `api_key` resolves as a secret-tainted value whose `Debug` output and `PreparedHttpRequest::Debug` redact `"ephemeral-tok"`, and `execute_collection_request_with_overrides` sends the overridden URL and secret header

### TST-003: Assertion evaluator checks status, content-type, size, duration, headers, JSONPath, XMLPath, and regex-lite patterns at once

- **Given** an HTTP JSON response and an HTTP XML response with status, headers, latency, and body payloads, plus a mix of passing and failing `AssertionRule`s (including `Range`, `OneOf`, `Bounds`, `DurationMs`, `Matches` regex, `JsonPath`, and 1-based `XmlPath`)
- **When** `evaluate_assertions` runs against each response
- **Then** every rule is evaluated without short-circuiting, passing rules report `passed = true`, and failing rules report accurate `expected`, `actual`, and diagnostic `message` fields

### TST-004: JSONPath and standard 1-based XPath extractors resolve fields, attributes, and lengths while rejecting 0-based XPath pre-flight

- **Given** JSON and XML HTTP responses containing nested objects, quoted keys, arrays, XML attributes, and inner text
- **When** `evaluate_extractions` runs with `ExtractFormat::Json`, `ExtractFormat::Xml`, and `ExtractFormat::Header`, and `validate_extract_rule` checks a 0-based XPath `/order/item[0]`
- **Then** JSONPath resolves `.field`, `['quoted']`, `[0]`, `[-1]`, and `.length()`; XPath resolves 1-based `/order/item[1]/@sku` and `/order/item[2]/text()`; headers resolve case-insensitively; and `/order/item[0]` is rejected pre-flight as invalid 1-based XPath

### TST-005: Secret-marked extractions, sensitive headers, and secret-tainted assertion expressions stay redacted in diffs and reports

- **Given** an HTTP response carrying a `Set-Cookie` session cookie and a JSON `apiKey` token, an `ExtractRule` with `secret = true`, a header extraction for `Set-Cookie`, and failing `AssertionRule`s referencing a secret `TestContext` value and `Set-Cookie`
- **When** `evaluate_extractions`, `TestContext::merge`, `evaluate_assertions`, and `TestRunReport::from_results` run
- **Then** both extracted entries are stored as secret-tainted `ResolvedValue::Secret`, `TestContext::Debug` never contains either raw secret, and serialized `TestRunReport` JSON redacts all secret expected/actual values as `[REDACTED]`
