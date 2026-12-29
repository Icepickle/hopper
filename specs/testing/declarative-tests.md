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
