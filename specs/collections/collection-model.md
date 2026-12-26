# Feature: Collection and Request Domain Model

**Area:** collections  
**Status:** Active

## Context

Hopper organizes API requests inside collections and nested folders. Domain models must have stable unique identifiers, enforce required constructor invariants, encapsulate internal collections behind validated domain methods, and round-trip deterministically through versioned JSON serialization without relying on UI or filesystem libraries.

## Scenarios

### COL-001: Creating a collection with nested folders and requests preserves structure and unique IDs

- **Given** a new collection named `"Payments API"`
- **When** a root request `"Health Check"` and a folder `"V1"` containing a request `"Create Charge"` are added
- **Then** the collection contains both the root request and the `"V1"` folder with `"Create Charge"` inside it, and every collection, folder, and request has a distinct non-nil UUID

### COL-002: Collection JSON serialization preserves schema version and all request fields

- **Given** a collection containing an HTTP `POST` request with URL, query parameters, headers, and a JSON text body
- **When** the collection is serialized to JSON and deserialized back into a `Collection`
- **Then** the deserialized collection equals the original collection and carries the current schema version (`1`)

### COL-003: Blank names are rejected when creating or renaming collections, folders, and requests

- **Given** an empty or whitespace-only name such as `"   "`
- **When** constructing or renaming a `Collection`, `Folder`, or `ApiRequest`
- **Then** the operation returns `Err(DomainError::EmptyName { .. })` and leaves existing entity names unchanged

### COL-004: Removing nested requests or folders by ID updates the hierarchy cleanly

- **Given** a collection containing a root request and a nested subfolder containing another request
- **When** `remove_request` or `remove_folder` is called with an existing ID or a missing ID
- **Then** existing targets are removed from their parent (even when nested) and returned as `Some(...)`, while unknown IDs return `None` without altering the collection

### COL-005: Request description and cascading authentication round-trip cleanly

- **Given** a collection with `Bearer` authentication, a folder inheriting authentication, and a request with a `description` and `Inherit` or explicit `ApiKey` authentication
- **When** the collection is serialized to JSON and deserialized back, and effective auth is resolved for the request
- **Then** `description` and `auth` fields round-trip identically and `Inherit` resolves upward to the nearest non-`Inherit` ancestor (`Folder` → `Collection` → `None`)

### COL-006: Setting a default environment rejects unknown EnvironmentIds

- **Given** a collection containing one named environment `"Dev"`
- **When** `set_default_environment` is called with `"Dev"`'s ID, `None`, and an unknown `EnvironmentId`
- **Then** valid IDs and `None` succeed, while the unknown ID returns `Err(DomainError::EnvironmentNotFound(_))` without altering `default_environment_id`
