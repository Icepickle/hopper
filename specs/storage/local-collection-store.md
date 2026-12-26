# Feature: Local JSON Collection Store

**Area:** storage  
**Status:** Active

## Context

`LocalCollectionStore` implements the async `CollectionStore` port by persisting each collection as a single pretty-printed JSON file (`<uuid>.json`) inside a configured workspace directory. Writes must be atomic, cross-platform safe, and resilient to missing collections, unsupported schema versions, or malformed files.

## Scenarios

### STO-001: Saving a collection writes one pretty-printed JSON file per collection and loads it identically

- **Given** an empty local storage directory and a valid collection with ID `id`
- **When** `save` is called and then `load(id)` is called
- **Then** `<id>.json` exists as readable pretty-printed JSON containing `"schema_version": 1`, and `load(id)` returns an identical `Collection`

### STO-002: Listing collections returns deterministic results and ignores unrelated files

- **Given** a local storage directory containing two saved collections (`"Beta"` and `"Alpha"`) plus an unrelated `"notes.txt"` file
- **When** `list` is called
- **Then** both collections are returned sorted deterministically by name (then ID) and `"notes.txt"` is ignored without error

### STO-003: Deleting a collection removes it and subsequent loads fail with NotFound

- **Given** a local storage directory containing a saved collection with ID `id`
- **When** `delete(id)` is called
- **Then** the collection file is removed from disk, subsequent `load(id)` or `delete(id)` calls return `StoreError::NotFound`, and listing from a new `LocalCollectionStore` instance does not return the deleted collection

### STO-004: Updating an existing collection replaces it atomically without leftover temporary files

- **Given** a saved collection `"Initial Name"` on disk
- **When** the collection is renamed to `"Updated Name"` and `save` is called again
- **Then** `load(id)` returns `"Updated Name"` and no leftover temporary files remain in the storage directory

### STO-005: Malformed JSON or unsupported schema version returns a structured Storage error

- **Given** a `.json` file in the storage directory containing malformed JSON or an unsupported `schema_version`
- **When** `load(id)` is called
- **Then** `load` returns `Err(StoreError::Serialization(_))` or `Err(StoreError::UnsupportedSchemaVersion { .. })` without panicking

### STO-006: Filename vs. CollectionId mismatches fail cleanly and list ignores non-canonical filenames

- **Given** a `<other-uuid>.json` file whose JSON body holds a different collection ID, plus a non-canonical `<UUID>.JSON` file in the same directory
- **When** `load(other_uuid)` and `list()` are called
- **Then** `load(other_uuid)` returns `Err(StoreError::IdMismatch { .. })`, and `list()` ignores non-canonical filenames such as uppercase `.JSON`
