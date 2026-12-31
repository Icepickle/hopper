# Feature: Tree Mutations, Referential Impact Analysis, and Recovery

**Area:** collections  
**Status:** Active

## Context

Requests and folders can be moved within a collection (including reordering), moved across collections in the same workspace, or deleted. Because Hopper Test DSL scripts enforce downward-only scoping and requests inherit cascading environments, authentication, request options, proxies, and cookie jar settings, `hopper-core::tree_ops` provides pure domain mutation, impact analysis, broken-reference pruning, and cross-collection ID collision detection shared by both the desktop UI and future CLI tooling.

## Scenarios

### TREE-001: Moving requests and folders within and across collections enforces containment, ordering, and ID-collision guards

- **Given** a source collection containing root requests, nested folders (`Parent` → `Child`), and a request carrying encrypted authentication, plus a destination collection
- **When** `move_within_collection` reorders or moves requests and folders (with `None` append, clamped post-removal `Some(index)`, same-slot no-op, and invalid self/descendant target), and `move_between_collections` moves a request or folder to the destination collection (including a retry where the ID already exists in the destination)
- **Then** same-collection moves place items at the exact post-removal index (returning `Ok(false)` on a same-slot no-op), moving a folder into itself or a descendant fails with `CannotMoveIntoSelfOrDescendant`, cross-collection moves preserve UUIDs and encrypted secrets untouched without decryption, and colliding IDs in the destination fail with `DuplicateIdInDestination`

### TREE-002: Impact analysis detects downward-scope test breakage, delta environment gaps (including DSL templates), and inheritance drift without decrypting secrets

- **Given** a source collection with a locked vault holding an encrypted base secret, plain base/named variables, folder overrides, a parent folder test referencing a child request (`use`) and child helper (`when`), a child request referencing both environment-provided and runtime-only `{{var}}` placeholders (across request fields and `TestSuite` expressions), and a destination collection with different environment variables, auth, request options, proxy config, and cookie jar setting
- **When** `analyze_move_impact` (both in-collection move-out to a sibling folder and cross-collection move) and `analyze_delete_impact` run without unlocking the vault
- **Then** both operations succeed without decrypting secrets; `analyze_move_impact` flags parent test references broken by leaving downward scope (even when the target UUID remains in the same collection), reports only newly lost (delta) environment variables across request fields and moved `TestSuite` expressions while honoring carried folder overrides and ignoring already-unset runtime variables, and accurately reports `auth`, `options`, `proxy`, and `cookie_jar` inheritance changes; and `analyze_delete_impact` flags all affected upward `use`, `when`, and top-level entrypoint references

### TREE-003: Broken reference detection, fixed-point transitive pruning, and cross-collection ID collision detection

- **Given** a collection containing an orphaned `UseRequest` step, an orphaned `When` step inside case `B` called transitively by case `A` and top-level entrypoint `when A`, an out-of-scope `UseRequest` pointing to a sibling folder, an unrelated healthy case `ok_case`, and an unrelated call cycle (`c1 <-> c2`), plus a second collection sharing a duplicate `RequestId` and `FolderId`
- **When** `find_broken_test_references`, `prune_broken_test_references`, and `find_cross_collection_id_collisions` run
- **Then** `find_broken_test_references` reports every orphaned and out-of-scope `UseRequest`, `WhenStep`, and `TopLevelWhen`; `prune_broken_test_references` iterates to a fixed point removing broken whole cases (`B`, transitive caller `A`) and orphaned entrypoints (`when A`) while preserving healthy `ok_case` and leaving the unrelated cycle untouched (with zero partial line-splicing); and `find_cross_collection_id_collisions` reports every colliding `RequestId`, `FolderId`, and `TestCaseId` across collections
