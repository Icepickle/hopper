# ADR-0007: Tree Mutations, Referential Impact Analysis, `Inconclusive` Test Outcomes, and Corruption Recovery

**Status:** Proposed  
**Date:** 2026-12-30

## Context

As Hopper grows beyond single-item CRUD into **Move Active Item** (Command Palette & context menu), **Tree Drag & Drop**, **Safe Delete**, **OpenAPI / `.hopper.json` Spec Sync**, and a future **headless CLI (`hopper-cli`)**, tree mutations introduce non-trivial integrity, environment, and recovery challenges:

1. **Upward test references break on move-out, delete, and spec sync:** Because Hopper Test DSL scripts enforce strict downward-only scoping ([ADR-0006](./0006-declarative-api-testing-and-dsl.md)), moving a Request or Folder *out* of an ancestor Folder's subtree (or into another Collection) breaks ancestor `use` / `when` references just like deleting it—even when the target UUID still exists elsewhere in the same collection.
2. **Environment & inheritance drift on move:** Moving a Request or Folder across folders or collections changes which cascading environment variables (`{{var}}`, `{{?var}}`), inherited authentication (`AuthConfig::Inherit`), and `RequestOptions` (timeout, TLS verification, redirect limits) apply to it.
3. **Whole-collection validation is too coarse once broken state is permitted:** Today, `save_*_draft` and `prepare_collection_for_test_run` run whole-collection `validate_collection_tests`. While that prevents creating broken links via Hopper's own UI, a single orphaned reference (from a forced delete/move, a Spec Sync, or a Git merge) would freeze saving *unrelated* requests and abort running *unrelated* healthy tests.
4. **Cross-collection moves span two `<uuid>.json` files:** Persisting two separate files introduces a partial-write / mid-flight crash window that must guarantee zero data loss.
5. **UI and CLI must share one domain implementation:** Duplicating move/delete/cleanup/impact logic between `hopper-ui` (Command Palette, Drag & Drop, Delete modal) and future `hopper-cli` would quickly drift.

## Decisions

### 1. Pure Core Module: `hopper-core::tree_ops`

Because `Collection`, `Folder`, `ApiRequest`, `TestSuite`, `TestStep`, `TestInvocation`, and `collect_request_template_references` already live in `hopper-core`, all mutation analysis, tree movement, and broken-reference cleanup live in a single pure module **`crates/hopper-core/src/tree_ops.rs`** (zero UI dependencies, zero `hopper-scripting` dependency):

- **Core types:**
  - `TreeNodeRef`: `Request(RequestId)` | `Folder(FolderId)`
  - `MoveDestination`: `CollectionRoot(CollectionId)` | `Folder { collection_id: CollectionId, folder_id: FolderId }`, paired with an optional `index: Option<usize>` (`None` appends—used by Command Palette / CLI; `Some(i)` inserts at position—reused directly by future Tree Drag & Drop).
  - `BrokenTestRef`: `{ owner_scope, owner_label, case_name: Option<String>, reference_kind: UseRequest | WhenStep | TopLevelWhen, target_id }`
  - `EnvVisibilityGap`: `{ request_id, request_name, missing_required: Vec<String>, missing_optional: Vec<String> }`
  - `InheritanceChange`: `{ item_name, auth_changed: bool, options_changed: bool }`
  - `MutationImpact`: `{ broken_test_refs, env_gaps, inheritance_changes }`
  - `CleanupSummary`: `{ removed_cases: Vec<(String, String)>, removed_entrypoints: Vec<String> }`
- **Pure analysis & mutation API:**
  - `analyze_move_impact(src_col, dst_col, src_env_sel, dst_env_sel, node, dest) -> Result<MutationImpact, TreeOpError>`
  - `analyze_delete_impact(col, node) -> Result<MutationImpact, TreeOpError>`
  - `move_within_collection(col, node, dest_folder, index) -> Result<(), TreeOpError>`
  - `move_between_collections(src_col, dst_col, node, dest_folder, index) -> Result<(), TreeOpError>`
  - `find_broken_test_references(col) -> Vec<BrokenTestRef>`
  - `prune_broken_test_references(col) -> CleanupSummary`
- **Secret-safety invariant:** `analyze_move_impact` inspects **only variable key names and enabled/present metadata**—it never decrypts secret values, so impact analysis works identically whether the vault is locked or unlocked. Encrypted secrets (`AuthValue::Secret`, `EnvironmentValue::Secret`) are encrypted with the workspace master key rather than a per-collection key, so they transfer cleanly across collections in the same workspace without decryption or re-encryption.

### 2. Impact Modal & Three-Choice Resolution (Option C)

Whenever `analyze_delete_impact` or `analyze_move_impact` reports `broken_test_refs` (or `env_gaps` / `inheritance_changes` on Move), the caller surfaces the structured `MutationImpact` report:

- **Non-blocking warnings (Move):** Missing `{{var}}` keys and `AuthConfig::Inherit` / `RequestOptions` changes are displayed clearly as warnings so the user sees drift before committing, without blocking the move.
- **Referential test breakage (Delete / Move-Out):** Offer three explicit actions (never silently mutating individual lines inside multi-step `define` blocks, which could leave a following `expect` silently asserting against the wrong step's response):
  1. **Cancel / Jump to Referencing Test** *(default)* — lets the user inspect and update the parent test manually.
  2. **Force (Mark Broken)** — commits the delete/move, immediately refreshes any clean open ancestor tabs (no screen switch required), and leaves affected parent tests visibly flagged with inline diagnostics (`Inconclusive` on test runs).
  3. **Commit & Prune Broken Tests** — commits the delete/move and invokes `prune_broken_test_references` in the same atomic save (previewing the exact cases and top-level `when` entrypoints to be removed).
- **On-demand recovery (`Clean Up Broken Test References`):** Exposed in the Command Palette (`Ctrl+P`) whenever `find_broken_test_references(active_col)` is non-empty (and via `hopper cleanup --dry-run` / `--apply` in future `hopper-cli`).

### 3. `TestCaseStatus::Inconclusive` & Non-Freezing Test Runs

Introduce a 3-state outcome on `TestCaseRunResult` and `TestRunReport` (backwards-compatible via `#[serde(default)]`):

- `Passed` (green) — executed and all assertions passed.
- `Failed` (red) — executed, but an HTTP error, validation error, extraction error, or assertion mismatch occurred.
- `Inconclusive` (amber) — could not execute because the case (or a `when` callee it depends on) contains a broken `use`/`when` reference or uncompilable draft.

Invariants:
- `TestRunReport` tracks `passed_cases`, `failed_cases`, and `inconclusive_cases`.
- `TestRunReport::all_passed()` returns `true` **only** when `failed_cases == 0 && inconclusive_cases == 0` (so CI never treats a broken suite as passing).
- All remaining healthy tests in the collection still execute and report normally—one broken folder test never blocks running the rest of the suite.

### 4. Scoped Save Validation (Unrelated Edits Never Frozen)

When saving an edited Request, Folder, or Collection draft:
- Always validate the **edited item's own** DSL syntax, downward scoping, and call-graph cycles.
- Compare `find_broken_test_references` **before vs. after** applying the edit:
  - Block (or prompt via Impact Modal) only if the edit **newly introduces** broken references in ancestor scopes (e.g., renaming a `define` helper still referenced by a parent).
  - Never block saving an unrelated Request/Folder merely because a *different* folder already has a pre-existing broken test reference from a forced delete, Spec Sync, or Git merge.

### 5. Cross-Collection Crash-Safe Persistence & Live UI Re-Keying

- **Destination-first write order:** Cross-collection moves always persist `<dest_uuid>.json` (atomic temp + `fsync` + rename via `LocalCollectionStore`) **first**, and only then remove the item from `<src_uuid>.json` and persist it.
- **Duplicate-ID guard:** Before inserting into `dest_col`, `move_between_collections` verifies that no `RequestId`, `FolderId`, or `TestCaseId` in the moved subtree already exists in `dest_col` (protecting against accidental re-runs after a partial crash).
- **UI dirty-draft guard & live state re-keying:**
  - Before moving a subtree across collections, prompt to save or discard any dirty drafts inside that subtree so unsaved edits cannot be stranded under the old `CollectionId`.
  - After persistence succeeds, `WorkspaceController` atomically re-keys `open_tabs`, `selected`, `request_drafts`, `folder_drafts`, and `revealed_secrets` to the new `CollectionId`, and refreshes clean open ancestor tabs in both source and destination collections immediately.

### 6. Spec Sync Integration (OpenAPI & `.hopper.json`)

Future Spec Sync will build directly on `hopper-core::tree_ops`:
- Match endpoints by stable identity (`RequestId`/`FolderId` for `.hopper.json`; `operationId` or `(HttpMethod, normalized path)` for OpenAPI).
- Update spec-owned fields while preserving local environments, encrypted secrets, custom auth/options, inline assertions, and `TestSuite`s.
- For endpoints removed in the updated spec, run `analyze_delete_impact` and **never silently delete**: default to **Keep** (or move into a `Deprecated` folder) when referenced by tests, and require explicit confirmation for deletions.

---

## Corruption & Failure Modes Matrix

| # | Failure / Corruption Vector | How It Can Occur | Current Behavior (v0.2.1) | ADR-0007 Prevention, Handling & Recovery |
| :- | :--- | :--- | :--- | :--- |
| 1 | **Orphaned `RequestId` in `TestStep::UseRequest`** | Force-delete Request; Spec Sync removes endpoint; Git merge/manual JSON edit | Delete blocked; if present via Git, blocks saving *any* item and aborts entire test run | Detected pre-mutation by `analyze_delete_impact`; if Force-applied or loaded from Git, unrelated saves still succeed, healthy tests still run, broken case reports **`Inconclusive`**, open clean ancestor tabs immediately refresh with inline diagnostic on the missing UUID, and **Prune Broken Test References** recovers in one step. |
| 2 | **Orphaned `TestCaseId` in `TestStep::When` or top-level `entrypoints`** | Force-delete Request/Folder owning a `define`; external edit/Git merge removing a helper | Same as #1 | Transitive callers (`A -> when B -> when <missing>`) are detected, marked **`Inconclusive`** on run, surfaced in diagnostics, and transitively pruned by `prune_broken_test_references`. |
| 3 | **Out-of-scope reference after in-collection Move** | Move Request/Folder from `Folder A` to sibling `Folder B` or `Collection` root (UUID still exists in collection, but is no longer downward of `Folder A`) | Move does not exist yet | `analyze_move_impact` validates **downward subtree visibility** per referencing scope (not merely collection-wide UUID presence). Same handling as #1; also trivially recoverable by moving the item back into `Folder A`. |
| 4 | **Folder containment cycle** | Moving `Folder A` into `Folder A` or its own descendant `Folder A/B` | Move does not exist yet | Hard-rejected by `TreeOpError::CannotMoveIntoSelfOrDescendant`; UI destination picker excludes the moved folder and all descendants. |
| 5 | **Partial write / crash mid cross-collection Move** | Power loss, disk full, or permission failure between writing `<dest>.json` and `<src>.json` | Move does not exist yet | **Destination-first** atomic persistence guarantees zero data loss. Worst case is a temporary duplicate across two isolated collection files (which can be inspected and deleted cleanly). Retrying checks `DuplicateIdInDestination` rather than creating duplicate IDs inside one file. |
| 6 | **Duplicate IDs inside a single collection** | Corrupt/hand-merged JSON or retried move without collision check | Not checked on move | `move_between_collections` rejects any colliding `RequestId`, `FolderId`, or `TestCaseId` before mutation (`TreeOpError::DuplicateIdInDestination`). |
| 7 | **Environment variable / Auth / Options drift after Move** | Moving a Request/Folder out of a Folder Override or Collection Environment that supplied `{{var}}`, inherited Bearer/OAuth2 auth, or `verify_tls` | Move does not exist yet | `analyze_move_impact` scans all requests in the moved subtree (keys/metadata only—vault-safe when locked) and displays non-blocking `EnvVisibilityGap` and `InheritanceChange` warnings before moving. |
| 8 | **Stale UI tabs / drafts / revealed secrets after cross-collection Move** | Moving an item that is open in a tab, has dirty edits, or has an unmasked secret in memory | Move does not exist yet | Dirty drafts in the moved subtree must be saved or discarded first; on move, `WorkspaceController` atomically re-keys `open_tabs`, `selected`, drafts, and `revealed_secrets` to the new `CollectionId` and refreshes clean open ancestor tabs in both collections immediately. |
| 9 | **Unreadable / syntactically corrupt `<uuid>.json` file** | Git conflict markers, truncated write, manual JSON typo | Already isolated by `LocalCollectionStore::list_resilient()` with a non-blocking load warning | Preserved unchanged; healthy collections load normally while the broken filename is reported in the warning banner. |
| 10 | **Partial multi-step DSL corruption from naive line deletion** | Auto-deleting only a single `use` or `when` line inside a multi-step `define`, leaving a trailing `expect` asserting against the wrong response | N/A | **Prevented by design:** `prune_broken_test_references` never strips individual lines out of a multi-step `define`; it prunes broken **whole cases** (transitively) and broken **top-level `when` entrypoints**, always with a preview list first. |

---

## Incremental Delivery Plan

1. **Slice 1 (`hopper-core` + `hopper-scripting`):**
   - Implement `crates/hopper-core/src/tree_ops.rs` (`analyze_move_impact`, `analyze_delete_impact`, `move_within_collection`, `move_between_collections`, `find_broken_test_references`, `prune_broken_test_references`).
   - Add `TestCaseStatus` (`Passed` | `Failed` | `Inconclusive`) and `inconclusive_cases` to `TestRunReport` and wire `Inconclusive` handling into `hopper-scripting::runner`.
   - Add Given-When-Then behavior specs under `specs/` + black-box integration tests.
2. **Slice 2 (`hopper-ui`):**
   - Implement destination-first cross-collection persistence, live tab/draft/secret re-keying, and scoped save validation in `WorkspaceController`.
   - Add **Move Active Item...** in Command Palette (`Ctrl+P`) and tree context menus with live `MutationImpact` preview modal.
   - Upgrade **Delete** to use the shared Impact Modal (`Cancel / Jump`, `Force (Mark Broken)`, `Delete & Prune Broken Tests`).
   - Add **`Clean Up Broken Test References (<N>)...`** to the Command Palette (visible only when broken references exist) and amber `INCONCLUSIVE` badges in the **Test Run** panel.
3. **Future Slices (Zero Core Rewrite):**
   - **Tree Drag & Drop** delegates directly to `analyze_move_impact` + `move_*` with `index: Some(pos)`.
   - **OpenAPI / `.hopper.json` Spec Sync** delegates removed-endpoint checks to `analyze_delete_impact`.
   - **`hopper-cli`** delegates `mv`, `rm`, `cleanup`, and `test` directly to `hopper-core::tree_ops` and `hopper-scripting`.

## Consequences

- **Positive:** Eliminates silent data loss on cross-collection moves; prevents broken tests from freezing unrelated editing or healthy test execution; avoids fragile AST line-splicing; unifies Command Palette Move, Drag & Drop, Delete, Spec Sync, and future CLI behind one pure `hopper-core` module.
- **Trade-off:** Introducing `Inconclusive` and allowing optional Force Delete/Move adds a small amount of UI state (broken-ref badges, scoped validation diffing, and Impact Modal), which is well worth the dramatically smoother refactoring UX.
