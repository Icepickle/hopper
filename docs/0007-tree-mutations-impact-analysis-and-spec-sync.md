# ADR-0007: Tree Mutations, Referential Impact Analysis, `Inconclusive` Test Outcomes, and Corruption Recovery

**Status:** Proposed  
**Date:** 2026-12-30

## Context

As Hopper grows beyond single-item CRUD into **Move Active Item** (Command Palette & context menu), **Tree Drag & Drop**, **Safe Delete**, **OpenAPI / `.hopper.json` Spec Sync**, and a future **headless CLI (`hopper-cli`)**, tree mutations introduce non-trivial integrity, environment, and recovery challenges:

1. **Upward test references break on move-out, delete, and spec sync:** Because Hopper Test DSL scripts enforce strict downward-only scoping ([ADR-0006](./0006-declarative-api-testing-and-dsl.md)), moving a Request or Folder *out* of an ancestor Folder's subtree (or into another Collection) breaks ancestor `use` / `when` references just like deleting it—even when the target UUID still exists elsewhere in the same collection.
2. **Environment & inheritance drift on move:** Moving a Request or Folder across folders or collections changes which cascading environment variables (`{{var}}`, `{{?var}}`), inherited authentication (`AuthConfig::Inherit`), `RequestOptions`, Collection `ProxyConfig`, and per-collection `CookieJar` isolation apply to it.
3. **Whole-collection validation is too coarse once broken state is permitted:** Today, `save_*_draft` and `prepare_collection_for_test_run` re-compile open scripts and run whole-collection `validate_collection_tests`. While that prevents creating broken links via Hopper's own UI, a single orphaned reference (from a forced delete/move, a Spec Sync, or a Git merge) would freeze saving *unrelated* requests, block non-DSL edits on the affected folder itself, and abort running *unrelated* healthy tests.
4. **Cross-collection moves span two `<uuid>.json` files:** Persisting two separate files introduces a partial-write / mid-flight crash window that must guarantee zero data loss and prevent single-ID map collisions in `WorkspaceController`.
5. **UI and CLI must share one domain implementation:** Duplicating move/delete/cleanup/impact logic between `hopper-ui` (Command Palette, Drag & Drop, Delete modal) and future `hopper-cli` would quickly drift.

## Decisions

### 1. Pure Core Module: `hopper-core::tree_ops`

Because `Collection`, `Folder`, `ApiRequest`, `TestSuite`, `TestStep`, `TestInvocation`, and `collect_request_template_references` already live in `hopper-core`, all mutation analysis, tree movement, and broken-reference cleanup live in a single pure module **`crates/hopper-core/src/tree_ops.rs`** (zero UI dependencies, zero `hopper-scripting` dependency):

- **Core types:**
  - `TreeNodeRef`: `Request(RequestId)` | `Folder(FolderId)`
  - `MoveDestination`: `CollectionRoot(CollectionId)` | `Folder { collection_id: CollectionId, folder_id: FolderId }`, paired with `index: Option<usize>`:
    - `None` appends to the target `Vec` (used by Command Palette / CLI).
    - `Some(i)` specifies the **post-removal insertion index** (clamped to `0..=target_vec.len()`) so future Tree Drag & Drop can pass a deterministic slot index directly. Moving a node onto its existing parent and same index is a clean no-op (does not bump `revision`).
  - `BrokenTestRef`: `{ owner_scope, owner_label, case_name: Option<String>, reference_kind: UseRequest | WhenStep | TopLevelWhen, target_id }`
  - `EnvVisibilityGap`: `{ item_label, lost_required: Vec<String>, lost_optional: Vec<String> }`
  - `InheritanceChange`: `{ item_label, auth_changed: bool, options_changed: bool, proxy_changed: bool, cookie_jar_changed: bool }`
  - `MutationImpact`: `{ broken_test_refs, env_gaps, inheritance_changes }`
  - `CleanupSummary`: `{ removed_cases: Vec<(String, String)>, removed_entrypoints: Vec<String> }`
  - `CrossCollectionIdCollision`: `{ id_kind: Request | Folder | TestCase, id: Uuid, collections: Vec<(CollectionId, String)> }`
- **Pure analysis & mutation API:**
  - `analyze_move_impact(src_col, dst_col, src_env_sel, dst_env_sel, node, dest) -> Result<MutationImpact, TreeOpError>`
  - `analyze_delete_impact(col, node) -> Result<MutationImpact, TreeOpError>`
  - `move_within_collection(col, node, dest_folder, index) -> Result<bool, TreeOpError>` *(returns `false` on no-op)*
  - `move_between_collections(src_col, dst_col, node, dest_folder, index) -> Result<(), TreeOpError>`
  - `find_broken_test_references(col) -> Vec<BrokenTestRef>`
  - `prune_broken_test_references(col) -> CleanupSummary` *(iterates to a **fixed point**, removing broken `define` cases and any callers transitively referencing pruned cases plus broken top-level `when` entrypoints; leaves unrelated validation issues such as call cycles untouched)*
  - `find_cross_collection_id_collisions(collections: &[Collection]) -> Vec<CrossCollectionIdCollision>`
- **Accurate `EnvVisibilityGap` computation:**
  - Scans template references across **both** request fields (`collect_request_template_references`) **and** `TestSuite` expressions (`inline_assertions`, `with`, `expect`, `return`, `entrypoints`) on every Request and Folder inside the moved subtree.
  - Simulates the post-move cascade including the moved Folder's own `environment_overrides` (and nested subfolder overrides) and nested `{{...}}` expansion inside plain variables (treating disabled or `None`-valued keys as missing).
  - Reports **newly lost (delta)** variables (`present_in_source && !present_in_simulated_dest`) so helper requests whose `{{id}}` / `{{api_key}}` come from runtime `with { ... }` bindings do not emit false-positive noise on every move.
- **Secret-safety & vault read-only invariant:**
  - `analyze_move_impact` and `analyze_delete_impact` inspect **only variable key names and enabled/present metadata**—they never decrypt secret values, so dry-run impact analysis works identically whether the vault is locked or unlocked.
  - Committing any move, delete, or prune still obeys `VaultStatus::is_writable()` (blocked in `LockedReadOnly` and `CorruptedVault`).
  - Because `hopper-secrets` binds `SECRET_AAD` to static `b"hopper-secret-v1"` (workspace master key, not `CollectionId`), encrypted secrets inside moved Requests/Folders transfer cleanly across collections in the same workspace without decryption or re-encryption.

### 2. Impact Modal & Three-Choice Resolution (Option C)

Whenever `analyze_delete_impact` or `analyze_move_impact` reports `broken_test_refs` (or `env_gaps` / `inheritance_changes` on Move), the caller surfaces the structured `MutationImpact` report:

- **Non-blocking warnings (Move):** Newly lost `{{var}}` keys and `Auth` / `RequestOptions` / `ProxyConfig` / `CookieJar` inheritance changes are shown clearly before committing without blocking the move.
- **Referential test breakage (Delete / Move-Out):** Offer three explicit actions (never silently deleting individual lines inside multi-step `define` blocks, which could leave a trailing `expect` silently asserting against the previous step's response):
  1. **Cancel / Jump to Referencing Test** *(default)* — lets the user inspect and update the parent test manually.
  2. **Force (Mark Broken)** — commits the delete/move, immediately refreshes clean open ancestor tabs (no screen switch required), and leaves affected parent tests visibly flagged with inline diagnostics (`Inconclusive` on test runs).
  3. **Commit & Prune Broken Tests** — commits the delete/move and invokes `prune_broken_test_references` in the same atomic save (previewing the exact cases and top-level `when` entrypoints to be removed).
- **On-demand recovery (`Clean Up Broken Test References`):** Exposed in the Command Palette (`Ctrl+P`) only when `find_broken_test_references(active_col)` is non-empty (and via `hopper cleanup --dry-run` / `--apply` in future `hopper-cli`).

### 3. `TestCaseStatus::Inconclusive`, Zero-Side-Effect Pre-Check & Non-Freezing Test Runs

Introduce a 3-state outcome on `TestCaseRunResult` and `TestRunReport`:

- `TestCaseStatus`: `Passed` (green) | `Failed` (red — real HTTP/validation/extraction/assertion failure) | `Inconclusive` (amber — could not run due to a broken `use`/`when` reference, cycle, or uncompilable dirty draft).
- **Backwards-compatible serde contract:** `TestCaseRunResult` retains `passed: bool` and adds `#[serde(default, skip_serializing_if = "Option::is_none")] pub status: Option<TestCaseStatus>`, with an `effective_status(&self) -> TestCaseStatus` helper (falling back to `Passed` if `passed` else `Failed` when deserializing older v1 reports) and constructors enforcing `passed == (status == TestCaseStatus::Passed)`. `TestRunReport` adds `#[serde(default)] pub inconclusive_cases: usize`; `all_passed()` returns `failed_cases == 0 && inconclusive_cases == 0` so CI never treats a broken suite as green.
- **Zero-side-effect pre-execution reachability check:** Before executing any entrypoint, `hopper-scripting::runner` walks that entrypoint's transitive `when` call graph against `find_broken_test_references` (and cycle checks). If any reachable `use` or `when` step is broken, the entrypoint is immediately recorded as **`Inconclusive`** with **zero HTTP requests sent** (so e.g. step 1 `POST /charges` never fires before discovering step 2 is broken).
- **Clean-script bypass & dirty-draft handling during `Run All Tests`:**
  - When an open draft's `test_script` is **unchanged** from the persisted formatted script, `prepare_collection_for_test_run` keeps the persisted `TestSuite` AST directly instead of re-compiling it—so a clean open ancestor tab holding a Force-broken UUID does not abort the suite and instead lets `runner` mark only the broken cases `Inconclusive` while running every healthy test.
  - When an open **dirty** draft fails to compile during `Run All Tests`, `prepare_collection_for_test_run` records an `Inconclusive` result for that scope (carrying its compile diagnostic) rather than aborting unrelated healthy scopes.

### 4. Scoped Save Validation (Unrelated Edits & Non-DSL Edits Never Frozen)

When saving an edited Request, Folder, or Collection draft:
- **Clean-script bypass on non-DSL edits:** If `draft.test_script` is unchanged from the persisted formatted script (e.g., the user only edited Environment Overrides, Auth, or Request headers on a Folder/Collection that already has a pre-existing broken test), `save_*_draft` preserves the persisted `TestSuite` AST without re-compiling it, so non-DSL edits save cleanly.
- **Dirty-script compilation:** If the user explicitly edited `draft.test_script`, that script compiles as a single unit (so fixing or pruning any broken reference inside that edited script is required before saving that script).
- **Delta ancestor check:** Compare `find_broken_test_references` **before vs. after** applying the candidate edit:
  - Block (or prompt via Impact Modal) only when the edit **newly introduces** broken references in ancestor scopes (e.g., renaming a `define` helper still referenced by a parent).
  - Never block saving an unrelated Request/Folder merely because a *different* folder already holds a pre-existing broken test reference.

### 5. Cross-Collection Crash-Safe Persistence, Duplicate-ID Recovery & Complete UI Re-Keying

- **Destination-first write order:** Cross-collection moves always persist `<dest_uuid>.json` (atomic temp + `fsync` + rename via `LocalCollectionStore`) **first**, and only then remove the item from `<src_uuid>.json` and persist it.
- **Duplicate-ID guard & workspace-load recovery:**
  - `move_between_collections` rejects any colliding `RequestId`, `FolderId`, or `TestCaseId` in `dest_col` (`TreeOpError::DuplicateIdInDestination`).
  - Because `WorkspaceController`'s draft/response maps (`request_drafts`, `folder_drafts`, `last_validation`, `last_responses`, `last_assertions`) are keyed by single `RequestId`/`FolderId`:
    1. `delete_request` / `delete_folder` and `prune_closed_items` must verify `draft.collection_id == collection_id` before removing or keeping entries (preventing deleting a duplicate in Collection A from wiping drafts or leaving stale `collection_id` pointers for Collection B).
    2. `reload_collections()` runs `find_cross_collection_id_collisions(&self.collections)` and surfaces a non-blocking recovery warning banner whenever two collections share an ID (e.g., after a mid-move crash or manual file copy), paired with a recovery action to **Remint Duplicate IDs** in one copy or delete the duplicate.
- **Complete UI & async-task cleanup / re-keying on move:**
  - **Dirty-draft guard:** Require saving or discarding dirty drafts inside the moved subtree before executing a move so unsaved edits cannot be stranded under the old `CollectionId`.
  - **Abort affected background tasks:** Before committing a move, abort any `in_flight` HTTP execution, `pending_test_run`, or `pending_oauth2_op` (including `Discovered { target: SecretFieldKey }`) targeting the source or destination collection(s).
  - **Re-key & invalidate all UI state:** Atomically update `open_tabs`, `selected`, `request_drafts`, `folder_drafts`, and `revealed_secrets` to the new `CollectionId`; zeroize/clear or re-key `EditorViewState` transient maps (`auth_secret_inputs`, `env_secret_inputs`, `oidc_issuer_inputs`) and invalidate `request_inspection_cache` on **both** in-collection and cross-collection moves.
  - **Ancestor tab refresh & name collisions:** Refresh clean open ancestor `FolderDraft` / `CollectionDraft` tabs in **both** source and destination collections immediately so renamed/disambiguated display paths (e.g., `'Ping'` → `'./Ping'` or `'Sub/Ping'` on name collision) stay clean without requiring a screen switch. Dirty open parent tabs in the destination collection will surface any new ambiguity via their live diagnostics.

### 6. Spec Sync Integration (OpenAPI & `.hopper.json`)

Future Spec Sync will build directly on `hopper-core::tree_ops`:
- Match endpoints by stable identity (`RequestId`/`FolderId` for `.hopper.json`; `operationId` or `(HttpMethod, normalized path)` for OpenAPI).
- Update spec-owned fields while preserving local environments, encrypted secrets, custom auth/options, inline assertions, and `TestSuite`s.
- For endpoints removed in the updated spec, run `analyze_delete_impact` and **never silently delete**: default to **Keep** (or move into a `Deprecated` folder) when referenced by tests, and require explicit confirmation for deletions.

---

## Corruption & Failure Modes Matrix

| # | Failure / Corruption Vector | How It Can Occur | Current Behavior (v0.2.1) | ADR-0007 Prevention, Handling & Recovery |
| :- | :--- | :--- | :--- | :--- |
| 1 | **Orphaned `RequestId` in `TestStep::UseRequest`** | Force-delete Request; Spec Sync removes endpoint; Git merge/manual JSON edit | Delete blocked; if present via Git, blocks saving *any* item and aborts entire test run | Detected pre-mutation by `analyze_delete_impact`; if Force-applied or loaded from Git, clean-script bypass lets non-DSL edits and unrelated saves succeed, healthy tests still run, broken cases report **`Inconclusive`** with **zero HTTP calls fired**, clean ancestor tabs immediately refresh with inline diagnostics, and **Prune Broken Test References** recovers cleanly. |
| 2 | **Orphaned `TestCaseId` in `TestStep::When` or top-level `entrypoints`** | Force-delete Request/Folder owning a `define`; external edit/Git merge removing a helper | Same as #1 | Transitive callers (`A -> when B -> when <missing>`) are detected pre-execution, marked **`Inconclusive`** with zero side effects, surfaced in diagnostics, and fixed-point pruned by `prune_broken_test_references`. |
| 3 | **Out-of-scope reference after in-collection Move** | Move Request/Folder from `Folder A` to sibling `Folder B` or `Collection` root (UUID still exists in collection, but is no longer downward of `Folder A`) | Move does not exist yet | `analyze_move_impact` validates **downward subtree visibility** per referencing scope (not merely collection-wide UUID presence). Same handling as #1; also trivially recoverable by moving the item back into `Folder A`. |
| 4 | **Folder containment cycle** | Moving `Folder A` into `Folder A` or its own descendant `Folder A/B` | Move does not exist yet | Hard-rejected by `TreeOpError::CannotMoveIntoSelfOrDescendant`; UI destination picker excludes the moved folder and all descendants. |
| 5 | **Partial write / crash mid cross-collection Move** | Power loss, disk full, or permission failure between writing `<dest>.json` and `<src>.json` | Move does not exist yet | **Destination-first** atomic persistence guarantees zero data loss. On restart, `find_cross_collection_id_collisions` flags any duplicate UUID across collections with a warning banner + remint/delete recovery, and collection-scoped draft pruning prevents cross-collection draft clobbering. |
| 6 | **Duplicate IDs inside a single collection** | Corrupt/hand-merged JSON or retried move after a partial crash | Not checked on move | `move_between_collections` rejects any colliding `RequestId`, `FolderId`, or `TestCaseId` before mutation (`TreeOpError::DuplicateIdInDestination`). |
| 7 | **Environment / Auth / Options / Proxy / CookieJar drift after Move** | Moving a Request/Folder out of a Folder Override or Collection supplying `{{var}}`, inherited auth, `verify_tls`, proxy, or Cookie Jar | Move does not exist yet | `analyze_move_impact` scans request + `TestSuite` templates (delta-only, simulating carried folder overrides, without decrypting secrets) and reports non-blocking `EnvVisibilityGap` and `InheritanceChange` warnings before moving. |
| 8 | **Stale UI state or in-flight tasks after Move** | Moving an item while tabs, drafts, `EditorViewState` caches/secret inputs, or background HTTP/OAuth2/test tasks reference the old `CollectionId` / path | Move does not exist yet | Dirty drafts in the moved subtree must be saved or discarded first; affected background tasks (`in_flight`, `pending_test_run`, `pending_oauth2_op`) are aborted; `WorkspaceController` re-keys tabs/drafts/secrets, clears/re-keys `EditorViewState` + `request_inspection_cache`, and refreshes clean ancestor tabs in both collections immediately. |
| 9 | **Sibling name collision in destination after Move** | Moving `'Ping'` into a collection/folder that already contains another `'Ping'` | Move does not exist yet | UUID references stay valid; clean open ancestor tabs in the destination collection auto-refresh to unambiguous paths (`'./Ping'` / `'Sub/Ping'`), and dirty parent tabs surface live ambiguity diagnostics. |
| 10 | **Unreadable / syntactically corrupt `<uuid>.json` file** | Git conflict markers, truncated write, manual JSON typo | Already isolated by `LocalCollectionStore::list_resilient()` with a non-blocking load warning | Preserved unchanged; healthy collections load normally while the broken filename is reported in the warning banner. |
| 11 | **Partial multi-step DSL corruption from naive line deletion** | Auto-deleting only a single `use` or `when` line inside a multi-step `define`, leaving a trailing `expect` asserting against the wrong response | N/A | **Prevented by design:** `prune_broken_test_references` never strips individual lines out of a multi-step `define`; it fixed-point prunes broken **whole cases** and broken **top-level `when` entrypoints**, always with a preview list first. |

---

## Incremental Delivery Plan

1. **Slice 1 (`hopper-core` + `hopper-scripting`):**
   - Implement `crates/hopper-core/src/tree_ops.rs` (`analyze_move_impact`, `analyze_delete_impact`, `move_within_collection`, `move_between_collections`, `find_broken_test_references`, `prune_broken_test_references`, `find_cross_collection_id_collisions`).
   - Add `TestCaseStatus` (`Passed` | `Failed` | `Inconclusive`) with backwards-compatible serde (`status: Option<TestCaseStatus>` + `effective_status()`), `inconclusive_cases` on `TestRunReport`, and zero-side-effect pre-execution reachability checks in `hopper-scripting::runner`.
   - Add Given-When-Then behavior specs under `specs/` + black-box integration tests.
2. **Slice 2 (`hopper-ui`):**
   - Implement destination-first cross-collection persistence, collection-scoped draft pruning, workspace-load duplicate-ID collision warning/recovery, complete UI/task/`EditorViewState` re-keying, clean-script AST bypass, and scoped delta save validation in `WorkspaceController` / `HopperApp`.
   - Add **Move Active Item...** in Command Palette (`Ctrl+P`) and tree context menus with live `MutationImpact` preview modal.
   - Upgrade **Delete** to use the shared Impact Modal (`Cancel / Jump`, `Force (Mark Broken)`, `Delete & Prune Broken Tests`).
   - Add **`Clean Up Broken Test References (<N>)...`** to the Command Palette (visible only when broken references exist) and amber `INCONCLUSIVE` badges in the **Test Run** panel.
3. **Future Slices (Zero Core Rewrite):**
   - **Tree Drag & Drop** delegates directly to `analyze_move_impact` + `move_*` with `index: Some(pos)`.
   - **OpenAPI / `.hopper.json` Spec Sync** delegates removed-endpoint checks to `analyze_delete_impact`.
   - **`hopper-cli`** delegates `mv`, `rm`, `cleanup`, and `test` directly to `hopper-core::tree_ops` and `hopper-scripting`.

## Consequences

- **Positive:** Eliminates silent data loss on cross-collection moves; prevents broken tests from freezing unrelated editing, non-DSL edits, or healthy test execution; prevents side-effecting HTTP calls on broken multi-step flows; avoids fragile AST line-splicing; unifies Command Palette Move, Drag & Drop, Delete, Spec Sync, and future CLI behind one pure `hopper-core` module.
- **Trade-off:** Introducing `Inconclusive`, clean-script AST bypass, cross-collection collision checks, and the Impact Modal adds moderate UI state coordination, which is well worth the dramatically safer and smoother refactoring UX.
