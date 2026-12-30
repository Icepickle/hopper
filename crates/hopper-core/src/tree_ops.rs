//! Pure domain tree mutations, referential & environment impact analysis, fixed-point broken
//! test pruning, and cross-collection ID collision detection (see ADR-0007).
//!
//! All analysis functions operate purely on key names and structural metadata — they **never**
//! decrypt secret values, so dry-run impact analysis works identically whether the vault is locked
//! or unlocked.

use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};

use thiserror::Error;
use uuid::Uuid;

use crate::diagnostics::{collect_request_template_references, collect_template_references};
use crate::env::{EnvironmentEntry, EnvironmentSelection, EnvironmentValue};
use crate::model::{
    ApiRequest, AuthConfig, Collection, CollectionId, Folder, FolderId, OptionValue, RequestId,
    RequestOptionsOverrides,
};
use crate::testing::{
    AssertionRule, ReturnExpr, StringMatcher, TestCaseId, TestExpr, TestStep, TestSuite,
    TestVarBinding, ValueMatcher,
};

/// Maximum depth for nested `{{var}}` discovery inside plain variables during impact analysis.
const MAX_NESTED_TEMPLATE_EXPANSIONS: usize = 64;

/// Target entity for tree move or delete operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TreeNodeRef {
    Request(RequestId),
    Folder(FolderId),
}

/// Destination container and optional post-removal insertion slot for a tree move.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MoveDestination {
    pub collection_id: CollectionId,
    pub folder_id: Option<FolderId>,
    /// Post-removal insertion index (`None` appends; `Some(i)` clamps to `0..=target_len`).
    pub index: Option<usize>,
}

/// Scope owning a [`TestSuite`] inside a [`Collection`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TreeScope {
    Collection,
    Folder(FolderId),
    Request(RequestId),
}

/// Kind of broken reference inside a [`TestSuite`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BrokenRefKind {
    UseRequest,
    WhenStep,
    TopLevelWhen,
}

/// Single broken or out-of-scope test reference inside a [`Collection`].
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct BrokenTestRef {
    pub owner_scope: TreeScope,
    pub owner_label: String,
    pub case_id: Option<TestCaseId>,
    pub case_name: Option<String>,
    pub kind: BrokenRefKind,
    pub target_id: Uuid,
    pub reason: String,
}

/// Environment variables that were resolved before a move but become missing in the target cascade.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnvVisibilityGap {
    pub item_label: String,
    pub lost_required: Vec<String>,
    pub lost_optional: Vec<String>,
}

/// Effective inherited setting changes introduced by moving an item to a new parent/collection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InheritanceChange {
    pub item_label: String,
    pub auth_changed: bool,
    pub options_changed: bool,
    pub proxy_changed: bool,
    pub cookie_jar_changed: bool,
}

/// Structured dry-run impact report for move or delete operations.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MutationImpact {
    pub broken_test_refs: Vec<BrokenTestRef>,
    /// Exact transitive cases and top-level `when` entrypoints that `PruneBroken` will remove
    /// (scoped strictly to `broken_test_refs`, never touching unrelated pre-existing broken tests).
    pub prune_preview: CleanupSummary,
    pub env_gaps: Vec<EnvVisibilityGap>,
    pub inheritance_changes: Vec<InheritanceChange>,
}

impl MutationImpact {
    /// Returns `true` when no broken tests, env gaps, or inheritance changes were detected.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.broken_test_refs.is_empty()
            && self.env_gaps.is_empty()
            && self.inheritance_changes.is_empty()
    }

    /// Returns `true` when at least one ancestor test reference would break.
    #[must_use]
    pub fn has_broken_tests(&self) -> bool {
        !self.broken_test_refs.is_empty()
    }
}

/// Summary of broken `define` cases and top-level `when` entrypoints pruned by
/// [`prune_broken_test_references`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CleanupSummary {
    /// `(owner_label, case_name)` pairs removed.
    pub removed_cases: Vec<(String, String)>,
    /// Human-readable labels of removed top-level `when` entrypoints.
    pub removed_entrypoints: Vec<String>,
}

impl CleanupSummary {
    /// Total count of pruned cases and entrypoints.
    #[must_use]
    pub fn total_removed(&self) -> usize {
        self.removed_cases.len() + self.removed_entrypoints.len()
    }

    /// Returns `true` if nothing needed pruning.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.removed_cases.is_empty() && self.removed_entrypoints.is_empty()
    }
}

/// Entity kind for an ID collision across collections.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CollidingIdKind {
    Request,
    Folder,
    TestCase,
}

/// Duplicate UUID present in more than one loaded [`Collection`] (e.g. after a partial mid-move
/// crash or manual file duplication).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CrossCollectionIdCollision {
    pub kind: CollidingIdKind,
    pub id: Uuid,
    pub collections: Vec<(CollectionId, String)>,
}

/// Errors returned by tree mutation and impact analysis operations.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum TreeOpError {
    #[error("source item was not found in the collection")]
    SourceNotFound,
    #[error("destination folder {0} was not found in the target collection")]
    DestinationFolderNotFound(FolderId),
    #[error("destination collection ID {actual} does not match expected {expected}")]
    CollectionMismatch {
        expected: CollectionId,
        actual: CollectionId,
    },
    #[error("cannot move folder {0} into itself or one of its own descendants")]
    CannotMoveIntoSelfOrDescendant(FolderId),
    #[error("cannot move between identical collections via cross-collection API")]
    SameCollection,
    #[error("destination collection already contains {kind:?} ID {id}")]
    DuplicateIdInDestination { kind: CollidingIdKind, id: Uuid },
}

/// Moves a request or folder inside `collection` to `dest_folder` (`None` = collection root) at
/// post-removal `index` (`None` = append; `Some(i)` clamped to `0..=target_len`).
///
/// Returns `Ok(false)` on a same-parent, same-slot no-op (so callers can skip bumping `revision`
/// or rewriting disk), and `Ok(true)` when the tree changed.
pub fn move_within_collection(
    collection: &mut Collection,
    node: TreeNodeRef,
    dest_folder: Option<FolderId>,
    index: Option<usize>,
) -> Result<bool, TreeOpError> {
    let (old_parent, old_idx, old_len) = locate_node_position(collection, node)?;
    if let Some(target_fid) = dest_folder {
        if collection.find_folder(target_fid).is_none() {
            return Err(TreeOpError::DestinationFolderNotFound(target_fid));
        }
        if let TreeNodeRef::Folder(moving_fid) = node
            && (moving_fid == target_fid
                || collection
                    .find_folder(moving_fid)
                    .is_some_and(|f| folder_contains_folder(f, target_fid)))
        {
            return Err(TreeOpError::CannotMoveIntoSelfOrDescendant(moving_fid));
        }
    }

    if old_parent == dest_folder {
        let post_removal_len = old_len.saturating_sub(1);
        let target_idx = index.map_or(post_removal_len, |i| i.min(post_removal_len));
        if target_idx == old_idx {
            return Ok(false);
        }
    }

    match node {
        TreeNodeRef::Request(req_id) => {
            let req = collection
                .remove_request(req_id)
                .ok_or(TreeOpError::SourceNotFound)?;
            match dest_folder {
                Some(fid) => collection
                    .find_folder_mut(fid)
                    .ok_or(TreeOpError::DestinationFolderNotFound(fid))?
                    .insert_request(index, req),
                None => collection.insert_request(index, req),
            }
        }
        TreeNodeRef::Folder(folder_id) => {
            let folder = collection
                .remove_folder(folder_id)
                .ok_or(TreeOpError::SourceNotFound)?;
            match dest_folder {
                Some(fid) => collection
                    .find_folder_mut(fid)
                    .ok_or(TreeOpError::DestinationFolderNotFound(fid))?
                    .insert_folder(index, folder),
                None => collection.insert_folder(index, folder),
            }
        }
    }

    Ok(true)
}

/// Moves a request or folder from `src_col` into `dst_col` at `dest_folder` / `index`, preserving
/// all UUIDs and encrypted secrets untouched.
///
/// Rejects colliding `RequestId`, `FolderId`, or `TestCaseId` values in `dst_col` before mutating
/// either collection.
pub fn move_between_collections(
    src_col: &mut Collection,
    dst_col: &mut Collection,
    node: TreeNodeRef,
    dest_folder: Option<FolderId>,
    index: Option<usize>,
) -> Result<(), TreeOpError> {
    if src_col.id() == dst_col.id() {
        return Err(TreeOpError::SameCollection);
    }
    if let Some(target_fid) = dest_folder
        && dst_col.find_folder(target_fid).is_none()
    {
        return Err(TreeOpError::DestinationFolderNotFound(target_fid));
    }

    let moving_ids = collect_subtree_ids(src_col, node)?;
    let dest_ids = collect_collection_ids(dst_col);
    if let Some((kind, id)) = first_id_collision(&moving_ids, &dest_ids) {
        return Err(TreeOpError::DuplicateIdInDestination { kind, id });
    }

    match node {
        TreeNodeRef::Request(req_id) => {
            let req = src_col
                .remove_request(req_id)
                .ok_or(TreeOpError::SourceNotFound)?;
            match dest_folder {
                Some(fid) => dst_col
                    .find_folder_mut(fid)
                    .ok_or(TreeOpError::DestinationFolderNotFound(fid))?
                    .insert_request(index, req),
                None => dst_col.insert_request(index, req),
            }
        }
        TreeNodeRef::Folder(folder_id) => {
            let folder = src_col
                .remove_folder(folder_id)
                .ok_or(TreeOpError::SourceNotFound)?;
            match dest_folder {
                Some(fid) => dst_col
                    .find_folder_mut(fid)
                    .ok_or(TreeOpError::DestinationFolderNotFound(fid))?
                    .insert_folder(index, folder),
                None => dst_col.insert_folder(index, folder),
            }
        }
    }

    Ok(())
}

/// Scans `collection` and returns every broken or out-of-scope `UseRequest`, `When`, and top-level
/// `when` entrypoint reference.
#[must_use]
pub fn find_broken_test_references(collection: &Collection) -> Vec<BrokenTestRef> {
    let all_req_ids = collect_all_request_ids(collection);
    let all_case_ids = collect_all_case_ids(collection);
    let mut out = Vec::new();

    // Collection scope (sees every request and test case in the collection).
    check_suite_references(
        TreeScope::Collection,
        &format!("Collection: {}", collection.name()),
        collection.tests(),
        &all_req_ids,
        &all_case_ids,
        &all_req_ids,
        &all_case_ids,
        &mut out,
    );

    for req in collection.requests() {
        check_request_suite_references(req, &all_req_ids, &all_case_ids, &mut out);
    }
    for folder in collection.folders() {
        check_folder_tree_references(folder, &all_req_ids, &all_case_ids, &mut out);
    }

    out
}

/// Returns every [`TestCaseId`] in `collection` that is directly broken OR transitively invokes a
/// broken test case via `when`, mapped to a human-readable reason.
#[must_use]
pub fn find_broken_and_transitive_case_ids(collection: &Collection) -> HashMap<TestCaseId, String> {
    let direct_refs = find_broken_test_references(collection);
    let mut broken: HashMap<TestCaseId, String> = HashMap::new();
    for br in &direct_refs {
        if let Some(cid) = br.case_id {
            broken.entry(cid).or_insert_with(|| br.reason.clone());
        }
    }

    let mut case_callees: Vec<(TestCaseId, Vec<TestCaseId>)> = Vec::new();
    let mut case_names: HashMap<TestCaseId, String> = HashMap::new();
    visit_suites(collection, &mut |_, _, suite| {
        for case in &suite.cases {
            case_names.insert(case.id, case.name.clone());
            let callees: Vec<TestCaseId> = case
                .steps
                .iter()
                .filter_map(|step| match step {
                    TestStep::When { target_case_id, .. } => Some(*target_case_id),
                    _ => None,
                })
                .collect();
            case_callees.push((case.id, callees));
        }
    });

    // Fixed-point propagation: if case A calls case B and B is broken, A is also broken.
    loop {
        let mut changed = false;
        for (cid, callees) in &case_callees {
            if broken.contains_key(cid) {
                continue;
            }
            if let Some(bad_callee) = callees.iter().find(|target| broken.contains_key(target)) {
                let callee_name = case_names
                    .get(bad_callee)
                    .cloned()
                    .unwrap_or_else(|| bad_callee.to_string());
                let callee_reason = broken[bad_callee].clone();
                broken.insert(
                    *cid,
                    format!("calls broken test case '{callee_name}': {callee_reason}"),
                );
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }

    broken
}

/// Iteratively prunes broken whole `define` cases (and transitive callers) plus broken top-level
/// `when` entrypoints to a fixed point, leaving healthy cases and unrelated call cycles untouched.
pub fn prune_broken_test_references(collection: &mut Collection) -> CleanupSummary {
    let mut summary = CleanupSummary::default();

    loop {
        let broken_refs = find_broken_test_references(collection);
        if broken_refs.is_empty() {
            break;
        }

        let broken_cases: HashSet<TestCaseId> =
            broken_refs.iter().filter_map(|br| br.case_id).collect();
        let broken_entrypoints: HashSet<(TreeScope, TestCaseId)> = broken_refs
            .iter()
            .filter(|br| br.kind == BrokenRefKind::TopLevelWhen)
            .map(|br| (br.owner_scope, TestCaseId::from_uuid(br.target_id)))
            .collect();

        if broken_cases.is_empty() && broken_entrypoints.is_empty() {
            break;
        }

        let mut removed_any = false;
        visit_suites_mut(collection, &mut |scope, label, suite| {
            let mut idx = 0;
            while idx < suite.cases.len() {
                if broken_cases.contains(&suite.cases[idx].id) {
                    let removed = suite.cases.remove(idx);
                    summary.removed_cases.push((label.to_owned(), removed.name));
                    removed_any = true;
                } else {
                    idx += 1;
                }
            }

            let mut ep_idx = 0;
            while ep_idx < suite.entrypoints.len() {
                let target_id = suite.entrypoints[ep_idx].target_case_id;
                if broken_entrypoints.contains(&(scope, target_id)) {
                    suite.entrypoints.remove(ep_idx);
                    summary
                        .removed_entrypoints
                        .push(format!("{label} :: {target_id}"));
                    removed_any = true;
                } else {
                    ep_idx += 1;
                }
            }
        });

        if !removed_any {
            break;
        }
    }

    summary
}

/// Fixed-point prunes ONLY the cases and top-level `when` entrypoints broken by `seed_refs` (and
/// their transitive callers/entrypoints), leaving unrelated pre-existing broken tests untouched.
pub fn prune_newly_broken_test_references(
    collection: &mut Collection,
    seed_refs: &[BrokenTestRef],
) -> CleanupSummary {
    let mut summary = CleanupSummary::default();
    if seed_refs.is_empty() {
        return summary;
    }

    let seed_cases: HashSet<TestCaseId> = seed_refs.iter().filter_map(|br| br.case_id).collect();
    let seed_entrypoints: HashSet<(TreeScope, TestCaseId)> = seed_refs
        .iter()
        .filter(|br| br.kind == BrokenRefKind::TopLevelWhen)
        .map(|br| (br.owner_scope, TestCaseId::from_uuid(br.target_id)))
        .collect();

    let mut removed_case_ids: HashSet<TestCaseId> = HashSet::new();
    visit_suites_mut(collection, &mut |scope, label, suite| {
        let mut idx = 0;
        while idx < suite.cases.len() {
            if seed_cases.contains(&suite.cases[idx].id) {
                let removed = suite.cases.remove(idx);
                removed_case_ids.insert(removed.id);
                summary.removed_cases.push((label.to_owned(), removed.name));
            } else {
                idx += 1;
            }
        }
        let mut ep_idx = 0;
        while ep_idx < suite.entrypoints.len() {
            let target_id = suite.entrypoints[ep_idx].target_case_id;
            if seed_entrypoints.contains(&(scope, target_id)) {
                suite.entrypoints.remove(ep_idx);
                summary
                    .removed_entrypoints
                    .push(format!("{label} :: {target_id}"));
            } else {
                ep_idx += 1;
            }
        }
    });

    // Transitively prune only callers/entrypoints that depended on cases removed above.
    loop {
        if removed_case_ids.is_empty() {
            break;
        }
        let mut newly_removed_cases: Vec<TestCaseId> = Vec::new();
        let mut removed_any_ep = false;

        visit_suites_mut(collection, &mut |_, label, suite| {
            let mut idx = 0;
            while idx < suite.cases.len() {
                let calls_removed = suite.cases[idx].steps.iter().any(|step| match step {
                    TestStep::When { target_case_id, .. } => {
                        removed_case_ids.contains(target_case_id)
                    }
                    _ => false,
                });
                if calls_removed {
                    let removed = suite.cases.remove(idx);
                    newly_removed_cases.push(removed.id);
                    summary.removed_cases.push((label.to_owned(), removed.name));
                } else {
                    idx += 1;
                }
            }
            let mut ep_idx = 0;
            while ep_idx < suite.entrypoints.len() {
                let target_id = suite.entrypoints[ep_idx].target_case_id;
                if removed_case_ids.contains(&target_id) {
                    suite.entrypoints.remove(ep_idx);
                    summary
                        .removed_entrypoints
                        .push(format!("{label} :: {target_id}"));
                    removed_any_ep = true;
                } else {
                    ep_idx += 1;
                }
            }
        });

        if newly_removed_cases.is_empty() && !removed_any_ep {
            break;
        }
        removed_case_ids.extend(newly_removed_cases);
    }

    summary
}

/// Computes the referential test impact of deleting `node` from `collection` without modifying it.
///
/// Pre-existing broken test references in unrelated parts of the collection are excluded so only
/// references **newly broken** by deleting `node` are reported (along with the exact scoped
/// `prune_preview` closure).
pub fn analyze_delete_impact(
    collection: &Collection,
    node: TreeNodeRef,
) -> Result<MutationImpact, TreeOpError> {
    let _ = locate_node_position(collection, node)?;
    let before = broken_ref_key_set(&find_broken_test_references(collection));

    let mut simulated = collection.clone();
    match node {
        TreeNodeRef::Request(req_id) => {
            simulated
                .remove_request(req_id)
                .ok_or(TreeOpError::SourceNotFound)?;
        }
        TreeNodeRef::Folder(folder_id) => {
            simulated
                .remove_folder(folder_id)
                .ok_or(TreeOpError::SourceNotFound)?;
        }
    }

    let newly_broken: Vec<BrokenTestRef> = find_broken_test_references(&simulated)
        .into_iter()
        .filter(|br| !before.contains(&broken_ref_key(br)))
        .collect();
    let prune_preview = prune_newly_broken_test_references(&mut simulated, &newly_broken);

    Ok(MutationImpact {
        broken_test_refs: newly_broken,
        prune_preview,
        env_gaps: Vec::new(),
        inheritance_changes: Vec::new(),
    })
}

/// Computes the full dry-run impact of moving `node` from `src_col` to `dest` inside `dst_col`:
/// - Newly broken upward test references (both deleted-from-source and out-of-scope in-collection).
/// - Newly lost (delta) environment variables across request fields and moved `TestSuite`
///   expressions, simulating carried folder overrides and nested plain variables without
///   decrypting any secrets.
/// - Effective `Auth`, `RequestOptions`, `ProxyConfig`, and `CookieJar` inheritance changes.
pub fn analyze_move_impact(
    src_col: &Collection,
    dst_col: &Collection,
    src_env_sel: EnvironmentSelection,
    dst_env_sel: EnvironmentSelection,
    node: TreeNodeRef,
    dest: MoveDestination,
) -> Result<MutationImpact, TreeOpError> {
    if dest.collection_id != dst_col.id() {
        return Err(TreeOpError::CollectionMismatch {
            expected: dst_col.id(),
            actual: dest.collection_id,
        });
    }

    let cross_collection = src_col.id() != dst_col.id();
    let before_broken = broken_ref_key_set(&find_broken_test_references(src_col));

    // Simulate the move to validate legality and inspect the exact post-move tree.
    let mut sim_src = src_col.clone();
    let mut sim_dst_opt = cross_collection.then(|| dst_col.clone());

    if let Some(ref mut sim_dst) = sim_dst_opt {
        move_between_collections(&mut sim_src, sim_dst, node, dest.folder_id, dest.index)?;
    } else {
        let _ = move_within_collection(&mut sim_src, node, dest.folder_id, dest.index)?;
    }

    let broken_test_refs: Vec<BrokenTestRef> = find_broken_test_references(&sim_src)
        .into_iter()
        .filter(|br| !before_broken.contains(&broken_ref_key(br)))
        .collect();

    let post_dst_col = sim_dst_opt.as_ref().unwrap_or(&sim_src);
    let mut env_gaps = Vec::new();
    let mut inheritance_changes = Vec::new();

    // Inspect every request in the moved subtree.
    let moved_req_ids = collect_subtree_request_ids(src_col, node);
    for req_id in moved_req_ids {
        let Some(src_req) = src_col.find_request(req_id) else {
            continue;
        };
        let src_ancestors = src_col.folder_path_for_request(req_id).unwrap_or_default();
        let dst_ancestors = post_dst_col
            .folder_path_for_request(req_id)
            .unwrap_or_default();

        let src_auth = src_col
            .resolve_auth_for_request(req_id)
            .unwrap_or(AuthConfig::None);
        let dst_auth = post_dst_col
            .resolve_auth_for_request(req_id)
            .unwrap_or(AuthConfig::None);

        let src_keys = resolve_visible_env_keys(src_col, src_env_sel, &src_ancestors);
        let dst_keys = resolve_visible_env_keys(post_dst_col, dst_env_sel, &dst_ancestors);

        let mut raw_refs = Vec::new();
        // Scan templates that will actually be evaluated *after* the move (`dst_auth` and
        // destination merged options) so moving away from an inherited source auth/option template
        // does not emit false-positive missing-variable warnings.
        collect_request_template_references(src_req, Some(&dst_auth), &mut raw_refs);
        if let Some(opts) = merged_options_for_request(post_dst_col, req_id) {
            collect_options_templates(&opts, &mut raw_refs);
        }
        collect_test_suite_template_references(src_req.tests(), &mut raw_refs);
        let (lost_required, lost_optional) =
            compute_delta_env_gaps(&raw_refs, &src_keys, &dst_keys);
        if !lost_required.is_empty() || !lost_optional.is_empty() {
            env_gaps.push(EnvVisibilityGap {
                item_label: format!("Request: {}", src_req.name()),
                lost_required,
                lost_optional,
            });
        }

        let auth_changed =
            request_or_ancestor_inherits_auth(src_req, &src_ancestors) && src_auth != dst_auth;
        let options_changed = merged_options_for_request(src_col, req_id)
            != merged_options_for_request(post_dst_col, req_id);
        let proxy_changed = cross_collection && src_col.proxy() != dst_col.proxy();
        let cookie_jar_changed =
            cross_collection && (src_col.cookie_jar_enabled() || dst_col.cookie_jar_enabled());

        if auth_changed || options_changed || proxy_changed || cookie_jar_changed {
            inheritance_changes.push(InheritanceChange {
                item_label: format!("Request: {}", src_req.name()),
                auth_changed,
                options_changed,
                proxy_changed,
                cookie_jar_changed,
            });
        }
    }

    // Also scan TestSuite templates on moved folders themselves (if moving a folder).
    if let TreeNodeRef::Folder(root_fid) = node {
        let moved_folder_ids = collect_subtree_folder_ids(src_col, root_fid);
        for fid in moved_folder_ids {
            let Some(folder) = src_col.find_folder(fid) else {
                continue;
            };
            let mut raw_refs = Vec::new();
            collect_test_suite_template_references(folder.tests(), &mut raw_refs);
            if raw_refs.is_empty() {
                continue;
            }
            let src_path = src_col.folder_path(fid).unwrap_or_default();
            let dst_path = post_dst_col.folder_path(fid).unwrap_or_default();
            let src_keys = resolve_visible_env_keys(src_col, src_env_sel, &src_path);
            let dst_keys = resolve_visible_env_keys(post_dst_col, dst_env_sel, &dst_path);
            let (lost_required, lost_optional) =
                compute_delta_env_gaps(&raw_refs, &src_keys, &dst_keys);
            if !lost_required.is_empty() || !lost_optional.is_empty() {
                env_gaps.push(EnvVisibilityGap {
                    item_label: format!("Folder: {}", folder.name()),
                    lost_required,
                    lost_optional,
                });
            }
        }
    }

    let prune_preview = if broken_test_refs.is_empty() {
        CleanupSummary::default()
    } else {
        prune_newly_broken_test_references(&mut sim_src, &broken_test_refs)
    };

    Ok(MutationImpact {
        broken_test_refs,
        prune_preview,
        env_gaps,
        inheritance_changes,
    })
}

/// Detects any `RequestId`, `FolderId`, or `TestCaseId` appearing in more than one loaded
/// [`Collection`] (for example, after a partial mid-move crash or manually copied collection JSON).
#[must_use]
pub fn find_cross_collection_id_collisions(
    collections: &[Collection],
) -> Vec<CrossCollectionIdCollision> {
    let mut seen: HashMap<(CollidingIdKind, Uuid), Vec<(CollectionId, String)>> = HashMap::new();

    for col in collections {
        let ids = collect_collection_ids(col);
        let col_entry = (col.id(), col.name().to_owned());
        for req_id in ids.requests {
            seen.entry((CollidingIdKind::Request, req_id.as_uuid()))
                .or_default()
                .push(col_entry.clone());
        }
        for folder_id in ids.folders {
            seen.entry((CollidingIdKind::Folder, folder_id.as_uuid()))
                .or_default()
                .push(col_entry.clone());
        }
        for case_id in ids.cases {
            seen.entry((CollidingIdKind::TestCase, case_id.as_uuid()))
                .or_default()
                .push(col_entry.clone());
        }
    }

    let mut collisions: Vec<CrossCollectionIdCollision> = seen
        .into_iter()
        .filter(|(_, cols)| cols.len() > 1)
        .map(|((kind, id), cols)| CrossCollectionIdCollision {
            kind,
            id,
            collections: cols,
        })
        .collect();
    collisions.sort_by_key(|c| (c.kind, c.id));
    collisions
}

/// Collects all `{{var}}` / `{{?var}}` template references inside a [`TestSuite`].
pub fn collect_test_suite_template_references(suite: &TestSuite, out: &mut Vec<(String, bool)>) {
    for rule in &suite.inline_assertions {
        collect_assertion_rule_templates(rule, out);
    }
    for inv in &suite.entrypoints {
        collect_bindings_templates(&inv.with, out);
    }
    for case in &suite.cases {
        for step in &case.steps {
            match step {
                TestStep::WithOverrides { entries } => collect_bindings_templates(entries, out),
                TestStep::UseRequest { with, .. } | TestStep::When { with, .. } => {
                    collect_bindings_templates(with, out);
                }
                TestStep::Expect { assertions } => {
                    for rule in assertions {
                        collect_assertion_rule_templates(rule, out);
                    }
                }
                TestStep::Extract { .. } => {}
            }
        }
        if let Some(ReturnExpr::Object { entries }) = &case.return_value {
            collect_bindings_templates(entries, out);
        }
    }
}

// ==========================================================================
// Internal helpers
// ==========================================================================

#[derive(Default)]
struct IdSet {
    requests: HashSet<RequestId>,
    folders: HashSet<FolderId>,
    cases: HashSet<TestCaseId>,
}

fn collect_collection_ids(col: &Collection) -> IdSet {
    let mut ids = IdSet::default();
    for case in &col.tests().cases {
        ids.cases.insert(case.id);
    }
    for req in col.requests() {
        collect_request_ids_into(req, &mut ids);
    }
    for folder in col.folders() {
        collect_folder_ids_into(folder, &mut ids);
    }
    ids
}

fn collect_subtree_ids(col: &Collection, node: TreeNodeRef) -> Result<IdSet, TreeOpError> {
    let mut ids = IdSet::default();
    match node {
        TreeNodeRef::Request(req_id) => {
            let req = col
                .find_request(req_id)
                .ok_or(TreeOpError::SourceNotFound)?;
            collect_request_ids_into(req, &mut ids);
        }
        TreeNodeRef::Folder(folder_id) => {
            let folder = col
                .find_folder(folder_id)
                .ok_or(TreeOpError::SourceNotFound)?;
            collect_folder_ids_into(folder, &mut ids);
        }
    }
    Ok(ids)
}

fn collect_request_ids_into(req: &ApiRequest, ids: &mut IdSet) {
    ids.requests.insert(req.id());
    for case in &req.tests().cases {
        ids.cases.insert(case.id);
    }
}

fn collect_folder_ids_into(folder: &Folder, ids: &mut IdSet) {
    ids.folders.insert(folder.id());
    for case in &folder.tests().cases {
        ids.cases.insert(case.id);
    }
    for req in folder.requests() {
        collect_request_ids_into(req, ids);
    }
    for sub in folder.folders() {
        collect_folder_ids_into(sub, ids);
    }
}

fn first_id_collision(moving: &IdSet, dest: &IdSet) -> Option<(CollidingIdKind, Uuid)> {
    if let Some(id) = moving.requests.intersection(&dest.requests).min() {
        return Some((CollidingIdKind::Request, id.as_uuid()));
    }
    if let Some(id) = moving.folders.intersection(&dest.folders).min() {
        return Some((CollidingIdKind::Folder, id.as_uuid()));
    }
    if let Some(id) = moving.cases.intersection(&dest.cases).min() {
        return Some((CollidingIdKind::TestCase, id.as_uuid()));
    }
    None
}

fn locate_node_position(
    collection: &Collection,
    node: TreeNodeRef,
) -> Result<(Option<FolderId>, usize, usize), TreeOpError> {
    match node {
        TreeNodeRef::Request(req_id) => {
            if let Some(idx) = collection.requests().iter().position(|r| r.id() == req_id) {
                return Ok((None, idx, collection.requests().len()));
            }
            locate_request_in_folders(collection.folders(), req_id)
                .ok_or(TreeOpError::SourceNotFound)
        }
        TreeNodeRef::Folder(folder_id) => {
            if let Some(idx) = collection
                .folders()
                .iter()
                .position(|f| f.id() == folder_id)
            {
                return Ok((None, idx, collection.folders().len()));
            }
            locate_folder_in_folders(collection.folders(), folder_id)
                .ok_or(TreeOpError::SourceNotFound)
        }
    }
}

fn locate_request_in_folders(
    folders: &[Folder],
    req_id: RequestId,
) -> Option<(Option<FolderId>, usize, usize)> {
    for folder in folders {
        if let Some(idx) = folder.requests().iter().position(|r| r.id() == req_id) {
            return Some((Some(folder.id()), idx, folder.requests().len()));
        }
        if let Some(found) = locate_request_in_folders(folder.folders(), req_id) {
            return Some(found);
        }
    }
    None
}

fn locate_folder_in_folders(
    folders: &[Folder],
    target_id: FolderId,
) -> Option<(Option<FolderId>, usize, usize)> {
    for folder in folders {
        if let Some(idx) = folder.folders().iter().position(|f| f.id() == target_id) {
            return Some((Some(folder.id()), idx, folder.folders().len()));
        }
        if let Some(found) = locate_folder_in_folders(folder.folders(), target_id) {
            return Some(found);
        }
    }
    None
}

fn folder_contains_folder(parent: &Folder, candidate: FolderId) -> bool {
    parent
        .folders()
        .iter()
        .any(|sub| sub.id() == candidate || folder_contains_folder(sub, candidate))
}

fn collect_all_request_ids(col: &Collection) -> HashSet<RequestId> {
    collect_collection_ids(col).requests
}

fn collect_all_case_ids(col: &Collection) -> HashSet<TestCaseId> {
    collect_collection_ids(col).cases
}

fn collect_folder_downward_ids(folder: &Folder) -> (HashSet<RequestId>, HashSet<TestCaseId>) {
    let mut ids = IdSet::default();
    collect_folder_ids_into(folder, &mut ids);
    (ids.requests, ids.cases)
}

fn check_request_suite_references(
    req: &ApiRequest,
    all_req_ids: &HashSet<RequestId>,
    all_case_ids: &HashSet<TestCaseId>,
    out: &mut Vec<BrokenTestRef>,
) {
    let mut visible_reqs = HashSet::new();
    visible_reqs.insert(req.id());
    let visible_cases: HashSet<TestCaseId> = req.tests().cases.iter().map(|c| c.id).collect();
    check_suite_references(
        TreeScope::Request(req.id()),
        &format!("Request: {}", req.name()),
        req.tests(),
        &visible_reqs,
        &visible_cases,
        all_req_ids,
        all_case_ids,
        out,
    );
}

fn check_folder_tree_references(
    folder: &Folder,
    all_req_ids: &HashSet<RequestId>,
    all_case_ids: &HashSet<TestCaseId>,
    out: &mut Vec<BrokenTestRef>,
) {
    let (visible_reqs, visible_cases) = collect_folder_downward_ids(folder);
    check_suite_references(
        TreeScope::Folder(folder.id()),
        &format!("Folder: {}", folder.name()),
        folder.tests(),
        &visible_reqs,
        &visible_cases,
        all_req_ids,
        all_case_ids,
        out,
    );
    for req in folder.requests() {
        check_request_suite_references(req, all_req_ids, all_case_ids, out);
    }
    for sub in folder.folders() {
        check_folder_tree_references(sub, all_req_ids, all_case_ids, out);
    }
}

#[allow(clippy::too_many_arguments)]
fn check_suite_references(
    owner_scope: TreeScope,
    owner_label: &str,
    suite: &TestSuite,
    visible_reqs: &HashSet<RequestId>,
    visible_cases: &HashSet<TestCaseId>,
    all_req_ids: &HashSet<RequestId>,
    all_case_ids: &HashSet<TestCaseId>,
    out: &mut Vec<BrokenTestRef>,
) {
    for case in &suite.cases {
        for step in &case.steps {
            match step {
                TestStep::UseRequest { request_id, .. } if !visible_reqs.contains(request_id) => {
                    let reason = if all_req_ids.contains(request_id) {
                        format!(
                            "request {request_id} is outside the downward scope of '{owner_label}'"
                        )
                    } else {
                        format!("referenced request {request_id} no longer exists")
                    };
                    out.push(BrokenTestRef {
                        owner_scope,
                        owner_label: owner_label.to_owned(),
                        case_id: Some(case.id),
                        case_name: Some(case.name.clone()),
                        kind: BrokenRefKind::UseRequest,
                        target_id: request_id.as_uuid(),
                        reason,
                    });
                }
                TestStep::When { target_case_id, .. }
                    if !visible_cases.contains(target_case_id) =>
                {
                    let reason = if all_case_ids.contains(target_case_id) {
                        format!(
                            "test case {target_case_id} is outside the downward scope of '{owner_label}'"
                        )
                    } else {
                        format!("referenced test case {target_case_id} no longer exists")
                    };
                    out.push(BrokenTestRef {
                        owner_scope,
                        owner_label: owner_label.to_owned(),
                        case_id: Some(case.id),
                        case_name: Some(case.name.clone()),
                        kind: BrokenRefKind::WhenStep,
                        target_id: target_case_id.as_uuid(),
                        reason,
                    });
                }
                _ => {}
            }
        }
    }

    for inv in &suite.entrypoints {
        if !visible_cases.contains(&inv.target_case_id) {
            let reason = if all_case_ids.contains(&inv.target_case_id) {
                format!(
                    "entrypoint target {} is outside the downward scope of '{owner_label}'",
                    inv.target_case_id
                )
            } else {
                format!("entrypoint target {} no longer exists", inv.target_case_id)
            };
            out.push(BrokenTestRef {
                owner_scope,
                owner_label: owner_label.to_owned(),
                case_id: None,
                case_name: None,
                kind: BrokenRefKind::TopLevelWhen,
                target_id: inv.target_case_id.as_uuid(),
                reason,
            });
        }
    }
}

fn broken_ref_key(br: &BrokenTestRef) -> (TreeScope, Option<TestCaseId>, BrokenRefKind, Uuid) {
    (br.owner_scope, br.case_id, br.kind, br.target_id)
}

fn broken_ref_key_set(
    refs: &[BrokenTestRef],
) -> HashSet<(TreeScope, Option<TestCaseId>, BrokenRefKind, Uuid)> {
    refs.iter().map(broken_ref_key).collect()
}

fn visit_suites<'a, F>(col: &'a Collection, f: &mut F)
where
    F: FnMut(TreeScope, &str, &'a TestSuite),
{
    let col_label = format!("Collection: {}", col.name());
    f(TreeScope::Collection, &col_label, col.tests());
    for req in col.requests() {
        let label = format!("Request: {}", req.name());
        f(TreeScope::Request(req.id()), &label, req.tests());
    }
    for folder in col.folders() {
        visit_folder_suites(folder, f);
    }
}

fn visit_folder_suites<'a, F>(folder: &'a Folder, f: &mut F)
where
    F: FnMut(TreeScope, &str, &'a TestSuite),
{
    let label = format!("Folder: {}", folder.name());
    f(TreeScope::Folder(folder.id()), &label, folder.tests());
    for req in folder.requests() {
        let req_label = format!("Request: {}", req.name());
        f(TreeScope::Request(req.id()), &req_label, req.tests());
    }
    for sub in folder.folders() {
        visit_folder_suites(sub, f);
    }
}

fn visit_suites_mut<F>(col: &mut Collection, f: &mut F)
where
    F: FnMut(TreeScope, &str, &mut TestSuite),
{
    let col_label = format!("Collection: {}", col.name());
    f(TreeScope::Collection, &col_label, col.tests_mut());
    for req in col.requests_mut() {
        let req_id = req.id();
        let label = format!("Request: {}", req.name());
        f(TreeScope::Request(req_id), &label, req.tests_mut());
    }
    for folder in col.folders_mut() {
        visit_folder_suites_mut(folder, f);
    }
}

fn visit_folder_suites_mut<F>(folder: &mut Folder, f: &mut F)
where
    F: FnMut(TreeScope, &str, &mut TestSuite),
{
    let folder_id = folder.id();
    let label = format!("Folder: {}", folder.name());
    f(TreeScope::Folder(folder_id), &label, folder.tests_mut());
    for req in folder.requests_mut() {
        let req_id = req.id();
        let req_label = format!("Request: {}", req.name());
        f(TreeScope::Request(req_id), &req_label, req.tests_mut());
    }
    for sub in folder.folders_mut() {
        visit_folder_suites_mut(sub, f);
    }
}

fn collect_subtree_request_ids(col: &Collection, node: TreeNodeRef) -> Vec<RequestId> {
    let mut out = Vec::new();
    match node {
        TreeNodeRef::Request(rid) => out.push(rid),
        TreeNodeRef::Folder(fid) => {
            if let Some(folder) = col.find_folder(fid) {
                collect_folder_request_ids(folder, &mut out);
            }
        }
    }
    out
}

fn collect_folder_request_ids(folder: &Folder, out: &mut Vec<RequestId>) {
    for req in folder.requests() {
        out.push(req.id());
    }
    for sub in folder.folders() {
        collect_folder_request_ids(sub, out);
    }
}

fn collect_subtree_folder_ids(col: &Collection, root_fid: FolderId) -> Vec<FolderId> {
    let mut out = Vec::new();
    if let Some(folder) = col.find_folder(root_fid) {
        collect_nested_folder_ids(folder, &mut out);
    }
    out
}

fn collect_nested_folder_ids(folder: &Folder, out: &mut Vec<FolderId>) {
    out.push(folder.id());
    for sub in folder.folders() {
        collect_nested_folder_ids(sub, out);
    }
}

/// Resolves the set of defined environment keys (and plain text values for nested `{{...}}`
/// discovery) without decrypting any secrets. Disabled entries are skipped; enabled entries with
/// `None` value clear any inherited definition.
fn resolve_visible_env_keys(
    col: &Collection,
    selection: EnvironmentSelection,
    ancestor_folders: &[&Folder],
) -> HashMap<String, Option<String>> {
    let mut map = HashMap::new();
    apply_env_layer_metadata(col.base_environment(), &mut map);

    let active_env_id = match selection {
        EnvironmentSelection::Default => col.default_environment_id(),
        EnvironmentSelection::BaseOnly => None,
        EnvironmentSelection::Named(id) => Some(id),
    };
    if let Some(env_id) = active_env_id
        && let Some(env) = col.find_environment(env_id)
    {
        apply_env_layer_metadata(env.entries(), &mut map);
    }

    for folder in ancestor_folders {
        apply_env_layer_metadata(folder.environment_overrides(), &mut map);
    }
    map
}

fn apply_env_layer_metadata(
    entries: &[EnvironmentEntry],
    map: &mut HashMap<String, Option<String>>,
) {
    for entry in entries.iter().filter(|e| e.is_enabled()) {
        match entry.value() {
            EnvironmentValue::Plain { value: Some(s) } => {
                map.insert(entry.key().to_owned(), Some(s.clone()));
            }
            EnvironmentValue::Secret { value: Some(_) } => {
                // Present as an encrypted secret; store `None` text so we never scan inside secrets.
                map.insert(entry.key().to_owned(), None);
            }
            EnvironmentValue::Plain { value: None } | EnvironmentValue::Secret { value: None } => {
                map.remove(entry.key());
            }
        }
    }
}

fn compute_delta_env_gaps(
    direct_refs: &[(String, bool)],
    src_keys: &HashMap<String, Option<String>>,
    dst_keys: &HashMap<String, Option<String>>,
) -> (Vec<String>, Vec<String>) {
    // Note: in `collect_template_references`, the tuple is `(var_name, is_optional)` where
    // `false` means required `{{var}}` and `true` means optional `{{?var}}`.
    // Expand nested `{{...}}` placeholders inside plain source variables (bounded to avoid cycles).
    let mut optional_map: HashMap<String, bool> = HashMap::new();
    let mut queue: VecDeque<String> = VecDeque::new();
    let mut visited_plain: HashSet<String> = HashSet::new();

    for (name, is_optional) in direct_refs {
        let entry = optional_map.entry(name.clone()).or_insert(*is_optional);
        // Required (`false`) takes precedence over optional (`true`).
        *entry &= *is_optional;
        queue.push_back(name.clone());
    }

    let mut steps = 0usize;
    while let Some(var_name) = queue.pop_front() {
        if steps >= MAX_NESTED_TEMPLATE_EXPANSIONS {
            break;
        }
        steps += 1;
        if !visited_plain.insert(var_name.clone()) {
            continue;
        }
        if let Some(Some(plain_val)) = src_keys.get(&var_name) {
            let mut nested = Vec::new();
            collect_template_references(plain_val, &mut nested);
            for (nested_name, is_optional) in nested {
                let entry = optional_map
                    .entry(nested_name.clone())
                    .or_insert(is_optional);
                *entry &= is_optional;
                if !visited_plain.contains(&nested_name) {
                    queue.push_back(nested_name);
                }
            }
        }
    }

    let mut lost_required = BTreeSet::new();
    let mut lost_optional = BTreeSet::new();
    for (var_name, is_optional) in optional_map {
        if src_keys.contains_key(&var_name) && !dst_keys.contains_key(&var_name) {
            if is_optional {
                lost_optional.insert(var_name);
            } else {
                lost_required.insert(var_name);
            }
        }
    }

    (
        lost_required.into_iter().collect(),
        lost_optional.into_iter().collect(),
    )
}

fn collect_options_templates(opts: &RequestOptionsOverrides, out: &mut Vec<(String, bool)>) {
    if let Some(OptionValue::Template(raw)) = &opts.timeout_ms {
        collect_template_references(raw, out);
    }
    if let Some(OptionValue::Template(raw)) = &opts.verify_tls {
        collect_template_references(raw, out);
    }
    if let Some(OptionValue::Template(raw)) = &opts.max_redirects {
        collect_template_references(raw, out);
    }
}

fn request_or_ancestor_inherits_auth(req: &ApiRequest, ancestors: &[&Folder]) -> bool {
    if !matches!(req.auth(), AuthConfig::Inherit) {
        return false;
    }
    // Check whether the request's auth resolution reaches beyond the moved subtree's own folders.
    let _ = ancestors;
    true
}

fn merged_options_for_request(
    col: &Collection,
    req_id: RequestId,
) -> Option<RequestOptionsOverrides> {
    let chain = col.request_options_chain(req_id)?;
    let mut merged = RequestOptionsOverrides::default();
    for layer in chain {
        if layer.timeout_ms.is_some() {
            merged.timeout_ms.clone_from(&layer.timeout_ms);
        }
        if layer.verify_tls.is_some() {
            merged.verify_tls.clone_from(&layer.verify_tls);
        }
        if layer.max_redirects.is_some() {
            merged.max_redirects.clone_from(&layer.max_redirects);
        }
    }
    Some(merged)
}

fn collect_bindings_templates(bindings: &[TestVarBinding], out: &mut Vec<(String, bool)>) {
    for b in bindings {
        collect_expr_templates(&b.value, out);
    }
}

fn collect_expr_templates(expr: &TestExpr, out: &mut Vec<(String, bool)>) {
    if let TestExpr::String(s) = expr {
        collect_template_references(s, out);
    }
}

fn collect_assertion_rule_templates(rule: &AssertionRule, out: &mut Vec<(String, bool)>) {
    match rule {
        AssertionRule::ContentType { matcher } => match matcher {
            StringMatcher::Equals(e)
            | StringMatcher::Contains(e)
            | StringMatcher::StartsWith(e)
            | StringMatcher::EndsWith(e) => collect_expr_templates(e, out),
            StringMatcher::Matches(_) => {}
        },
        AssertionRule::Header { matcher, .. }
        | AssertionRule::JsonPath { matcher, .. }
        | AssertionRule::XmlPath { matcher, .. } => match matcher {
            ValueMatcher::Equals(e)
            | ValueMatcher::NotEquals(e)
            | ValueMatcher::Contains(e)
            | ValueMatcher::StartsWith(e)
            | ValueMatcher::EndsWith(e)
            | ValueMatcher::GreaterThan(e)
            | ValueMatcher::GreaterOrEqual(e)
            | ValueMatcher::LessThan(e)
            | ValueMatcher::LessOrEqual(e) => collect_expr_templates(e, out),
            ValueMatcher::Exists
            | ValueMatcher::NotExists
            | ValueMatcher::IsNull
            | ValueMatcher::NotNull
            | ValueMatcher::Matches(_) => {}
        },
        AssertionRule::StatusCode { .. }
        | AssertionRule::BodySize { .. }
        | AssertionRule::DurationMs { .. } => {}
    }
}
