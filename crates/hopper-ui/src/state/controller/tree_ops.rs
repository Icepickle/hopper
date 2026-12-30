//! Tree move, impact analysis, Force/Prune delete, broken-reference cleanup, and cross-collection
//! re-keying on [`WorkspaceController`] (ADR-0007).

use std::collections::HashSet;

use hopper_core::{
    BrokenTestRef, CleanupSummary, Collection, CollectionId, CollectionStore,
    CrossCollectionIdCollision, EnvironmentSelection, Folder, FolderId, MoveDestination,
    MutationImpact, RequestId, TreeNodeRef, TreeScope, analyze_delete_impact, analyze_move_impact,
    find_broken_test_references, find_cross_collection_id_collisions, move_between_collections,
    move_within_collection, prune_broken_test_references, prune_newly_broken_test_references,
};

use super::{EnvScope, SecretFieldKey, SelectedItem, UiError, WorkspaceController};

/// Resolution policy when a move or delete would break upward parent test references.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TreeMutationMode {
    /// Reject the mutation if it would newly break any upward test reference.
    Strict,
    /// Commit the mutation and leave affected parent test cases marked broken (`Inconclusive`).
    Force,
    /// Commit the mutation and fixed-point prune broken parent cases & entrypoints atomically.
    PruneBroken,
}

impl WorkspaceController {
    /// Returns every broken or out-of-scope test reference currently stored in `collection_id`.
    #[must_use]
    pub fn collection_broken_test_refs(&self, collection_id: CollectionId) -> Vec<BrokenTestRef> {
        self.find_collection(collection_id)
            .map(find_broken_test_references)
            .unwrap_or_default()
    }

    /// Returns the number of broken test references currently stored in `collection_id`.
    #[must_use]
    pub fn collection_broken_test_count(&self, collection_id: CollectionId) -> usize {
        self.collection_broken_test_refs(collection_id).len()
    }

    /// Returns `(own_broken, subtree_broken)` counts for `collection_id` so the tree view can
    /// highlight only the directly broken node when expanded and roll up a subtle badge when
    /// collapsed.
    #[must_use]
    pub fn collection_broken_test_counts(&self, collection_id: CollectionId) -> (usize, usize) {
        let refs = self.collection_broken_test_refs(collection_id);
        let own = refs
            .iter()
            .filter(|br| br.owner_scope == TreeScope::Collection)
            .count();
        (own, refs.len())
    }

    /// Returns `(own_broken, subtree_broken)` counts for `folder_id` inside `collection_id`.
    #[must_use]
    pub fn folder_broken_test_counts(
        &self,
        collection_id: CollectionId,
        folder_id: FolderId,
    ) -> (usize, usize) {
        let Some(col) = self.find_collection(collection_id) else {
            return (0, 0);
        };
        let (folder_ids, req_ids) =
            collect_subtree_ids_for_rekey(col, TreeNodeRef::Folder(folder_id));
        let refs = find_broken_test_references(col);
        let mut own = 0usize;
        let mut subtree = 0usize;
        for br in &refs {
            if br.owner_scope == TreeScope::Folder(folder_id) {
                own += 1;
                subtree += 1;
            } else {
                let in_subtree = match br.owner_scope {
                    TreeScope::Collection => false,
                    TreeScope::Folder(fid) => folder_ids.contains(&fid),
                    TreeScope::Request(rid) => req_ids.contains(&rid),
                };
                if in_subtree {
                    subtree += 1;
                }
            }
        }
        (own, subtree)
    }

    /// Returns the immediate parent [`FolderId`] of `node` (`None` if at collection root or missing).
    #[must_use]
    pub fn item_parent_folder(
        &self,
        collection_id: CollectionId,
        node: TreeNodeRef,
    ) -> Option<FolderId> {
        let col = self.find_collection(collection_id)?;
        match node {
            TreeNodeRef::Request(rid) => super::execution::find_ancestor_folder_ids(col, rid)?
                .last()
                .copied(),
            TreeNodeRef::Folder(fid) => {
                let path = super::execution::find_folder_path(col, fid)?;
                if path.len() >= 2 {
                    Some(path[path.len() - 2])
                } else {
                    None
                }
            }
        }
    }

    /// Detects any duplicate `RequestId`, `FolderId`, or `TestCaseId` across loaded collections.
    #[must_use]
    pub fn cross_collection_id_collisions(&self) -> Vec<CrossCollectionIdCollision> {
        find_cross_collection_id_collisions(&self.collections)
    }

    /// Dry-run impact analysis for deleting `node` from `collection_id` (works even while locked).
    pub fn analyze_delete_item(
        &self,
        collection_id: CollectionId,
        node: TreeNodeRef,
    ) -> Result<MutationImpact, UiError> {
        let col = self
            .find_collection(collection_id)
            .ok_or_else(|| UiError::InvalidInput("collection not found".to_owned()))?;
        analyze_delete_impact(col, node).map_err(|e| UiError::InvalidInput(e.to_string()))
    }

    /// Dry-run impact analysis for moving `node` from `src_col_id` to `dest` (works even while locked).
    pub fn analyze_move_item(
        &self,
        src_col_id: CollectionId,
        node: TreeNodeRef,
        dest: MoveDestination,
    ) -> Result<MutationImpact, UiError> {
        let src_col = self
            .find_collection(src_col_id)
            .ok_or_else(|| UiError::InvalidInput("source collection not found".to_owned()))?;
        let dst_col = self
            .find_collection(dest.collection_id)
            .ok_or_else(|| UiError::InvalidInput("destination collection not found".to_owned()))?;
        let src_sel =
            EnvironmentSelection::from_override(self.active_environments.get(&src_col_id).copied());
        let dst_sel = EnvironmentSelection::from_override(
            self.active_environments.get(&dest.collection_id).copied(),
        );
        analyze_move_impact(src_col, dst_col, src_sel, dst_sel, node, dest)
            .map_err(|e| UiError::InvalidInput(e.to_string()))
    }

    /// Returns `true` if `node` or any folder/request inside it has unsaved dirty draft edits.
    #[must_use]
    pub fn has_dirty_drafts_in_subtree(
        &self,
        collection_id: CollectionId,
        node: TreeNodeRef,
    ) -> bool {
        let Some(col) = self.find_collection(collection_id) else {
            return false;
        };
        let (folder_ids, req_ids) = collect_subtree_ids_for_rekey(col, node);
        if folder_ids.iter().any(|&fid| {
            self.is_item_dirty(SelectedItem::Folder {
                collection_id,
                folder_id: fid,
            })
        }) {
            return true;
        }
        req_ids.iter().any(|&rid| {
            self.is_item_dirty(SelectedItem::Request {
                collection_id,
                request_id: rid,
            })
        })
    }

    /// Moves a Request or Folder within the same collection or across collections.
    ///
    /// - Rejects if any item in the moved subtree has unsaved dirty draft changes.
    /// - For cross-collection moves, persists the **destination collection first** and the
    ///   **source collection second** (crash-safe destination-first ordering per ADR-0007 §5),
    ///   then re-keys open tabs, selection, drafts, and revealed secrets to the new `CollectionId`
    ///   and refreshes clean open ancestor tabs in both collections immediately.
    pub async fn move_item(
        &mut self,
        src_col_id: CollectionId,
        node: TreeNodeRef,
        dest: MoveDestination,
        mode: TreeMutationMode,
    ) -> Result<Option<CleanupSummary>, UiError> {
        self.ensure_writable()?;
        if self.has_dirty_drafts_in_subtree(src_col_id, node) {
            return Err(UiError::InvalidInput(
                "Save or discard unsaved changes in this item before moving it.".to_owned(),
            ));
        }

        let impact = self.analyze_move_item(src_col_id, node, dest)?;
        if mode == TreeMutationMode::Strict && impact.has_broken_tests() {
            return Err(UiError::InvalidInput(format_broken_refs_error(
                &impact.broken_test_refs,
            )));
        }

        // Same-collection move (atomic single-file write, skipping disk/revision on no-op).
        if src_col_id == dest.collection_id {
            let mut probe = self
                .find_collection(src_col_id)
                .ok_or_else(|| UiError::InvalidInput("source collection not found".to_owned()))?
                .clone();
            let would_change = move_within_collection(&mut probe, node, dest.folder_id, dest.index)
                .map_err(|e| UiError::InvalidInput(e.to_string()))?;
            if !would_change {
                return Ok(None);
            }

            let mut cleanup_summary = None;
            let seed_refs = impact.broken_test_refs;
            self.persist_collection_mutation(src_col_id, |col| {
                let _ = move_within_collection(col, node, dest.folder_id, dest.index)
                    .map_err(|e| UiError::InvalidInput(e.to_string()))?;
                if mode == TreeMutationMode::PruneBroken {
                    cleanup_summary = Some(prune_newly_broken_test_references(col, &seed_refs));
                }
                Ok(())
            })
            .await?;
            return Ok(cleanup_summary);
        }

        // Cross-collection move: snapshot clean drafts & moved subtree IDs before writing.
        let src_snapshot = self
            .find_collection(src_col_id)
            .ok_or_else(|| UiError::InvalidInput("source collection not found".to_owned()))?;
        let (moved_folders, moved_requests) = collect_subtree_ids_for_rekey(src_snapshot, node);
        let clean_src = self.snapshot_clean_script_drafts(src_col_id);
        let clean_dst = self.snapshot_clean_script_drafts(dest.collection_id);

        let store = self.collection_store()?;
        let mut src_col = store.load(src_col_id).await?;
        let mut dst_col = store.load(dest.collection_id).await?;

        move_between_collections(&mut src_col, &mut dst_col, node, dest.folder_id, dest.index)
            .map_err(|e| UiError::InvalidInput(e.to_string()))?;
        let cleanup_summary = if mode == TreeMutationMode::PruneBroken {
            Some(prune_newly_broken_test_references(
                &mut src_col,
                &impact.broken_test_refs,
            ))
        } else {
            None
        };

        // Destination-first atomic persistence guarantees zero data loss on mid-move crash.
        dst_col.bump_revision();
        store.save(&dst_col).await?;
        src_col.bump_revision();
        store.save(&src_col).await?;

        self.upsert_in_memory_collection(dst_col);
        self.upsert_in_memory_collection(src_col);

        // Re-key all live UI state pointing at moved items to `dest.collection_id`.
        self.rekey_moved_subtree(
            src_col_id,
            dest.collection_id,
            &moved_folders,
            &moved_requests,
        );

        // Refresh clean open ancestor tabs in both source and destination collections immediately.
        self.refresh_clean_script_drafts(src_col_id, clean_src);
        self.refresh_clean_script_drafts(dest.collection_id, clean_dst);

        Ok(cleanup_summary)
    }

    /// Deletes a folder from a collection under the selected [`TreeMutationMode`].
    pub async fn delete_folder_with_mode(
        &mut self,
        collection_id: CollectionId,
        folder_id: FolderId,
        mode: TreeMutationMode,
    ) -> Result<Option<CleanupSummary>, UiError> {
        self.ensure_writable()?;
        let impact = self.analyze_delete_item(collection_id, TreeNodeRef::Folder(folder_id))?;
        if mode == TreeMutationMode::Strict && impact.has_broken_tests() {
            return Err(UiError::InvalidInput(format_broken_refs_error(
                &impact.broken_test_refs,
            )));
        }

        let mut cleanup_summary = None;
        let seed_refs = impact.broken_test_refs;
        self.persist_collection_mutation(collection_id, |collection| {
            if collection.remove_folder(folder_id).is_none() {
                return Err(UiError::InvalidInput("folder not found".to_owned()));
            }
            if mode == TreeMutationMode::PruneBroken {
                cleanup_summary = Some(prune_newly_broken_test_references(collection, &seed_refs));
            }
            Ok(())
        })
        .await?;
        self.prune_closed_items();
        Ok(cleanup_summary)
    }

    /// Deletes a request from a collection under the selected [`TreeMutationMode`].
    pub async fn delete_request_with_mode(
        &mut self,
        collection_id: CollectionId,
        request_id: RequestId,
        mode: TreeMutationMode,
    ) -> Result<Option<CleanupSummary>, UiError> {
        self.ensure_writable()?;
        let impact = self.analyze_delete_item(collection_id, TreeNodeRef::Request(request_id))?;
        if mode == TreeMutationMode::Strict && impact.has_broken_tests() {
            return Err(UiError::InvalidInput(format_broken_refs_error(
                &impact.broken_test_refs,
            )));
        }

        let mut cleanup_summary = None;
        let seed_refs = impact.broken_test_refs;
        self.persist_collection_mutation(collection_id, |collection| {
            if collection.remove_request(request_id).is_none() {
                return Err(UiError::InvalidInput("request not found".to_owned()));
            }
            if mode == TreeMutationMode::PruneBroken {
                cleanup_summary = Some(prune_newly_broken_test_references(collection, &seed_refs));
            }
            Ok(())
        })
        .await?;

        // Collection-scoped removal prevents deleting a crash duplicate in collection A from
        // clobbering a surviving draft belonging to collection B (ADR-0007 §5).
        if self
            .request_drafts
            .get(&request_id)
            .is_some_and(|d| d.collection_id == collection_id)
        {
            self.request_drafts.remove(&request_id);
        }
        self.prune_closed_items();
        Ok(cleanup_summary)
    }

    /// Fixed-point prunes all broken test cases and orphaned top-level `when` entrypoints in
    /// `collection_id`, persisting atomically and refreshing clean open tabs.
    pub async fn prune_broken_tests(
        &mut self,
        collection_id: CollectionId,
    ) -> Result<CleanupSummary, UiError> {
        self.ensure_writable()?;
        let mut summary = CleanupSummary::default();
        self.persist_collection_mutation(collection_id, |collection| {
            summary = prune_broken_test_references(collection);
            Ok(())
        })
        .await?;
        Ok(summary)
    }

    fn rekey_moved_subtree(
        &mut self,
        old_col_id: CollectionId,
        new_col_id: CollectionId,
        moved_folders: &HashSet<FolderId>,
        moved_requests: &HashSet<RequestId>,
    ) {
        let rekey_item = |item: SelectedItem| -> SelectedItem {
            match item {
                SelectedItem::Folder {
                    collection_id,
                    folder_id,
                } if collection_id == old_col_id && moved_folders.contains(&folder_id) => {
                    SelectedItem::Folder {
                        collection_id: new_col_id,
                        folder_id,
                    }
                }
                SelectedItem::Request {
                    collection_id,
                    request_id,
                } if collection_id == old_col_id && moved_requests.contains(&request_id) => {
                    SelectedItem::Request {
                        collection_id: new_col_id,
                        request_id,
                    }
                }
                other => other,
            }
        };

        for tab in &mut self.open_tabs {
            *tab = rekey_item(*tab);
        }
        if let Some(sel) = self.selected {
            self.selected = Some(rekey_item(sel));
        }

        for (&fid, draft) in &mut self.folder_drafts {
            if draft.collection_id == old_col_id && moved_folders.contains(&fid) {
                draft.collection_id = new_col_id;
            }
        }
        for (&rid, draft) in &mut self.request_drafts {
            if draft.collection_id == old_col_id && moved_requests.contains(&rid) {
                draft.collection_id = new_col_id;
            }
        }

        let old_revealed = std::mem::take(&mut self.revealed_secrets);
        for (key, secret) in old_revealed {
            let new_key = match key {
                SecretFieldKey::FolderAuth(cid, fid)
                    if cid == old_col_id && moved_folders.contains(&fid) =>
                {
                    SecretFieldKey::FolderAuth(new_col_id, fid)
                }
                SecretFieldKey::RequestAuth(cid, rid)
                    if cid == old_col_id && moved_requests.contains(&rid) =>
                {
                    SecretFieldKey::RequestAuth(new_col_id, rid)
                }
                SecretFieldKey::EnvVar {
                    scope:
                        EnvScope::FolderOverride {
                            collection_id: cid,
                            folder_id: fid,
                        },
                    key: var_key,
                } if cid == old_col_id && moved_folders.contains(&fid) => SecretFieldKey::EnvVar {
                    scope: EnvScope::FolderOverride {
                        collection_id: new_col_id,
                        folder_id: fid,
                    },
                    key: var_key,
                },
                other => other,
            };
            self.revealed_secrets.insert(new_key, secret);
        }
    }
}

fn collect_subtree_ids_for_rekey(
    col: &Collection,
    node: TreeNodeRef,
) -> (HashSet<FolderId>, HashSet<RequestId>) {
    let mut folders = HashSet::new();
    let mut requests = HashSet::new();
    match node {
        TreeNodeRef::Request(rid) => {
            requests.insert(rid);
        }
        TreeNodeRef::Folder(fid) => {
            if let Some(folder) = col.find_folder(fid) {
                collect_folder_subtree_ids(folder, &mut folders, &mut requests);
            }
        }
    }
    (folders, requests)
}

fn collect_folder_subtree_ids(
    folder: &Folder,
    folders: &mut HashSet<FolderId>,
    requests: &mut HashSet<RequestId>,
) {
    folders.insert(folder.id());
    for req in folder.requests() {
        requests.insert(req.id());
    }
    for sub in folder.folders() {
        collect_folder_subtree_ids(sub, folders, requests);
    }
}

pub(super) fn format_broken_refs_error(refs: &[BrokenTestRef]) -> String {
    let details: Vec<String> = refs
        .iter()
        .map(|br| match &br.case_name {
            Some(name) => format!("{} :: {name} ({})", br.owner_label, br.reason),
            None => format!("{} ({})", br.owner_label, br.reason),
        })
        .collect();
    format!("Test DSL error: {}", details.join("; "))
}
