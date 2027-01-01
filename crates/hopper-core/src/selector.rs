//! Shared target selector resolution (`UUID` → `./Name` → nested `relative/path` → `short_name`)
//! used by both `hopper-scripting` (Test DSL downward scoping) and `hopper-cli`.

use std::collections::HashSet;
use std::fmt::Display;
use std::hash::Hash;

use serde::Serialize;
use uuid::Uuid;

use crate::model::{Collection, Folder, FolderId, RequestId};

/// Indexed item eligible for target resolution by UUID, relative path, `./Name`, or short name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SelectorEntry<Id> {
    pub id: Id,
    pub short_name: String,
    pub relative_path: String,
    /// `true` when the item lives directly at the root of the resolution scope.
    pub is_direct: bool,
}

/// Disambiguating candidate reported when a selector matches multiple items.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AmbiguousCandidate {
    pub id: String,
    pub path: String,
}

/// Structured target resolution failure returned by [`resolve_selector`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SelectorError {
    UnknownUuid(String),
    OutsideScopeUuid(String),
    OutsideScopeName(String),
    NotFoundDirect(String),
    NotFound(String),
    AmbiguousDirect {
        target: String,
        candidates: Vec<AmbiguousCandidate>,
    },
    AmbiguousPath {
        target: String,
        candidates: Vec<AmbiguousCandidate>,
    },
    AmbiguousShortName {
        target: String,
        candidates: Vec<AmbiguousCandidate>,
    },
}

/// Resolves `target` against `entries` using Hopper's canonical 4-step precedence:
/// 1. Exact UUID match.
/// 2. Explicit current-scope prefix (`./Name`) for direct root items.
/// 3. Exact nested relative path (`Folder/Sub/Name`).
/// 4. Unique short name (including names containing `'/'` such as `GET /orders`).
pub fn resolve_selector<Id, F>(
    entries: &[SelectorEntry<Id>],
    all_ids: Option<&HashSet<Id>>,
    all_names: Option<&HashSet<String>>,
    target: &str,
    from_uuid: F,
) -> Result<Id, SelectorError>
where
    Id: Copy + Eq + Hash + Display,
    F: FnOnce(Uuid) -> Id,
{
    let trimmed = target.trim();

    // 1. Exact UUID lookup.
    if let Ok(uuid) = Uuid::parse_str(trimmed) {
        let candidate = from_uuid(uuid);
        if entries.iter().any(|e| e.id == candidate) {
            return Ok(candidate);
        }
        if all_ids.is_some_and(|ids| ids.contains(&candidate)) {
            return Err(SelectorError::OutsideScopeUuid(trimmed.to_owned()));
        }
        return Err(SelectorError::UnknownUuid(trimmed.to_owned()));
    }

    // 2. Explicit current-scope prefix (`./Name`).
    if let Some(direct_name) = trimmed.strip_prefix("./") {
        let direct_matches: Vec<&SelectorEntry<Id>> = entries
            .iter()
            .filter(|e| e.is_direct && e.short_name == direct_name)
            .collect();
        return match direct_matches.as_slice() {
            [only] => Ok(only.id),
            [] => Err(SelectorError::NotFoundDirect(trimmed.to_owned())),
            many => Err(SelectorError::AmbiguousDirect {
                target: trimmed.to_owned(),
                candidates: many
                    .iter()
                    .map(|e| AmbiguousCandidate {
                        id: e.id.to_string(),
                        path: format!("./{}", e.short_name),
                    })
                    .collect(),
            }),
        };
    }

    // 3. Nested relative-path match (e.g., `Orders/Ping` or `Orders/GET /orders`).
    let path_matches: Vec<&SelectorEntry<Id>> = entries
        .iter()
        .filter(|e| !e.is_direct && e.relative_path == trimmed)
        .collect();
    if !path_matches.is_empty() {
        return match path_matches.as_slice() {
            [only] => Ok(only.id),
            many => Err(SelectorError::AmbiguousPath {
                target: trimmed.to_owned(),
                candidates: many
                    .iter()
                    .map(|e| AmbiguousCandidate {
                        id: e.id.to_string(),
                        path: e.relative_path.clone(),
                    })
                    .collect(),
            }),
        };
    }

    // 4. Short friendly-name match (also handles names containing `'/'` such as `GET /orders`).
    let short_matches: Vec<&SelectorEntry<Id>> =
        entries.iter().filter(|e| e.short_name == trimmed).collect();
    match short_matches.as_slice() {
        [only] => Ok(only.id),
        [] => {
            if all_names.is_some_and(|names| names.contains(trimmed)) {
                Err(SelectorError::OutsideScopeName(trimmed.to_owned()))
            } else {
                Err(SelectorError::NotFound(trimmed.to_owned()))
            }
        }
        many => Err(SelectorError::AmbiguousShortName {
            target: trimmed.to_owned(),
            candidates: many
                .iter()
                .map(|e| AmbiguousCandidate {
                    id: e.id.to_string(),
                    path: if e.is_direct {
                        format!("./{}", e.short_name)
                    } else {
                        e.relative_path.clone()
                    },
                })
                .collect(),
        }),
    }
}

/// Builds a flat selector table of all [`FolderId`]s inside `collection`.
#[must_use]
pub fn collect_collection_folder_selectors(
    collection: &Collection,
) -> Vec<SelectorEntry<FolderId>> {
    let mut out = Vec::new();
    for folder in collection.folders() {
        collect_folder_selectors_recursive(folder, "", true, &mut out);
    }
    out
}

fn collect_folder_selectors_recursive(
    folder: &Folder,
    prefix: &str,
    is_direct: bool,
    out: &mut Vec<SelectorEntry<FolderId>>,
) {
    let path = if prefix.is_empty() {
        folder.name().to_owned()
    } else {
        format!("{prefix}/{}", folder.name())
    };
    out.push(SelectorEntry {
        id: folder.id(),
        short_name: folder.name().to_owned(),
        relative_path: path.clone(),
        is_direct,
    });
    for sub in folder.folders() {
        collect_folder_selectors_recursive(sub, &path, false, out);
    }
}

/// Builds a flat selector table of all [`RequestId`]s inside `collection` (or scoped under a
/// specific `folder_id` when provided).
#[must_use]
pub fn collect_collection_request_selectors(
    collection: &Collection,
    folder_id: Option<FolderId>,
) -> Vec<SelectorEntry<RequestId>> {
    let mut out = Vec::new();
    match folder_id {
        Some(fid) => {
            if let Some(folder) = collection.find_folder(fid) {
                collect_folder_request_selectors(folder, "", true, &mut out);
            }
        }
        None => {
            for req in collection.requests() {
                out.push(SelectorEntry {
                    id: req.id(),
                    short_name: req.name().to_owned(),
                    relative_path: req.name().to_owned(),
                    is_direct: true,
                });
            }
            for folder in collection.folders() {
                collect_folder_request_selectors(folder, folder.name(), false, &mut out);
            }
        }
    }
    out
}

fn collect_folder_request_selectors(
    folder: &Folder,
    prefix: &str,
    direct_children_are_root: bool,
    out: &mut Vec<SelectorEntry<RequestId>>,
) {
    for req in folder.requests() {
        let rel = if prefix.is_empty() {
            req.name().to_owned()
        } else {
            format!("{prefix}/{}", req.name())
        };
        out.push(SelectorEntry {
            id: req.id(),
            short_name: req.name().to_owned(),
            relative_path: rel,
            is_direct: direct_children_are_root,
        });
    }
    for sub in folder.folders() {
        let next_prefix = if prefix.is_empty() {
            sub.name().to_owned()
        } else {
            format!("{prefix}/{}", sub.name())
        };
        collect_folder_request_selectors(sub, &next_prefix, false, out);
    }
}
