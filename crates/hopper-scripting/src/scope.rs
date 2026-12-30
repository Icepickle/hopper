//! Downward-only symbol table (`ScopeIndex`) and shared collection suite traversal helpers.

use std::collections::HashSet;
use std::fmt::Display;
use std::hash::Hash;

use hopper_core::{Collection, Folder, RequestId, TestCaseId, TestSuite};
use uuid::Uuid;

use crate::lexer::ScriptSpan;
use crate::{ScriptDiagnostic, ScriptScope};

/// Metadata about a request or `define`d test case reachable within a scope.
#[derive(Debug, Clone)]
pub(crate) struct SymbolEntry<Id> {
    pub id: Id,
    pub short_name: String,
    pub relative_path: String,
    /// `true` when defined directly at the current scope (no folder/request path prefix).
    pub is_direct: bool,
}

/// Visits every `(ScriptScope, &'a TestSuite)` across `collection` (Collection root, Requests, and
/// nested Folders).
pub(crate) fn visit_collection_suites<'a, F>(collection: &'a Collection, visitor: &mut F)
where
    F: FnMut(ScriptScope, &'a TestSuite),
{
    visitor(ScriptScope::Collection, collection.tests());
    for req in collection.requests() {
        visitor(ScriptScope::Request(req.id()), req.tests());
    }
    for folder in collection.folders() {
        visit_folder_suites(folder, visitor);
    }
}

fn visit_folder_suites<'a, F>(folder: &'a Folder, visitor: &mut F)
where
    F: FnMut(ScriptScope, &'a TestSuite),
{
    visitor(ScriptScope::Folder(folder.id()), folder.tests());
    for req in folder.requests() {
        visitor(ScriptScope::Request(req.id()), req.tests());
    }
    for sub in folder.folders() {
        visit_folder_suites(sub, visitor);
    }
}

/// Downward-only symbol table for a given [`ScriptScope`] inside a [`Collection`].
#[derive(Debug, Clone, Default)]
pub(crate) struct ScopeIndex {
    pub requests: Vec<SymbolEntry<RequestId>>,
    pub cases: Vec<SymbolEntry<TestCaseId>>,
    all_collection_request_ids: HashSet<RequestId>,
    all_collection_request_names: HashSet<String>,
    all_collection_case_ids: HashSet<TestCaseId>,
    all_collection_case_names: HashSet<String>,
}

impl ScopeIndex {
    /// Builds a downward-only index for `scope` inside `collection`, substituting `override_cases`
    /// for the cases owned directly at `scope` when provided (used during compilation and when
    /// formatting unsaved suites).
    pub(crate) fn build(
        collection: &Collection,
        scope: ScriptScope,
        override_cases: Option<&[(TestCaseId, String)]>,
    ) -> Self {
        let mut idx = Self::default();
        collect_all_collection_symbols(collection, &mut idx);

        match scope {
            ScriptScope::Request(req_id) => {
                if let Some(req) = collection.find_request(req_id) {
                    idx.requests.push(SymbolEntry {
                        id: req.id(),
                        short_name: req.name().to_owned(),
                        relative_path: req.name().to_owned(),
                        is_direct: true,
                    });
                    push_direct_cases(&mut idx.cases, override_cases, &req.tests().cases);
                }
            }
            ScriptScope::Folder(folder_id) => {
                if let Some(folder) = collection.find_folder(folder_id) {
                    push_direct_cases(&mut idx.cases, override_cases, &folder.tests().cases);
                    collect_folder_descendants(folder, "", &mut idx);
                }
            }
            ScriptScope::Collection => {
                push_direct_cases(&mut idx.cases, override_cases, &collection.tests().cases);
                for req in collection.requests() {
                    idx.requests.push(SymbolEntry {
                        id: req.id(),
                        short_name: req.name().to_owned(),
                        relative_path: req.name().to_owned(),
                        is_direct: true,
                    });
                    for case in &req.tests().cases {
                        idx.cases.push(SymbolEntry {
                            id: case.id,
                            short_name: case.name.clone(),
                            relative_path: format!("{}/{}", req.name(), case.name),
                            is_direct: false,
                        });
                    }
                }
                for folder in collection.folders() {
                    collect_folder_subtree(folder, "", &mut idx);
                }
            }
        }

        idx
    }

    /// Resolves a `use <target>` reference strictly within downward scope.
    pub(crate) fn resolve_request(
        &self,
        target: &str,
        span: Option<ScriptSpan>,
    ) -> Result<RequestId, ScriptDiagnostic> {
        resolve_symbol(
            &self.requests,
            &self.all_collection_request_ids,
            &self.all_collection_request_names,
            "request",
            target,
            span,
            RequestId::from_uuid,
        )
    }

    /// Resolves a `when <target>` test case reference strictly within downward scope.
    pub(crate) fn resolve_case(
        &self,
        target: &str,
        span: Option<ScriptSpan>,
    ) -> Result<TestCaseId, ScriptDiagnostic> {
        resolve_symbol(
            &self.cases,
            &self.all_collection_case_ids,
            &self.all_collection_case_names,
            "test case",
            target,
            span,
            TestCaseId::from_uuid,
        )
    }

    /// Returns the shortest unambiguous human-readable reference for formatting `request_id`.
    pub(crate) fn display_request_ref(&self, request_id: RequestId) -> String {
        display_symbol(&self.requests, request_id)
    }

    /// Returns the shortest unambiguous human-readable reference for formatting `case_id`.
    pub(crate) fn display_case_ref(&self, case_id: TestCaseId) -> String {
        display_symbol(&self.cases, case_id)
    }
}

fn push_direct_cases(
    out: &mut Vec<SymbolEntry<TestCaseId>>,
    override_cases: Option<&[(TestCaseId, String)]>,
    persisted: &[hopper_core::TestCase],
) {
    if let Some(cases) = override_cases {
        for (id, name) in cases {
            out.push(SymbolEntry {
                id: *id,
                short_name: name.clone(),
                relative_path: name.clone(),
                is_direct: true,
            });
        }
    } else {
        for case in persisted {
            out.push(SymbolEntry {
                id: case.id,
                short_name: case.name.clone(),
                relative_path: case.name.clone(),
                is_direct: true,
            });
        }
    }
}

fn resolve_symbol<Id, F>(
    entries: &[SymbolEntry<Id>],
    all_ids: &HashSet<Id>,
    all_names: &HashSet<String>,
    kind_label: &str,
    target: &str,
    span: Option<ScriptSpan>,
    from_uuid: F,
) -> Result<Id, ScriptDiagnostic>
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
        if all_ids.contains(&candidate) {
            return Err(ScriptDiagnostic {
                span,
                message: format!(
                    "{kind_label} '{trimmed}' is outside downward scope (tests can only reference items at their own level or below)"
                ),
            });
        }
        return Err(ScriptDiagnostic {
            span,
            message: format!("unknown {kind_label} UUID '{trimmed}'"),
        });
    }

    // 2. Explicit current-scope prefix (`./Name`) disambiguates direct items from nested ones.
    if let Some(direct_name) = trimmed.strip_prefix("./") {
        let direct_matches: Vec<&SymbolEntry<Id>> = entries
            .iter()
            .filter(|e| e.is_direct && e.short_name == direct_name)
            .collect();
        return match direct_matches.as_slice() {
            [only] => Ok(only.id),
            [] => Err(ScriptDiagnostic {
                span,
                message: format!("{kind_label} '{trimmed}' not found directly in current scope"),
            }),
            many => Err(ScriptDiagnostic {
                span,
                message: format!(
                    "ambiguous {kind_label} '{trimmed}' ({} duplicates in current scope); use UUID instead: {}",
                    many.len(),
                    many.iter()
                        .map(|e| e.id.to_string())
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
            }),
        };
    }

    // 3. Nested relative-path match (e.g., `Orders/Ping` or `Orders/GET /orders`).
    let path_matches: Vec<&SymbolEntry<Id>> = entries
        .iter()
        .filter(|e| !e.is_direct && e.relative_path == trimmed)
        .collect();
    if !path_matches.is_empty() {
        return match path_matches.as_slice() {
            [only] => Ok(only.id),
            many => Err(ScriptDiagnostic {
                span,
                message: format!(
                    "ambiguous {kind_label} path '{trimmed}' ({} duplicates); use UUID instead: {}",
                    many.len(),
                    many.iter()
                        .map(|e| e.id.to_string())
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
            }),
        };
    }

    // 4. Short friendly-name match (also handles request names containing `'/'` like `GET /orders`).
    let short_matches: Vec<&SymbolEntry<Id>> =
        entries.iter().filter(|e| e.short_name == trimmed).collect();
    match short_matches.as_slice() {
        [only] => Ok(only.id),
        [] => {
            if all_names.contains(trimmed) {
                Err(ScriptDiagnostic {
                    span,
                    message: format!(
                        "{kind_label} '{trimmed}' exists in the collection but is outside downward scope (read down, never up or across sibling folders)"
                    ),
                })
            } else {
                Err(ScriptDiagnostic {
                    span,
                    message: format!("{kind_label} '{trimmed}' not found in downward scope"),
                })
            }
        }
        many => {
            let candidates = many
                .iter()
                .map(|e| {
                    if e.is_direct {
                        format!("'./{}'", e.short_name)
                    } else {
                        format!("'{}'", e.relative_path)
                    }
                })
                .collect::<Vec<_>>()
                .join(", ");
            Err(ScriptDiagnostic {
                span,
                message: format!(
                    "ambiguous {kind_label} '{trimmed}' (matches {candidates}); disambiguate with a relative path, './name', or UUID"
                ),
            })
        }
    }
}

fn display_symbol<Id: Copy + Eq + Display>(entries: &[SymbolEntry<Id>], id: Id) -> String {
    let Some(entry) = entries.iter().find(|e| e.id == id) else {
        return id.to_string();
    };
    let short_count = entries
        .iter()
        .filter(|e| e.short_name == entry.short_name)
        .count();
    let collides_with_nested_path = entries
        .iter()
        .any(|e| !e.is_direct && e.relative_path == entry.short_name && e.id != entry.id);
    if short_count == 1 && !collides_with_nested_path && !entry.short_name.starts_with("./") {
        return entry.short_name.clone();
    }
    if entry.is_direct {
        let direct_count = entries
            .iter()
            .filter(|e| e.is_direct && e.short_name == entry.short_name)
            .count();
        if direct_count == 1 {
            return format!("./{}", entry.short_name);
        }
    } else {
        let path_count = entries
            .iter()
            .filter(|e| !e.is_direct && e.relative_path == entry.relative_path)
            .count();
        if path_count == 1 {
            return entry.relative_path.clone();
        }
    }
    id.to_string()
}

fn collect_all_collection_symbols(collection: &Collection, idx: &mut ScopeIndex) {
    visit_collection_suites(collection, &mut |scope, suite| {
        if let ScriptScope::Request(req_id) = scope
            && let Some(req) = collection.find_request(req_id)
        {
            idx.all_collection_request_ids.insert(req_id);
            idx.all_collection_request_names
                .insert(req.name().to_owned());
        }
        for case in &suite.cases {
            idx.all_collection_case_ids.insert(case.id);
            idx.all_collection_case_names.insert(case.name.clone());
        }
    });
}

fn join_rel(prefix: &str, name: &str) -> String {
    if prefix.is_empty() {
        name.to_owned()
    } else {
        format!("{prefix}/{name}")
    }
}

/// Collects direct requests and nested subfolders inside `folder` (excluding `folder`'s own cases).
fn collect_folder_descendants(folder: &Folder, prefix: &str, idx: &mut ScopeIndex) {
    let direct_level = prefix.is_empty();
    for req in folder.requests() {
        let req_path = join_rel(prefix, req.name());
        idx.requests.push(SymbolEntry {
            id: req.id(),
            short_name: req.name().to_owned(),
            relative_path: req_path.clone(),
            is_direct: direct_level,
        });
        for case in &req.tests().cases {
            idx.cases.push(SymbolEntry {
                id: case.id,
                short_name: case.name.clone(),
                relative_path: format!("{req_path}/{}", case.name),
                is_direct: false,
            });
        }
    }
    for sub in folder.folders() {
        collect_folder_subtree(sub, prefix, idx);
    }
}

/// Collects `folder`'s own cases as well as all of its descendant requests/subfolders.
fn collect_folder_subtree(folder: &Folder, prefix: &str, idx: &mut ScopeIndex) {
    let folder_path = join_rel(prefix, folder.name());
    for case in &folder.tests().cases {
        idx.cases.push(SymbolEntry {
            id: case.id,
            short_name: case.name.clone(),
            relative_path: format!("{folder_path}/{}", case.name),
            is_direct: false,
        });
    }
    collect_folder_descendants(folder, &folder_path, idx);
}
