//! Downward-only symbol table (`ScopeIndex`) and shared collection suite traversal helpers.

use std::collections::HashSet;
use std::fmt::Display;
use std::hash::Hash;

use hopper_core::{
    Collection, Folder, RequestId, SelectorEntry, SelectorError, TestCaseId, TestSuite,
    resolve_selector,
};
use uuid::Uuid;

use crate::lexer::ScriptSpan;
use crate::{ScriptDiagnostic, ScriptScope};

type SymbolEntry<Id> = SelectorEntry<Id>;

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

/// Symbol entries and collection-wide uniqueness metadata for one target kind.
#[derive(Debug, Clone)]
pub(crate) struct SymbolCatalog<Id: Eq + Hash> {
    pub entries: Vec<SymbolEntry<Id>>,
    all_ids: HashSet<Id>,
    all_names: HashSet<String>,
}

impl<Id: Eq + Hash> Default for SymbolCatalog<Id> {
    fn default() -> Self {
        Self {
            entries: Vec::new(),
            all_ids: HashSet::new(),
            all_names: HashSet::new(),
        }
    }
}

impl<Id: Copy + Eq + Hash + Display> SymbolCatalog<Id> {
    fn resolve<F>(
        &self,
        kind_label: &str,
        target: &str,
        span: Option<ScriptSpan>,
        from_uuid: F,
    ) -> Result<Id, ScriptDiagnostic>
    where
        F: FnOnce(Uuid) -> Id,
    {
        resolve_symbol(
            &self.entries,
            &self.all_ids,
            &self.all_names,
            kind_label,
            target,
            span,
            from_uuid,
        )
    }

    fn display(&self, id: Id) -> String {
        display_symbol(&self.entries, id)
    }
}

/// Downward-only symbol table for a given [`ScriptScope`] inside a [`Collection`].
#[derive(Debug, Clone, Default)]
pub(crate) struct ScopeIndex {
    pub requests: SymbolCatalog<RequestId>,
    pub cases: SymbolCatalog<TestCaseId>,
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
                    idx.requests.entries.push(SymbolEntry {
                        id: req.id(),
                        short_name: req.name().to_owned(),
                        relative_path: req.name().to_owned(),
                        is_direct: true,
                    });
                    push_direct_cases(&mut idx.cases.entries, override_cases, &req.tests().cases);
                }
            }
            ScriptScope::Folder(folder_id) => {
                if let Some(folder) = collection.find_folder(folder_id) {
                    push_direct_cases(
                        &mut idx.cases.entries,
                        override_cases,
                        &folder.tests().cases,
                    );
                    collect_folder_descendants(folder, "", &mut idx);
                }
            }
            ScriptScope::Collection => {
                push_direct_cases(
                    &mut idx.cases.entries,
                    override_cases,
                    &collection.tests().cases,
                );
                for req in collection.requests() {
                    idx.requests.entries.push(SymbolEntry {
                        id: req.id(),
                        short_name: req.name().to_owned(),
                        relative_path: req.name().to_owned(),
                        is_direct: true,
                    });
                    for case in &req.tests().cases {
                        idx.cases.entries.push(SymbolEntry {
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
        self.requests
            .resolve("request", target, span, RequestId::from_uuid)
    }

    /// Resolves a `when <target>` test case reference strictly within downward scope.
    pub(crate) fn resolve_case(
        &self,
        target: &str,
        span: Option<ScriptSpan>,
    ) -> Result<TestCaseId, ScriptDiagnostic> {
        self.cases
            .resolve("test case", target, span, TestCaseId::from_uuid)
    }

    /// Returns the shortest unambiguous human-readable reference for formatting `request_id`.
    pub(crate) fn display_request_ref(&self, request_id: RequestId) -> String {
        self.requests.display(request_id)
    }

    /// Returns the shortest unambiguous human-readable reference for formatting `case_id`.
    pub(crate) fn display_case_ref(&self, case_id: TestCaseId) -> String {
        self.cases.display(case_id)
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
    resolve_selector(entries, Some(all_ids), Some(all_names), target, from_uuid).map_err(|err| {
        let message = match err {
            SelectorError::OutsideScopeUuid(trimmed) => format!(
                "{kind_label} '{trimmed}' is outside downward scope (tests can only reference items at their own level or below)"
            ),
            SelectorError::UnknownUuid(trimmed) => format!("unknown {kind_label} UUID '{trimmed}'"),
            SelectorError::NotFoundDirect(trimmed) => {
                format!("{kind_label} '{trimmed}' not found directly in current scope")
            }
            SelectorError::AmbiguousDirect { target, candidates } => format!(
                "ambiguous {kind_label} '{target}' ({} duplicates in current scope); use UUID instead: {}",
                candidates.len(),
                candidates
                    .into_iter()
                    .map(|c| c.id)
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
            SelectorError::AmbiguousPath { target, candidates } => format!(
                "ambiguous {kind_label} path '{target}' ({} duplicates); use UUID instead: {}",
                candidates.len(),
                candidates
                    .into_iter()
                    .map(|c| c.id)
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
            SelectorError::OutsideScopeName(trimmed) => format!(
                "{kind_label} '{trimmed}' exists in the collection but is outside downward scope (read down, never up or across sibling folders)"
            ),
            SelectorError::NotFound(trimmed) => {
                format!("{kind_label} '{trimmed}' not found in downward scope")
            }
            SelectorError::AmbiguousShortName { target, candidates } => format!(
                "ambiguous {kind_label} '{target}' (matches {}); disambiguate with a relative path, './name', or UUID",
                candidates
                    .into_iter()
                    .map(|c| format!("'{}'", c.path))
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        };
        ScriptDiagnostic { span, message }
    })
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
            idx.requests.all_ids.insert(req_id);
            idx.requests.all_names.insert(req.name().to_owned());
        }
        for case in &suite.cases {
            idx.cases.all_ids.insert(case.id);
            idx.cases.all_names.insert(case.name.clone());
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
        idx.requests.entries.push(SymbolEntry {
            id: req.id(),
            short_name: req.name().to_owned(),
            relative_path: req_path.clone(),
            is_direct: direct_level,
        });
        for case in &req.tests().cases {
            idx.cases.entries.push(SymbolEntry {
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
        idx.cases.entries.push(SymbolEntry {
            id: case.id,
            short_name: case.name.clone(),
            relative_path: format!("{folder_path}/{}", case.name),
            is_direct: false,
        });
    }
    collect_folder_descendants(folder, &folder_path, idx);
}
