//! Downward-only target resolver, pre-flight rule validator, and static recursion/cycle checker.

use std::collections::{HashMap, HashSet};

use hopper_core::{
    Collection, Folder, RequestId, ReturnExpr, TestCase, TestCaseId, TestInvocation, TestStep,
    TestSuite, validate_assertion_rule, validate_extract_rule,
};
use uuid::Uuid;

use crate::lexer::ScriptSpan;
use crate::parser::{ParsedInvocation, ParsedScript, ParsedStep, ParsedTestCase};
use crate::{ScriptDiagnostic, ScriptScope};

/// Metadata about a request reachable within a scope.
#[derive(Debug, Clone)]
pub(crate) struct ReachableRequest {
    pub id: RequestId,
    pub short_name: String,
    pub relative_path: String,
}

/// Metadata about a `define`d test case reachable within a scope.
#[derive(Debug, Clone)]
pub(crate) struct ReachableCase {
    pub id: TestCaseId,
    pub short_name: String,
    pub relative_path: String,
}

/// Downward-only symbol table for a given [`ScriptScope`] inside a [`Collection`].
#[derive(Debug, Clone, Default)]
pub(crate) struct ScopeIndex {
    pub requests: Vec<ReachableRequest>,
    pub cases: Vec<ReachableCase>,
    all_collection_request_ids: HashSet<RequestId>,
    all_collection_request_names: HashSet<String>,
    all_collection_case_ids: HashSet<TestCaseId>,
    all_collection_case_names: HashSet<String>,
}

impl ScopeIndex {
    /// Builds a downward-only index for `scope` inside `collection`, substituting `override_cases`
    /// for the cases owned directly at `scope` when provided (used while compiling a newly edited
    /// script before saving it back onto `collection`).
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
                    idx.requests.push(ReachableRequest {
                        id: req.id(),
                        short_name: req.name().to_owned(),
                        relative_path: req.name().to_owned(),
                    });
                    if let Some(cases) = override_cases {
                        for (id, name) in cases {
                            idx.cases.push(ReachableCase {
                                id: *id,
                                short_name: name.clone(),
                                relative_path: name.clone(),
                            });
                        }
                    } else {
                        for case in &req.tests().cases {
                            idx.cases.push(ReachableCase {
                                id: case.id,
                                short_name: case.name.clone(),
                                relative_path: case.name.clone(),
                            });
                        }
                    }
                }
            }
            ScriptScope::Folder(folder_id) => {
                if let Some(folder) = collection.find_folder(folder_id) {
                    if let Some(cases) = override_cases {
                        for (id, name) in cases {
                            idx.cases.push(ReachableCase {
                                id: *id,
                                short_name: name.clone(),
                                relative_path: name.clone(),
                            });
                        }
                    } else {
                        for case in &folder.tests().cases {
                            idx.cases.push(ReachableCase {
                                id: case.id,
                                short_name: case.name.clone(),
                                relative_path: case.name.clone(),
                            });
                        }
                    }
                    collect_folder_descendants(folder, "", &mut idx);
                }
            }
            ScriptScope::Collection => {
                if let Some(cases) = override_cases {
                    for (id, name) in cases {
                        idx.cases.push(ReachableCase {
                            id: *id,
                            short_name: name.clone(),
                            relative_path: name.clone(),
                        });
                    }
                } else {
                    for case in &collection.tests().cases {
                        idx.cases.push(ReachableCase {
                            id: case.id,
                            short_name: case.name.clone(),
                            relative_path: case.name.clone(),
                        });
                    }
                }
                for req in collection.requests() {
                    idx.requests.push(ReachableRequest {
                        id: req.id(),
                        short_name: req.name().to_owned(),
                        relative_path: req.name().to_owned(),
                    });
                    for case in &req.tests().cases {
                        idx.cases.push(ReachableCase {
                            id: case.id,
                            short_name: case.name.clone(),
                            relative_path: format!("{}/{}", req.name(), case.name),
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
        let trimmed = target.trim();
        if let Ok(uuid) = Uuid::parse_str(trimmed) {
            let candidate = RequestId::from_uuid(uuid);
            if self.requests.iter().any(|r| r.id == candidate) {
                return Ok(candidate);
            }
            if self.all_collection_request_ids.contains(&candidate) {
                return Err(ScriptDiagnostic {
                    span,
                    message: format!(
                        "request '{trimmed}' is outside downward scope (tests can only reference requests at their own level or below)"
                    ),
                });
            }
            return Err(ScriptDiagnostic {
                span,
                message: format!("unknown request UUID '{trimmed}'"),
            });
        }

        if trimmed.contains('/') {
            let matches: Vec<&ReachableRequest> = self
                .requests
                .iter()
                .filter(|r| r.relative_path == trimmed)
                .collect();
            return match matches.as_slice() {
                [only] => Ok(only.id),
                [] => Err(ScriptDiagnostic {
                    span,
                    message: format!("request path '{trimmed}' not found in downward scope"),
                }),
                many => Err(ScriptDiagnostic {
                    span,
                    message: format!(
                        "ambiguous request path '{trimmed}' ({} duplicates); use request UUID instead: {}",
                        many.len(),
                        many.iter()
                            .map(|r| r.id.to_string())
                            .collect::<Vec<_>>()
                            .join(", ")
                    ),
                }),
            };
        }

        let matches: Vec<&ReachableRequest> = self
            .requests
            .iter()
            .filter(|r| r.short_name == trimmed)
            .collect();
        match matches.as_slice() {
            [only] => Ok(only.id),
            [] => {
                if self.all_collection_request_names.contains(trimmed) {
                    Err(ScriptDiagnostic {
                        span,
                        message: format!(
                            "request '{trimmed}' exists in the collection but is outside downward scope (read down, never up or across sibling folders)"
                        ),
                    })
                } else {
                    Err(ScriptDiagnostic {
                        span,
                        message: format!("request '{trimmed}' not found in downward scope"),
                    })
                }
            }
            many => {
                let paths = many
                    .iter()
                    .map(|r| format!("'{}'", r.relative_path))
                    .collect::<Vec<_>>()
                    .join(", ");
                Err(ScriptDiagnostic {
                    span,
                    message: format!(
                        "ambiguous request '{trimmed}' (matches {paths}); disambiguate with a relative path or UUID"
                    ),
                })
            }
        }
    }

    /// Resolves a `when <target>` test case reference strictly within downward scope.
    pub(crate) fn resolve_case(
        &self,
        target: &str,
        span: Option<ScriptSpan>,
    ) -> Result<TestCaseId, ScriptDiagnostic> {
        let trimmed = target.trim();
        if let Ok(uuid) = Uuid::parse_str(trimmed) {
            let candidate = TestCaseId::from_uuid(uuid);
            if self.cases.iter().any(|c| c.id == candidate) {
                return Ok(candidate);
            }
            if self.all_collection_case_ids.contains(&candidate) {
                return Err(ScriptDiagnostic {
                    span,
                    message: format!(
                        "test case '{trimmed}' is outside downward scope (tests can only call cases at their own level or below)"
                    ),
                });
            }
            return Err(ScriptDiagnostic {
                span,
                message: format!("unknown test case UUID '{trimmed}'"),
            });
        }

        if trimmed.contains('/') {
            let matches: Vec<&ReachableCase> = self
                .cases
                .iter()
                .filter(|c| c.relative_path == trimmed)
                .collect();
            return match matches.as_slice() {
                [only] => Ok(only.id),
                [] => Err(ScriptDiagnostic {
                    span,
                    message: format!("test case path '{trimmed}' not found in downward scope"),
                }),
                many => Err(ScriptDiagnostic {
                    span,
                    message: format!(
                        "ambiguous test case path '{trimmed}' ({} duplicates); use test case UUID instead: {}",
                        many.len(),
                        many.iter()
                            .map(|c| c.id.to_string())
                            .collect::<Vec<_>>()
                            .join(", ")
                    ),
                }),
            };
        }

        let matches: Vec<&ReachableCase> = self
            .cases
            .iter()
            .filter(|c| c.short_name == trimmed)
            .collect();
        match matches.as_slice() {
            [only] => Ok(only.id),
            [] => {
                if self.all_collection_case_names.contains(trimmed) {
                    Err(ScriptDiagnostic {
                        span,
                        message: format!(
                            "test case '{trimmed}' exists in the collection but is outside downward scope (read down, never up or across sibling folders)"
                        ),
                    })
                } else {
                    Err(ScriptDiagnostic {
                        span,
                        message: format!("test case '{trimmed}' not found in downward scope"),
                    })
                }
            }
            many => {
                let paths = many
                    .iter()
                    .map(|c| format!("'{}'", c.relative_path))
                    .collect::<Vec<_>>()
                    .join(", ");
                Err(ScriptDiagnostic {
                    span,
                    message: format!(
                        "ambiguous test case '{trimmed}' (matches {paths}); disambiguate with a relative path or UUID"
                    ),
                })
            }
        }
    }

    /// Returns the shortest unambiguous human-readable reference for formatting `request_id`.
    pub(crate) fn display_request_ref(&self, request_id: RequestId) -> String {
        let Some(entry) = self.requests.iter().find(|r| r.id == request_id) else {
            return request_id.to_string();
        };
        let short_count = self
            .requests
            .iter()
            .filter(|r| r.short_name == entry.short_name)
            .count();
        if short_count == 1 {
            return entry.short_name.clone();
        }
        let path_count = self
            .requests
            .iter()
            .filter(|r| r.relative_path == entry.relative_path)
            .count();
        if path_count == 1 {
            return entry.relative_path.clone();
        }
        request_id.to_string()
    }

    /// Returns the shortest unambiguous human-readable reference for formatting `case_id`.
    pub(crate) fn display_case_ref(&self, case_id: TestCaseId) -> String {
        let Some(entry) = self.cases.iter().find(|c| c.id == case_id) else {
            return case_id.to_string();
        };
        let short_count = self
            .cases
            .iter()
            .filter(|c| c.short_name == entry.short_name)
            .count();
        if short_count == 1 {
            return entry.short_name.clone();
        }
        let path_count = self
            .cases
            .iter()
            .filter(|c| c.relative_path == entry.relative_path)
            .count();
        if path_count == 1 {
            return entry.relative_path.clone();
        }
        case_id.to_string()
    }
}

fn collect_all_collection_symbols(collection: &Collection, idx: &mut ScopeIndex) {
    for case in &collection.tests().cases {
        idx.all_collection_case_ids.insert(case.id);
        idx.all_collection_case_names.insert(case.name.clone());
    }
    for req in collection.requests() {
        idx.all_collection_request_ids.insert(req.id());
        idx.all_collection_request_names
            .insert(req.name().to_owned());
        for case in &req.tests().cases {
            idx.all_collection_case_ids.insert(case.id);
            idx.all_collection_case_names.insert(case.name.clone());
        }
    }
    for folder in collection.folders() {
        collect_all_folder_symbols(folder, idx);
    }
}

fn collect_all_folder_symbols(folder: &Folder, idx: &mut ScopeIndex) {
    for case in &folder.tests().cases {
        idx.all_collection_case_ids.insert(case.id);
        idx.all_collection_case_names.insert(case.name.clone());
    }
    for req in folder.requests() {
        idx.all_collection_request_ids.insert(req.id());
        idx.all_collection_request_names
            .insert(req.name().to_owned());
        for case in &req.tests().cases {
            idx.all_collection_case_ids.insert(case.id);
            idx.all_collection_case_names.insert(case.name.clone());
        }
    }
    for sub in folder.folders() {
        collect_all_folder_symbols(sub, idx);
    }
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
    for req in folder.requests() {
        let req_path = join_rel(prefix, req.name());
        idx.requests.push(ReachableRequest {
            id: req.id(),
            short_name: req.name().to_owned(),
            relative_path: req_path.clone(),
        });
        for case in &req.tests().cases {
            idx.cases.push(ReachableCase {
                id: case.id,
                short_name: case.name.clone(),
                relative_path: format!("{req_path}/{}", case.name),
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
        idx.cases.push(ReachableCase {
            id: case.id,
            short_name: case.name.clone(),
            relative_path: format!("{folder_path}/{}", case.name),
        });
    }
    collect_folder_descendants(folder, &folder_path, idx);
}

/// Resolves and validates a [`ParsedScript`] against `collection` at `scope`, preserving existing
/// [`TestCaseId`]s for cases with unchanged names so parent `when` references survive edits.
pub(crate) fn resolve_and_validate_script(
    collection: &Collection,
    scope: ScriptScope,
    parsed: ParsedScript,
) -> Result<TestSuite, Vec<ScriptDiagnostic>> {
    let mut errors = Vec::new();

    // Reuse existing TestCaseIds by name so editing a script does not break parent `when` links.
    let existing_case_ids: HashMap<&str, TestCaseId> = existing_suite_for_scope(collection, scope)
        .map(|suite| {
            suite
                .cases
                .iter()
                .map(|c| (c.name.as_str(), c.id))
                .collect()
        })
        .unwrap_or_default();

    let mut seen_case_names: HashSet<String> = HashSet::new();
    let mut assigned_cases: Vec<(TestCaseId, String)> = Vec::with_capacity(parsed.cases.len());
    for case in &parsed.cases {
        if !seen_case_names.insert(case.name.clone()) {
            errors.push(ScriptDiagnostic {
                span: Some(case.span),
                message: format!("duplicate test case name '{}' in this scope", case.name),
            });
        }
        let id = existing_case_ids
            .get(case.name.as_str())
            .copied()
            .unwrap_or_else(TestCaseId::new);
        assigned_cases.push((id, case.name.clone()));
    }

    let scope_idx = ScopeIndex::build(collection, scope, Some(&assigned_cases));

    // Validate inline assertions & extractions.
    let mut inline_assertions = Vec::with_capacity(parsed.inline_assertions.len());
    for (rule, span) in parsed.inline_assertions {
        if let Err(msg) = validate_assertion_rule(&rule) {
            errors.push(ScriptDiagnostic {
                span: Some(span),
                message: msg,
            });
        } else {
            inline_assertions.push(rule);
        }
    }

    let mut inline_extractions = Vec::with_capacity(parsed.inline_extractions.len());
    for (format, rule, span) in parsed.inline_extractions {
        if let Err(msg) = validate_extract_rule(format, &rule) {
            errors.push(ScriptDiagnostic {
                span: Some(span),
                message: msg,
            });
        } else {
            inline_extractions.push(rule);
        }
    }

    // Resolve and validate `define` cases.
    let mut cases = Vec::with_capacity(parsed.cases.len());
    let mut case_spans: HashMap<TestCaseId, ScriptSpan> = HashMap::new();
    for (parsed_case, (case_id, _)) in parsed.cases.into_iter().zip(assigned_cases) {
        case_spans.insert(case_id, parsed_case.span);
        let resolved_case = resolve_case_def(parsed_case, case_id, &scope_idx, &mut errors);
        cases.push(resolved_case);
    }

    // Resolve top-level `when` entrypoints.
    let mut entrypoints = Vec::with_capacity(parsed.entrypoints.len());
    for inv in parsed.entrypoints {
        if let Some(resolved) = resolve_invocation(inv, &scope_idx, &mut errors) {
            entrypoints.push(resolved);
        }
    }

    // Run static cycle detection across the newly compiled cases plus all existing cases in the
    // collection.
    let mut graph_cases: HashMap<TestCaseId, (String, Vec<TestCaseId>)> = HashMap::new();
    collect_case_call_graph(collection, Some(scope), &mut graph_cases);
    for case in &cases {
        let callees = case_callees(case);
        graph_cases.insert(case.id, (case.name.clone(), callees));
    }
    detect_cycles(&graph_cases, &case_spans, &mut errors);

    if errors.is_empty() {
        Ok(TestSuite {
            inline_assertions,
            inline_extractions,
            cases,
            entrypoints,
        })
    } else {
        Err(errors)
    }
}

fn resolve_case_def(
    parsed_case: ParsedTestCase,
    case_id: TestCaseId,
    scope_idx: &ScopeIndex,
    errors: &mut Vec<ScriptDiagnostic>,
) -> TestCase {
    let mut steps = Vec::with_capacity(parsed_case.steps.len());
    for step in parsed_case.steps {
        match step {
            ParsedStep::When {
                target,
                with,
                alias,
                span,
            } => match scope_idx.resolve_case(&target, Some(span)) {
                Ok(target_case_id) => steps.push(TestStep::When {
                    target_case_id,
                    with,
                    alias,
                }),
                Err(err) => errors.push(err),
            },
            ParsedStep::UseRequest { target, with, span } => {
                match scope_idx.resolve_request(&target, Some(span)) {
                    Ok(request_id) => steps.push(TestStep::UseRequest { request_id, with }),
                    Err(err) => errors.push(err),
                }
            }
            ParsedStep::WithOverrides { entries, .. } => {
                steps.push(TestStep::WithOverrides { entries });
            }
            ParsedStep::Expect { assertions, .. } => {
                let mut valid_rules = Vec::with_capacity(assertions.len());
                for (rule, span) in assertions {
                    if let Err(msg) = validate_assertion_rule(&rule) {
                        errors.push(ScriptDiagnostic {
                            span: Some(span),
                            message: msg,
                        });
                    } else {
                        valid_rules.push(rule);
                    }
                }
                steps.push(TestStep::Expect {
                    assertions: valid_rules,
                });
            }
            ParsedStep::Extract {
                format,
                entries,
                alias,
                ..
            } => {
                let mut valid_entries = Vec::with_capacity(entries.len());
                for (rule, span) in entries {
                    if let Err(msg) = validate_extract_rule(format, &rule) {
                        errors.push(ScriptDiagnostic {
                            span: Some(span),
                            message: msg,
                        });
                    } else {
                        valid_entries.push(rule);
                    }
                }
                steps.push(TestStep::Extract {
                    format,
                    entries: valid_entries,
                    alias,
                });
            }
        }
    }

    let return_value = parsed_case.return_value.map(|(ret, span)| {
        if let ReturnExpr::Extract { format, entries } = &ret {
            for rule in entries {
                if let Err(msg) = validate_extract_rule(*format, rule) {
                    errors.push(ScriptDiagnostic {
                        span: Some(span),
                        message: msg,
                    });
                }
            }
        }
        ret
    });

    TestCase {
        id: case_id,
        name: parsed_case.name,
        ctx_param: parsed_case.ctx_param,
        steps,
        return_value,
    }
}

fn resolve_invocation(
    inv: ParsedInvocation,
    scope_idx: &ScopeIndex,
    errors: &mut Vec<ScriptDiagnostic>,
) -> Option<TestInvocation> {
    match scope_idx.resolve_case(&inv.target, Some(inv.span)) {
        Ok(target_case_id) => Some(TestInvocation {
            target_case_id,
            with: inv.with,
            alias: inv.alias,
        }),
        Err(err) => {
            errors.push(err);
            None
        }
    }
}

/// Validates every persisted [`TestSuite`] across `collection` (rules, downward-only UUID
/// references, duplicate case names, and recursion cycles).
#[must_use]
pub fn validate_collection_tests(collection: &Collection) -> Vec<ScriptDiagnostic> {
    let mut errors = Vec::new();

    validate_suite_at_scope(
        collection,
        ScriptScope::Collection,
        collection.tests(),
        &mut errors,
    );
    for req in collection.requests() {
        validate_suite_at_scope(
            collection,
            ScriptScope::Request(req.id()),
            req.tests(),
            &mut errors,
        );
    }
    for folder in collection.folders() {
        validate_folder_suites(collection, folder, &mut errors);
    }

    let mut graph_cases = HashMap::new();
    collect_case_call_graph(collection, None, &mut graph_cases);
    detect_cycles(&graph_cases, &HashMap::new(), &mut errors);

    errors
}

fn validate_folder_suites(
    collection: &Collection,
    folder: &Folder,
    errors: &mut Vec<ScriptDiagnostic>,
) {
    validate_suite_at_scope(
        collection,
        ScriptScope::Folder(folder.id()),
        folder.tests(),
        errors,
    );
    for req in folder.requests() {
        validate_suite_at_scope(
            collection,
            ScriptScope::Request(req.id()),
            req.tests(),
            errors,
        );
    }
    for sub in folder.folders() {
        validate_folder_suites(collection, sub, errors);
    }
}

fn validate_suite_at_scope(
    collection: &Collection,
    scope: ScriptScope,
    suite: &TestSuite,
    errors: &mut Vec<ScriptDiagnostic>,
) {
    if suite.is_empty() {
        return;
    }
    let scope_idx = ScopeIndex::build(collection, scope, None);
    let reachable_req_ids: HashSet<RequestId> = scope_idx.requests.iter().map(|r| r.id).collect();
    let reachable_case_ids: HashSet<TestCaseId> = scope_idx.cases.iter().map(|c| c.id).collect();

    if !matches!(scope, ScriptScope::Request(_)) && !suite.inline_assertions.is_empty() {
        errors.push(ScriptDiagnostic {
            span: None,
            message: "inline_assertions are only valid on Requests".to_owned(),
        });
    }
    for rule in &suite.inline_assertions {
        if let Err(msg) = validate_assertion_rule(rule) {
            errors.push(ScriptDiagnostic {
                span: None,
                message: msg,
            });
        }
    }

    let mut seen_names = HashSet::new();
    for case in &suite.cases {
        if !seen_names.insert(case.name.as_str()) {
            errors.push(ScriptDiagnostic {
                span: None,
                message: format!("duplicate test case name '{}'", case.name),
            });
        }
        for step in &case.steps {
            match step {
                TestStep::When { target_case_id, .. } => {
                    if !reachable_case_ids.contains(target_case_id) {
                        errors.push(ScriptDiagnostic {
                            span: None,
                            message: format!(
                                "test case '{}' references target case '{target_case_id}' outside downward scope",
                                case.name
                            ),
                        });
                    }
                }
                TestStep::UseRequest { request_id, .. } => {
                    if !reachable_req_ids.contains(request_id) {
                        errors.push(ScriptDiagnostic {
                            span: None,
                            message: format!(
                                "test case '{}' references request '{request_id}' outside downward scope",
                                case.name
                            ),
                        });
                    }
                }
                TestStep::WithOverrides { .. } => {
                    if !matches!(scope, ScriptScope::Request(_)) {
                        errors.push(ScriptDiagnostic {
                            span: None,
                            message: format!(
                                "test case '{}' uses standalone 'with' outside Request scope",
                                case.name
                            ),
                        });
                    }
                }
                TestStep::Expect { assertions } => {
                    for rule in assertions {
                        if let Err(msg) = validate_assertion_rule(rule) {
                            errors.push(ScriptDiagnostic {
                                span: None,
                                message: msg,
                            });
                        }
                    }
                }
                TestStep::Extract {
                    format, entries, ..
                } => {
                    for rule in entries {
                        if let Err(msg) = validate_extract_rule(*format, rule) {
                            errors.push(ScriptDiagnostic {
                                span: None,
                                message: msg,
                            });
                        }
                    }
                }
            }
        }
        if let Some(ReturnExpr::Extract { format, entries }) = &case.return_value {
            for rule in entries {
                if let Err(msg) = validate_extract_rule(*format, rule) {
                    errors.push(ScriptDiagnostic {
                        span: None,
                        message: msg,
                    });
                }
            }
        }
    }

    for inv in &suite.entrypoints {
        if !reachable_case_ids.contains(&inv.target_case_id) {
            errors.push(ScriptDiagnostic {
                span: None,
                message: format!(
                    "top-level 'when' references test case '{}' outside downward scope",
                    inv.target_case_id
                ),
            });
        }
    }
}

fn existing_suite_for_scope(collection: &Collection, scope: ScriptScope) -> Option<&TestSuite> {
    match scope {
        ScriptScope::Collection => Some(collection.tests()),
        ScriptScope::Folder(fid) => collection.find_folder(fid).map(Folder::tests),
        ScriptScope::Request(rid) => collection.find_request(rid).map(|r| r.tests()),
    }
}

fn case_callees(case: &TestCase) -> Vec<TestCaseId> {
    case.steps
        .iter()
        .filter_map(|step| match step {
            TestStep::When { target_case_id, .. } => Some(*target_case_id),
            _ => None,
        })
        .collect()
}

fn collect_case_call_graph(
    collection: &Collection,
    skip_scope: Option<ScriptScope>,
    out: &mut HashMap<TestCaseId, (String, Vec<TestCaseId>)>,
) {
    if skip_scope != Some(ScriptScope::Collection) {
        for case in &collection.tests().cases {
            out.insert(case.id, (case.name.clone(), case_callees(case)));
        }
    }
    for req in collection.requests() {
        if skip_scope != Some(ScriptScope::Request(req.id())) {
            for case in &req.tests().cases {
                out.insert(case.id, (case.name.clone(), case_callees(case)));
            }
        }
    }
    for folder in collection.folders() {
        collect_folder_call_graph(folder, skip_scope, out);
    }
}

fn collect_folder_call_graph(
    folder: &Folder,
    skip_scope: Option<ScriptScope>,
    out: &mut HashMap<TestCaseId, (String, Vec<TestCaseId>)>,
) {
    if skip_scope != Some(ScriptScope::Folder(folder.id())) {
        for case in &folder.tests().cases {
            out.insert(case.id, (case.name.clone(), case_callees(case)));
        }
    }
    for req in folder.requests() {
        if skip_scope != Some(ScriptScope::Request(req.id())) {
            for case in &req.tests().cases {
                out.insert(case.id, (case.name.clone(), case_callees(case)));
            }
        }
    }
    for sub in folder.folders() {
        collect_folder_call_graph(sub, skip_scope, out);
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum VisitState {
    Visiting,
    Done,
}

fn detect_cycles(
    graph: &HashMap<TestCaseId, (String, Vec<TestCaseId>)>,
    case_spans: &HashMap<TestCaseId, ScriptSpan>,
    errors: &mut Vec<ScriptDiagnostic>,
) {
    let mut state: HashMap<TestCaseId, VisitState> = HashMap::new();
    let mut stack: Vec<TestCaseId> = Vec::new();
    let mut reported: HashSet<Vec<TestCaseId>> = HashSet::new();

    // Deterministic traversal order by TestCaseId so diagnostics are stable across runs.
    let mut ids: Vec<TestCaseId> = graph.keys().copied().collect();
    ids.sort();

    for id in ids {
        if !state.contains_key(&id) {
            dfs_cycle(
                id,
                graph,
                case_spans,
                &mut state,
                &mut stack,
                &mut reported,
                errors,
            );
        }
    }
}

fn dfs_cycle(
    node: TestCaseId,
    graph: &HashMap<TestCaseId, (String, Vec<TestCaseId>)>,
    case_spans: &HashMap<TestCaseId, ScriptSpan>,
    state: &mut HashMap<TestCaseId, VisitState>,
    stack: &mut Vec<TestCaseId>,
    reported: &mut HashSet<Vec<TestCaseId>>,
    errors: &mut Vec<ScriptDiagnostic>,
) {
    state.insert(node, VisitState::Visiting);
    stack.push(node);

    if let Some((_, callees)) = graph.get(&node) {
        for &callee in callees {
            match state.get(&callee) {
                Some(VisitState::Visiting) => {
                    if let Some(pos) = stack.iter().position(|&id| id == callee) {
                        let cycle_ids: Vec<TestCaseId> = stack[pos..].to_vec();
                        let mut canonical = cycle_ids.clone();
                        canonical.sort();
                        if reported.insert(canonical) {
                            let mut names: Vec<String> = cycle_ids
                                .iter()
                                .map(|id| {
                                    graph
                                        .get(id)
                                        .map(|(n, _)| n.clone())
                                        .unwrap_or_else(|| id.to_string())
                                })
                                .collect();
                            if let Some(first) = names.first().cloned() {
                                names.push(first);
                            }
                            let span = cycle_ids.iter().find_map(|id| case_spans.get(id).copied());
                            errors.push(ScriptDiagnostic {
                                span,
                                message: format!(
                                    "cyclic 'when' reference detected: {}",
                                    names.join(" -> ")
                                ),
                            });
                        }
                    }
                }
                Some(VisitState::Done) => {}
                None => {
                    if graph.contains_key(&callee) {
                        dfs_cycle(callee, graph, case_spans, state, stack, reported, errors);
                    }
                }
            }
        }
    }

    stack.pop();
    state.insert(node, VisitState::Done);
}
