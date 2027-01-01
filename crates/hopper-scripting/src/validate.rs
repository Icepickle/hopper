//! Unified scope enforcement, pre-flight rule/expression validation, and static cycle detection
//! for both newly compiled DSL scripts and persisted [`Collection`] test suites.

use std::collections::{HashMap, HashSet};

use hopper_core::{
    AssertionRule, Collection, ExtractBlock, RequestId, ReturnExpr, StringMatcher, TestCase,
    TestCaseId, TestExpr, TestInvocation, TestStep, TestSuite, TestVarBinding, ValueMatcher,
    validate_assertion_rule, validate_extract_rule,
};

use crate::lexer::ScriptSpan;
use crate::parser::{
    ParsedInvocation, ParsedScript, ParsedStep, ParsedTestCase, is_reserved_identifier,
};
use crate::scope::{ScopeIndex, visit_collection_suites};
use crate::{ScriptDiagnostic, ScriptScope};

/// Resolves and validates a [`ParsedScript`] against `collection` at `scope`, preserving existing
/// [`TestCaseId`]s for cases with unchanged names so parent `when` references survive edits.
pub(crate) fn resolve_and_validate_script(
    collection: &Collection,
    scope: ScriptScope,
    parsed: ParsedScript,
) -> Result<TestSuite, Vec<ScriptDiagnostic>> {
    let mut errors = Vec::new();
    let is_request_scope = matches!(scope, ScriptScope::Request(_));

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

    // Validate top-level inline assertions (Request scope only).
    let mut inline_assertions = Vec::with_capacity(parsed.inline_assertions.len());
    for (rule, span) in parsed.inline_assertions {
        if !is_request_scope {
            errors.push(ScriptDiagnostic {
                span: Some(span),
                message: "top-level 'expect' is only allowed at Request scope (wrap assertions inside a 'define ... end' block at Folder or Collection scope)".to_owned(),
            });
            continue;
        }
        validate_assertion_with_exprs(&rule, None, Some(span), &mut errors);
        inline_assertions.push(rule);
    }

    // Validate top-level inline extractions (Request scope only).
    let mut inline_extractions = Vec::with_capacity(parsed.inline_extractions.len());
    for block in parsed.inline_extractions {
        if !is_request_scope {
            errors.push(ScriptDiagnostic {
                span: Some(block.span),
                message: "top-level 'extract' is only allowed at Request scope".to_owned(),
            });
            continue;
        }
        let mut valid_entries = Vec::with_capacity(block.entries.len());
        for (rule, span) in block.entries {
            if let Err(msg) = validate_extract_rule(block.format, &rule) {
                errors.push(ScriptDiagnostic {
                    span: Some(span),
                    message: msg,
                });
            } else {
                valid_entries.push(rule);
            }
        }
        inline_extractions.push(ExtractBlock {
            format: block.format,
            entries: valid_entries,
            alias: block.alias,
        });
    }

    // Resolve and validate `define` cases.
    let mut cases = Vec::with_capacity(parsed.cases.len());
    let mut case_spans: HashMap<TestCaseId, ScriptSpan> = HashMap::new();
    for (parsed_case, (case_id, _)) in parsed.cases.into_iter().zip(assigned_cases) {
        case_spans.insert(case_id, parsed_case.span);
        let resolved_case = resolve_case_def(
            parsed_case,
            case_id,
            is_request_scope,
            &scope_idx,
            &mut errors,
        );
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
        graph_cases.insert(case.id, (case.name.clone(), case_callees(case)));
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
    is_request_scope: bool,
    scope_idx: &ScopeIndex,
    errors: &mut Vec<ScriptDiagnostic>,
) -> TestCase {
    let ctx_param = parsed_case.ctx_param.clone();
    let mut steps = Vec::with_capacity(parsed_case.steps.len());

    for step in parsed_case.steps {
        match step {
            ParsedStep::When {
                target,
                with,
                alias,
                span,
            } => {
                validate_bindings(&with, Some(&ctx_param), Some(span), errors);
                match scope_idx.resolve_case(&target, Some(span)) {
                    Ok(target_case_id) => steps.push(TestStep::When {
                        target_case_id,
                        with,
                        alias,
                    }),
                    Err(err) => errors.push(err),
                }
            }
            ParsedStep::UseRequest { target, with, span } => {
                validate_bindings(&with, Some(&ctx_param), Some(span), errors);
                match scope_idx.resolve_request(&target, Some(span)) {
                    Ok(request_id) => steps.push(TestStep::UseRequest { request_id, with }),
                    Err(err) => errors.push(err),
                }
            }
            ParsedStep::WithOverrides { entries, span } => {
                if !is_request_scope {
                    errors.push(ScriptDiagnostic {
                        span: Some(span),
                        message: "standalone 'with { ... }' is only allowed inside Request-level 'define' blocks (use 'use <request> with { ... }' at Folder or Collection scope)".to_owned(),
                    });
                    continue;
                }
                validate_bindings(&entries, Some(&ctx_param), Some(span), errors);
                steps.push(TestStep::WithOverrides { entries });
            }
            ParsedStep::Expect { assertions, .. } => {
                let mut valid_rules = Vec::with_capacity(assertions.len());
                for (rule, span) in assertions {
                    validate_assertion_with_exprs(&rule, Some(&ctx_param), Some(span), errors);
                    valid_rules.push(rule);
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
        match &ret {
            ReturnExpr::Extract { format, entries } => {
                for rule in entries {
                    if let Err(msg) = validate_extract_rule(*format, rule) {
                        errors.push(ScriptDiagnostic {
                            span: Some(span),
                            message: msg,
                        });
                    }
                }
            }
            ReturnExpr::Object { entries } => {
                validate_bindings(entries, Some(&ctx_param), Some(span), errors);
            }
        }
        ret
    });

    TestCase {
        id: case_id,
        name: parsed_case.name,
        ctx_param,
        steps,
        return_value,
    }
}

fn resolve_invocation(
    inv: ParsedInvocation,
    scope_idx: &ScopeIndex,
    errors: &mut Vec<ScriptDiagnostic>,
) -> Option<TestInvocation> {
    validate_bindings(&inv.with, None, Some(inv.span), errors);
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

/// Validates every persisted [`TestSuite`] across `collection` (scope rules, assertions,
/// extractions, expression shapes, downward-only UUID references, duplicate case names, and
/// recursion cycles).
#[must_use]
pub fn validate_collection_tests(collection: &Collection) -> Vec<ScriptDiagnostic> {
    let mut errors = Vec::new();

    visit_collection_suites(collection, &mut |scope, suite| {
        validate_suite_at_scope(collection, scope, suite, &mut errors);
    });

    let mut graph_cases = HashMap::new();
    collect_case_call_graph(collection, None, &mut graph_cases);
    detect_cycles(&graph_cases, &HashMap::new(), &mut errors);

    errors
}

/// Validates only the persisted [`TestSuite`] owned directly at `scope` (plus any call cycles
/// originating from `scope`'s cases), ignoring unrelated pre-existing broken references in
/// sibling or ancestor scopes.
#[must_use]
pub fn validate_scope_tests(collection: &Collection, scope: ScriptScope) -> Vec<ScriptDiagnostic> {
    let mut errors = Vec::new();
    let Some(suite) = existing_suite_for_scope(collection, scope) else {
        return errors;
    };
    validate_suite_at_scope(collection, scope, suite, &mut errors);

    if !suite.cases.is_empty() {
        let mut graph_cases = HashMap::new();
        collect_case_call_graph(collection, None, &mut graph_cases);
        let mut state: HashMap<TestCaseId, VisitState> = HashMap::new();
        let mut stack: Vec<TestCaseId> = Vec::new();
        let mut reported: HashSet<Vec<TestCaseId>> = HashSet::new();
        let mut start_ids: Vec<TestCaseId> = suite.cases.iter().map(|c| c.id).collect();
        start_ids.sort();
        for id in start_ids {
            if !state.contains_key(&id) {
                dfs_cycle(
                    id,
                    &graph_cases,
                    &HashMap::new(),
                    &mut state,
                    &mut stack,
                    &mut reported,
                    &mut errors,
                );
            }
        }
    }

    errors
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
    let is_request_scope = matches!(scope, ScriptScope::Request(_));
    let scope_idx = ScopeIndex::build(collection, scope, None);
    let reachable_req_ids: HashSet<RequestId> =
        scope_idx.requests.entries.iter().map(|r| r.id).collect();
    let reachable_case_ids: HashSet<TestCaseId> =
        scope_idx.cases.entries.iter().map(|c| c.id).collect();

    validate_inline_suite_blocks(suite, is_request_scope, errors);

    let mut seen_names = HashSet::new();
    for case in &suite.cases {
        validate_identifier(&case.name, "test case name", None, errors);
        validate_identifier(&case.ctx_param, "context parameter name", None, errors);
        if !seen_names.insert(case.name.as_str()) {
            errors.push(ScriptDiagnostic {
                span: None,
                message: format!("duplicate test case name '{}'", case.name),
            });
        }
        validate_test_case(
            case,
            is_request_scope,
            &reachable_req_ids,
            &reachable_case_ids,
            errors,
        );
    }

    validate_suite_entrypoints(&suite.entrypoints, &reachable_case_ids, errors);
}

fn validate_inline_suite_blocks(
    suite: &TestSuite,
    is_request_scope: bool,
    errors: &mut Vec<ScriptDiagnostic>,
) {
    if !is_request_scope && !suite.inline_assertions.is_empty() {
        errors.push(ScriptDiagnostic {
            span: None,
            message: "inline_assertions are only valid on Requests".to_owned(),
        });
    }
    for rule in &suite.inline_assertions {
        validate_assertion_with_exprs(rule, None, None, errors);
    }

    if !is_request_scope && !suite.inline_extractions.is_empty() {
        errors.push(ScriptDiagnostic {
            span: None,
            message: "inline_extractions are only valid on Requests".to_owned(),
        });
    }
    for block in &suite.inline_extractions {
        if let Some(alias) = &block.alias {
            validate_identifier(alias, "extract alias", None, errors);
        }
        validate_extract_entries(block.format, &block.entries, errors);
    }
}

fn validate_test_case(
    case: &TestCase,
    is_request_scope: bool,
    reachable_req_ids: &HashSet<RequestId>,
    reachable_case_ids: &HashSet<TestCaseId>,
    errors: &mut Vec<ScriptDiagnostic>,
) {
    for step in &case.steps {
        validate_test_step(
            case,
            step,
            is_request_scope,
            reachable_req_ids,
            reachable_case_ids,
            errors,
        );
    }
    if let Some(ret) = &case.return_value {
        match ret {
            ReturnExpr::Extract { format, entries } => {
                validate_extract_entries(*format, entries, errors);
            }
            ReturnExpr::Object { entries } => {
                validate_bindings(entries, Some(&case.ctx_param), None, errors);
            }
        }
    }
}

fn validate_test_step(
    case: &TestCase,
    step: &TestStep,
    is_request_scope: bool,
    reachable_req_ids: &HashSet<RequestId>,
    reachable_case_ids: &HashSet<TestCaseId>,
    errors: &mut Vec<ScriptDiagnostic>,
) {
    match step {
        TestStep::When {
            target_case_id,
            with,
            alias,
        } => {
            if let Some(a) = alias {
                validate_identifier(a, "when alias", None, errors);
            }
            validate_bindings(with, Some(&case.ctx_param), None, errors);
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
        TestStep::UseRequest { request_id, with } => {
            validate_bindings(with, Some(&case.ctx_param), None, errors);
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
        TestStep::WithOverrides { entries } => {
            validate_bindings(entries, Some(&case.ctx_param), None, errors);
            if !is_request_scope {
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
                validate_assertion_with_exprs(rule, Some(&case.ctx_param), None, errors);
            }
        }
        TestStep::Extract {
            format,
            entries,
            alias,
        } => {
            if let Some(a) = alias {
                validate_identifier(a, "extract alias", None, errors);
            }
            validate_extract_entries(*format, entries, errors);
        }
    }
}

fn validate_extract_entries(
    format: hopper_core::ExtractFormat,
    entries: &[hopper_core::ExtractRule],
    errors: &mut Vec<ScriptDiagnostic>,
) {
    for rule in entries {
        if let Err(msg) = validate_extract_rule(format, rule) {
            errors.push(ScriptDiagnostic {
                span: None,
                message: msg,
            });
        }
    }
}

fn validate_suite_entrypoints(
    entrypoints: &[hopper_core::TestInvocation],
    reachable_case_ids: &HashSet<TestCaseId>,
    errors: &mut Vec<ScriptDiagnostic>,
) {
    for inv in entrypoints {
        if let Some(a) = &inv.alias {
            validate_identifier(a, "when alias", None, errors);
        }
        validate_bindings(&inv.with, None, None, errors);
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

fn validate_identifier(
    name: &str,
    label: &str,
    span: Option<ScriptSpan>,
    errors: &mut Vec<ScriptDiagnostic>,
) {
    if name.trim().is_empty() {
        errors.push(ScriptDiagnostic {
            span,
            message: format!("{label} cannot be blank"),
        });
    } else if !is_valid_dsl_ident(name) {
        errors.push(ScriptDiagnostic {
            span,
            message: format!(
                "'{name}' is not a valid {label} (must start with a letter or '_' and contain only letters, digits, '_', or '-')"
            ),
        });
    } else if is_reserved_identifier(name) {
        errors.push(ScriptDiagnostic {
            span,
            message: format!("'{name}' is a reserved keyword and cannot be used as {label}"),
        });
    }
}

fn is_valid_dsl_ident(name: &str) -> bool {
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || first == '_') {
        return false;
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}

fn validate_bindings(
    bindings: &[TestVarBinding],
    ctx_param: Option<&str>,
    span: Option<ScriptSpan>,
    errors: &mut Vec<ScriptDiagnostic>,
) {
    for binding in bindings {
        if binding.key.trim().is_empty() {
            errors.push(ScriptDiagnostic {
                span,
                message: "binding key cannot be blank".to_owned(),
            });
        }
        validate_expr(&binding.value, ctx_param, span, errors);
    }
}

fn validate_assertion_with_exprs(
    rule: &AssertionRule,
    ctx_param: Option<&str>,
    span: Option<ScriptSpan>,
    errors: &mut Vec<ScriptDiagnostic>,
) {
    if let Err(msg) = validate_assertion_rule(rule) {
        errors.push(ScriptDiagnostic { span, message: msg });
    }
    match rule {
        AssertionRule::ContentType { matcher } => match matcher {
            StringMatcher::Equals(e)
            | StringMatcher::Contains(e)
            | StringMatcher::StartsWith(e)
            | StringMatcher::EndsWith(e) => validate_expr(e, ctx_param, span, errors),
            StringMatcher::Matches(_) => {}
        },
        AssertionRule::Header { matcher, .. }
        | AssertionRule::JsonPath { matcher, .. }
        | AssertionRule::XmlPath { matcher, .. } => match matcher {
            ValueMatcher::Equals(e)
            | ValueMatcher::NotEquals(e)
            | ValueMatcher::LessThan(e)
            | ValueMatcher::LessOrEqual(e)
            | ValueMatcher::GreaterThan(e)
            | ValueMatcher::GreaterOrEqual(e)
            | ValueMatcher::Contains(e)
            | ValueMatcher::StartsWith(e)
            | ValueMatcher::EndsWith(e) => validate_expr(e, ctx_param, span, errors),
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

fn validate_expr(
    expr: &TestExpr,
    ctx_param: Option<&str>,
    span: Option<ScriptSpan>,
    errors: &mut Vec<ScriptDiagnostic>,
) {
    match expr {
        TestExpr::Number(raw) => {
            if !raw.trim().parse::<f64>().is_ok_and(|f| f.is_finite()) {
                errors.push(ScriptDiagnostic {
                    span,
                    message: format!("invalid numeric literal '{raw}'"),
                });
            }
        }
        TestExpr::CtxPath(segments) => {
            let expected_root = ctx_param.unwrap_or("ctx");
            if segments.len() < 2 || segments.len() > 3 {
                errors.push(ScriptDiagnostic {
                    span,
                    message: format!(
                        "invalid context path '{}' (expected '{expected_root}.<key>' or '{expected_root}.<alias>.<key>')",
                        segments.join(".")
                    ),
                });
            } else if segments[0] != expected_root {
                errors.push(ScriptDiagnostic {
                    span,
                    message: format!(
                        "context path '{}' must start with '{expected_root}.'",
                        segments.join(".")
                    ),
                });
            }
        }
        TestExpr::String(_) | TestExpr::Integer(_) | TestExpr::Bool(_) | TestExpr::Null => {}
    }
}

fn existing_suite_for_scope(collection: &Collection, scope: ScriptScope) -> Option<&TestSuite> {
    collection.suite_for_scope(scope.into())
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
    visit_collection_suites(collection, &mut |scope, suite| {
        if skip_scope != Some(scope) {
            for case in &suite.cases {
                out.insert(case.id, (case.name.clone(), case_callees(case)));
            }
        }
    });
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
