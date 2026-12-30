//! Multi-step declarative test executor (`define` / `when` / `use` / `with` / `extract` / `return`)
//! and bottom-up suite runner (`Request -> Subfolder -> Parent Folder -> Collection`).

use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::time::Instant;

use hopper_core::{
    AssertionResult, Collection, EnvironmentSelection, ExecutionContext, ExecutionOutcome, Folder,
    HttpExecutor, HttpResponse, RequestId, ResolvedEnvironment, ResolvedValue, ReturnExpr,
    RuntimeOverrides, SecretText, SecretVault, TestCase, TestCaseId, TestCaseRunResult,
    TestContext, TestExpr, TestInvocation, TestRunReport, TestStep, TestVarBinding,
    evaluate_assertions_with_ctx_param, evaluate_extractions, execute_resolved_plan,
    execute_resolved_plan_with_assertions, expand_template, resolve_request_plan_with_overrides,
};

use crate::ScriptScope;
use crate::scope::visit_collection_suites;

/// Hard defense-in-depth recursion depth limit for nested `when` invocations.
const MAX_WHEN_CALL_DEPTH: usize = 32;

/// Combined output of [`run_test_suite`], containing both per-request outcomes (for updating UI
/// response panes) and the aggregate secret-redacted [`TestRunReport`].
#[derive(Debug, Clone)]
pub struct SuiteRunOutput {
    pub per_request: Vec<(RequestId, ExecutionOutcome, Vec<AssertionResult>)>,
    pub report: TestRunReport,
}

#[derive(Debug, Clone)]
struct IndexedCase<'a> {
    owner_request_id: Option<RequestId>,
    case: &'a TestCase,
}

struct CaseExecutionOutcome {
    passed: bool,
    assertions: Vec<AssertionResult>,
    returned: Option<RuntimeOverrides>,
    error: Option<String>,
}

/// Executes all runnable tests at or below `scope` in **bottom-up** order:
/// 1. Deepest nested subfolders first (requests → folder `when` entrypoints).
/// 2. Parent folders and collection root requests (inline assertions → request `when` entrypoints).
/// 3. Scope-level top-level `when` entrypoints.
///
/// Dormant `define` cases that are not invoked by any top-level `when` entrypoint (or another
/// running case) are skipped. Secret values extracted or passed via `ctx` / `with` stay
/// `ResolvedValue::Secret(SecretText)` strictly in memory and zeroize on drop.
pub async fn run_test_suite<V, E>(
    collection: &Collection,
    scope: ScriptScope,
    selection: EnvironmentSelection,
    vault: &V,
    exec_ctx: &ExecutionContext,
    executor: &E,
) -> SuiteRunOutput
where
    V: SecretVault + Sync,
    E: HttpExecutor + Sync,
{
    let suite_start = Instant::now();
    let case_index = build_case_index(collection);
    let mut runner = SuiteRunner {
        collection,
        selection,
        vault,
        exec_ctx,
        executor,
        case_index,
        per_request: Vec::new(),
        results: Vec::new(),
    };

    match scope {
        ScriptScope::Request(req_id) => {
            runner.run_request_scope(req_id, None).await;
        }
        ScriptScope::Folder(folder_id) => {
            if let Some(folder) = collection.find_folder(folder_id) {
                runner.run_folder_bottom_up(folder).await;
            }
        }
        ScriptScope::Collection => {
            for folder in collection.folders() {
                runner.run_folder_bottom_up(folder).await;
            }
            for req in collection.requests() {
                let prefix = format!("Collection: {}", collection.name());
                runner.run_request_scope(req.id(), Some(&prefix)).await;
            }
            let scope_label = format!("Collection: {}", collection.name());
            runner
                .run_entrypoints(&collection.tests().entrypoints, &scope_label)
                .await;
        }
    }

    let total_ms = u64::try_from(suite_start.elapsed().as_millis()).unwrap_or(u64::MAX);
    SuiteRunOutput {
        per_request: runner.per_request,
        report: TestRunReport::from_results(runner.results, total_ms),
    }
}

struct SuiteRunner<'a, V, E> {
    collection: &'a Collection,
    selection: EnvironmentSelection,
    vault: &'a V,
    exec_ctx: &'a ExecutionContext,
    executor: &'a E,
    case_index: HashMap<TestCaseId, IndexedCase<'a>>,
    per_request: Vec<(RequestId, ExecutionOutcome, Vec<AssertionResult>)>,
    results: Vec<TestCaseRunResult>,
}

impl<'a, V, E> SuiteRunner<'a, V, E>
where
    V: SecretVault + Sync,
    E: HttpExecutor + Sync,
{
    fn run_folder_bottom_up<'b>(
        &'b mut self,
        folder: &'a Folder,
    ) -> Pin<Box<dyn Future<Output = ()> + Send + 'b>> {
        Box::pin(async move {
            // 1. Deepest subfolders first.
            for sub in folder.folders() {
                self.run_folder_bottom_up(sub).await;
            }
            // 2. Direct requests inside this folder.
            let prefix = format!("Folder: {}", folder.name());
            for req in folder.requests() {
                self.run_request_scope(req.id(), Some(&prefix)).await;
            }
            // 3. Folder-level top-level `when` entrypoints.
            self.run_entrypoints(&folder.tests().entrypoints, &prefix)
                .await;
        })
    }

    async fn run_request_scope(&mut self, request_id: RequestId, parent_prefix: Option<&str>) {
        let Some(req) = self.collection.find_request(request_id) else {
            return;
        };
        let req_label = match parent_prefix {
            Some(prefix) => format!("{prefix} / {}", req.name()),
            None => format!("Request: {}", req.name()),
        };

        // 1. Inline assertions (if configured on the request).
        if !req.tests().inline_assertions.is_empty() {
            let start = Instant::now();
            let assertions = &req.tests().inline_assertions;
            let plan_res = resolve_request_plan_with_overrides(
                self.collection,
                self.selection,
                request_id,
                None,
                self.vault,
                &self.exec_ctx.global_proxy,
            )
            .await;

            match plan_res {
                Ok(plan) => {
                    let (outcome, assertion_results) = execute_resolved_plan_with_assertions(
                        plan,
                        assertions,
                        self.exec_ctx,
                        self.executor,
                    )
                    .await;
                    let duration_ms =
                        u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
                    let (passed, error) = outcome_pass_and_error(&outcome, &assertion_results);
                    self.per_request
                        .push((request_id, outcome, assertion_results.clone()));
                    self.results.push(TestCaseRunResult {
                        case_id: None,
                        name: req.name().to_owned(),
                        scope_label: req_label.clone(),
                        passed,
                        duration_ms,
                        assertions: assertion_results,
                        error,
                    });
                }
                Err(err) => {
                    let duration_ms =
                        u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
                    let msg = err.to_string();
                    self.per_request.push((
                        request_id,
                        ExecutionOutcome::Error(msg.clone()),
                        Vec::new(),
                    ));
                    self.results.push(TestCaseRunResult {
                        case_id: None,
                        name: req.name().to_owned(),
                        scope_label: req_label.clone(),
                        passed: false,
                        duration_ms,
                        assertions: Vec::new(),
                        error: Some(msg),
                    });
                }
            }
        }

        // 2. Top-level `when` entrypoints on the request.
        self.run_entrypoints(&req.tests().entrypoints, &req_label)
            .await;
    }

    async fn run_entrypoints(&mut self, entrypoints: &'a [TestInvocation], scope_label: &str) {
        let mut scope_ctx = TestContext::new();
        for inv in entrypoints {
            let start = Instant::now();
            let mut call_stack = Vec::new();
            let case_name = self
                .case_index
                .get(&inv.target_case_id)
                .map(|c| c.case.name.clone())
                .unwrap_or_else(|| inv.target_case_id.to_string());
            let target_owner_req = self
                .case_index
                .get(&inv.target_case_id)
                .and_then(|c| c.owner_request_id);

            let base_env = if let Some(req_id) = target_owner_req {
                match self
                    .resolve_env_for_template_expansion(req_id, &inv.with, &RuntimeOverrides::new())
                    .await
                {
                    Ok(env) => env,
                    Err(err) => {
                        let duration_ms =
                            u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
                        self.results.push(TestCaseRunResult {
                            case_id: Some(inv.target_case_id),
                            name: case_name.clone(),
                            scope_label: format!("{scope_label} :: {case_name}"),
                            passed: false,
                            duration_ms,
                            assertions: Vec::new(),
                            error: Some(err),
                        });
                        continue;
                    }
                }
            } else {
                None
            };

            let initial_overrides =
                match eval_bindings_to_overrides(&inv.with, &scope_ctx, "ctx", base_env.as_ref()) {
                    Ok(ov) => ov,
                    Err(err) => {
                        let duration_ms =
                            u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
                        self.results.push(TestCaseRunResult {
                            case_id: Some(inv.target_case_id),
                            name: case_name.clone(),
                            scope_label: format!("{scope_label} :: {case_name}"),
                            passed: false,
                            duration_ms,
                            assertions: Vec::new(),
                            error: Some(err),
                        });
                        continue;
                    }
                };

            let outcome = self
                .execute_case(
                    inv.target_case_id,
                    &mut scope_ctx,
                    initial_overrides,
                    &mut call_stack,
                )
                .await;
            let duration_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);

            if outcome.passed
                && let Some(returned) = outcome.returned
            {
                if let Some(ns) = &inv.alias {
                    scope_ctx.merge_aliased(ns, &returned);
                } else {
                    scope_ctx.merge(&returned);
                }
            }

            self.results.push(TestCaseRunResult {
                case_id: Some(inv.target_case_id),
                name: case_name.clone(),
                scope_label: format!("{scope_label} :: {case_name}"),
                passed: outcome.passed,
                duration_ms,
                assertions: outcome.assertions,
                error: outcome.error,
            });
        }
    }

    fn execute_case<'b>(
        &'b mut self,
        case_id: TestCaseId,
        caller_ctx: &'b mut TestContext,
        call_overrides: RuntimeOverrides,
        call_stack: &'b mut Vec<TestCaseId>,
    ) -> Pin<Box<dyn Future<Output = CaseExecutionOutcome> + Send + 'b>> {
        Box::pin(async move {
            let Some(indexed) = self.case_index.get(&case_id).cloned() else {
                return CaseExecutionOutcome {
                    passed: false,
                    assertions: Vec::new(),
                    returned: None,
                    error: Some(format!("test case '{case_id}' not found in collection")),
                };
            };

            if call_stack.contains(&case_id) {
                return CaseExecutionOutcome {
                    passed: false,
                    assertions: Vec::new(),
                    returned: None,
                    error: Some(format!(
                        "cyclic 'when' invocation detected at '{}'",
                        indexed.case.name
                    )),
                };
            }
            if call_stack.len() >= MAX_WHEN_CALL_DEPTH {
                return CaseExecutionOutcome {
                    passed: false,
                    assertions: Vec::new(),
                    returned: None,
                    error: Some(format!(
                        "maximum nested 'when' depth ({MAX_WHEN_CALL_DEPTH}) exceeded at '{}'",
                        indexed.case.name
                    )),
                };
            }
            call_stack.push(case_id);

            let res = self
                .execute_case_body(&indexed, caller_ctx, call_overrides, call_stack)
                .await;

            call_stack.pop();
            res
        })
    }

    async fn execute_case_body(
        &mut self,
        indexed: &IndexedCase<'a>,
        caller_ctx: &TestContext,
        call_overrides: RuntimeOverrides,
        call_stack: &mut Vec<TestCaseId>,
    ) -> CaseExecutionOutcome {
        let case = indexed.case;
        let ctx_param = case.ctx_param.as_str();

        // Isolated local `ctx` seeded from caller's `ctx` plus any `when ... with { ... }` args.
        let mut local_ctx = caller_ctx.clone();
        local_ctx.merge(&call_overrides);

        let mut pending_self_overrides = call_overrides;
        let mut self_executed = false;
        let mut any_step_executed_http = false;
        let mut last_response: Option<(HttpResponse, ResolvedEnvironment)> = None;
        let mut all_assertions: Vec<AssertionResult> = Vec::new();

        for step in &case.steps {
            match step {
                TestStep::WithOverrides { entries } => {
                    let Some(self_req_id) = indexed.owner_request_id else {
                        return CaseExecutionOutcome {
                            passed: false,
                            assertions: all_assertions,
                            returned: None,
                            error: Some(format!(
                                "'with' step inside '{}' is only valid on a Request-level define",
                                case.name
                            )),
                        };
                    };
                    let base_env = match self
                        .resolve_env_for_template_expansion(
                            self_req_id,
                            entries,
                            &pending_self_overrides,
                        )
                        .await
                    {
                        Ok(env) => env,
                        Err(err) => {
                            return CaseExecutionOutcome {
                                passed: false,
                                assertions: all_assertions,
                                returned: None,
                                error: Some(err),
                            };
                        }
                    };
                    match eval_bindings_to_overrides(
                        entries,
                        &local_ctx,
                        ctx_param,
                        base_env.as_ref(),
                    ) {
                        Ok(step_overrides) => {
                            merge_runtime_overrides(&mut pending_self_overrides, &step_overrides);
                        }
                        Err(err) => {
                            return CaseExecutionOutcome {
                                passed: false,
                                assertions: all_assertions,
                                returned: None,
                                error: Some(err),
                            };
                        }
                    }
                }
                TestStep::UseRequest { request_id, with } => {
                    let base_env = match self
                        .resolve_env_for_template_expansion(
                            *request_id,
                            with,
                            &pending_self_overrides,
                        )
                        .await
                    {
                        Ok(env) => env,
                        Err(err) => {
                            return CaseExecutionOutcome {
                                passed: false,
                                assertions: all_assertions,
                                returned: None,
                                error: Some(err),
                            };
                        }
                    };
                    let step_overrides = match eval_bindings_to_overrides(
                        with,
                        &local_ctx,
                        ctx_param,
                        base_env.as_ref(),
                    ) {
                        Ok(ov) => ov,
                        Err(err) => {
                            return CaseExecutionOutcome {
                                passed: false,
                                assertions: all_assertions,
                                returned: None,
                                error: Some(err),
                            };
                        }
                    };
                    match self.send_request(*request_id, Some(&step_overrides)).await {
                        Ok((resp, env)) => {
                            any_step_executed_http = true;
                            last_response = Some((resp, env));
                        }
                        Err(err) => {
                            return CaseExecutionOutcome {
                                passed: false,
                                assertions: all_assertions,
                                returned: None,
                                error: Some(err),
                            };
                        }
                    }
                }
                TestStep::When {
                    target_case_id,
                    with,
                    alias,
                } => {
                    let target_owner_req = self
                        .case_index
                        .get(target_case_id)
                        .and_then(|c| c.owner_request_id);
                    let base_env = if let Some(req_id) = target_owner_req {
                        match self
                            .resolve_env_for_template_expansion(
                                req_id,
                                with,
                                &pending_self_overrides,
                            )
                            .await
                        {
                            Ok(env) => env,
                            Err(err) => {
                                return CaseExecutionOutcome {
                                    passed: false,
                                    assertions: all_assertions,
                                    returned: None,
                                    error: Some(err),
                                };
                            }
                        }
                    } else {
                        last_response.as_ref().map(|(_, env)| env.clone())
                    };
                    let sub_overrides = match eval_bindings_to_overrides(
                        with,
                        &local_ctx,
                        ctx_param,
                        base_env.as_ref(),
                    ) {
                        Ok(ov) => ov,
                        Err(err) => {
                            return CaseExecutionOutcome {
                                passed: false,
                                assertions: all_assertions,
                                returned: None,
                                error: Some(err),
                            };
                        }
                    };
                    let sub_outcome = self
                        .execute_case(*target_case_id, &mut local_ctx, sub_overrides, call_stack)
                        .await;
                    all_assertions.extend(sub_outcome.assertions);
                    any_step_executed_http = true;

                    if !sub_outcome.passed {
                        let callee_name = self
                            .case_index
                            .get(target_case_id)
                            .map(|c| c.case.name.as_str())
                            .unwrap_or("unknown");
                        let detail = sub_outcome.error.unwrap_or_else(|| {
                            format!("nested 'when {callee_name}' failed assertions")
                        });
                        return CaseExecutionOutcome {
                            passed: false,
                            assertions: all_assertions,
                            returned: None,
                            error: Some(detail),
                        };
                    }

                    if let Some(returned) = sub_outcome.returned {
                        if let Some(ns) = alias {
                            local_ctx.merge_aliased(ns, &returned);
                        } else {
                            local_ctx.merge(&returned);
                        }
                    }
                }
                TestStep::Expect { assertions } => {
                    // Request-level `define` implicitly sends its owning request before the first
                    // `expect` if no `use` has run yet.
                    if last_response.is_none()
                        && let Some(self_req_id) = indexed.owner_request_id
                        && !self_executed
                    {
                        match self
                            .send_request(self_req_id, Some(&pending_self_overrides))
                            .await
                        {
                            Ok((resp, env)) => {
                                self_executed = true;
                                any_step_executed_http = true;
                                last_response = Some((resp, env));
                            }
                            Err(err) => {
                                return CaseExecutionOutcome {
                                    passed: false,
                                    assertions: all_assertions,
                                    returned: None,
                                    error: Some(err),
                                };
                            }
                        }
                    }

                    let Some((ref resp, ref env)) = last_response else {
                        return CaseExecutionOutcome {
                            passed: false,
                            assertions: all_assertions,
                            returned: None,
                            error: Some(format!(
                                "'expect' in '{}' has no preceding HTTP response (add 'use <request>' first)",
                                case.name
                            )),
                        };
                    };

                    let step_results = evaluate_assertions_with_ctx_param(
                        assertions, resp, env, &local_ctx, ctx_param,
                    );
                    let step_failed = step_results.iter().any(|r| !r.passed);
                    all_assertions.extend(step_results);
                    if step_failed {
                        // Short-circuit immediately: skip remaining steps and `return`.
                        return CaseExecutionOutcome {
                            passed: false,
                            assertions: all_assertions,
                            returned: None,
                            error: None,
                        };
                    }
                }
                TestStep::Extract {
                    format,
                    entries,
                    alias,
                } => {
                    if last_response.is_none()
                        && let Some(self_req_id) = indexed.owner_request_id
                        && !self_executed
                    {
                        match self
                            .send_request(self_req_id, Some(&pending_self_overrides))
                            .await
                        {
                            Ok((resp, env)) => {
                                self_executed = true;
                                any_step_executed_http = true;
                                last_response = Some((resp, env));
                            }
                            Err(err) => {
                                return CaseExecutionOutcome {
                                    passed: false,
                                    assertions: all_assertions,
                                    returned: None,
                                    error: Some(err),
                                };
                            }
                        }
                    }

                    let Some((ref resp, _)) = last_response else {
                        return CaseExecutionOutcome {
                            passed: false,
                            assertions: all_assertions,
                            returned: None,
                            error: Some(format!(
                                "'extract' in '{}' has no preceding HTTP response (add 'use <request>' first)",
                                case.name
                            )),
                        };
                    };

                    match evaluate_extractions(*format, entries, resp) {
                        Ok(extracted) => {
                            if let Some(ns) = alias {
                                local_ctx.merge_aliased(ns, &extracted);
                            } else {
                                local_ctx.merge(&extracted);
                            }
                        }
                        Err(err) => {
                            return CaseExecutionOutcome {
                                passed: false,
                                assertions: all_assertions,
                                returned: None,
                                error: Some(err.to_string()),
                            };
                        }
                    }
                }
            }
        }

        // If a Request-level `define` had no `expect` or `extract` steps yet (e.g. only `with`
        // and/or `return extract(...)`), send the owning request once now.
        if last_response.is_none()
            && let Some(self_req_id) = indexed.owner_request_id
            && !self_executed
            && !any_step_executed_http
            && (!case.steps.is_empty()
                || matches!(case.return_value, Some(ReturnExpr::Extract { .. })))
        {
            match self
                .send_request(self_req_id, Some(&pending_self_overrides))
                .await
            {
                Ok((resp, env)) => {
                    last_response = Some((resp, env));
                }
                Err(err) => {
                    return CaseExecutionOutcome {
                        passed: false,
                        assertions: all_assertions,
                        returned: None,
                        error: Some(err),
                    };
                }
            }
        }

        let returned = match &case.return_value {
            None => None,
            Some(ReturnExpr::Extract { format, entries }) => {
                let Some((ref resp, _)) = last_response else {
                    return CaseExecutionOutcome {
                        passed: false,
                        assertions: all_assertions,
                        returned: None,
                        error: Some(format!(
                            "'return extract(...)' in '{}' has no preceding HTTP response",
                            case.name
                        )),
                    };
                };
                match evaluate_extractions(*format, entries, resp) {
                    Ok(extracted) => Some(extracted),
                    Err(err) => {
                        return CaseExecutionOutcome {
                            passed: false,
                            assertions: all_assertions,
                            returned: None,
                            error: Some(err.to_string()),
                        };
                    }
                }
            }
            Some(ReturnExpr::Object { entries }) => {
                let env_ref = last_response.as_ref().map(|(_, env)| env);
                match eval_bindings_to_overrides(entries, &local_ctx, ctx_param, env_ref) {
                    Ok(obj) => Some(obj),
                    Err(err) => {
                        return CaseExecutionOutcome {
                            passed: false,
                            assertions: all_assertions,
                            returned: None,
                            error: Some(err),
                        };
                    }
                }
            }
        };

        // Explicit drop guarantees decrypted environment buffers zeroize before returning.
        drop(last_response);

        CaseExecutionOutcome {
            passed: true,
            assertions: all_assertions,
            returned,
            error: None,
        }
    }

    /// Resolves the target request's environment ONLY when at least one binding contains a
    /// `{{...}}` template, avoiding unnecessary vault decryption when overrides are literals or
    /// `ctx` paths (preserving shadowed-secret skipping).
    async fn resolve_env_for_template_expansion(
        &self,
        request_id: RequestId,
        bindings: &[TestVarBinding],
        existing_overrides: &RuntimeOverrides,
    ) -> Result<Option<ResolvedEnvironment>, String> {
        let needs_template = bindings.iter().any(|b| match &b.value {
            TestExpr::String(s) => s.contains("{{"),
            _ => false,
        });
        if !needs_template {
            return Ok(None);
        }
        let overrides_opt = (!existing_overrides.is_empty()).then_some(existing_overrides);
        let plan = resolve_request_plan_with_overrides(
            self.collection,
            self.selection,
            request_id,
            overrides_opt,
            self.vault,
            &self.exec_ctx.global_proxy,
        )
        .await
        .map_err(|e| e.to_string())?;
        Ok(Some(plan.env))
    }

    async fn send_request(
        &mut self,
        request_id: RequestId,
        overrides: Option<&RuntimeOverrides>,
    ) -> Result<(HttpResponse, ResolvedEnvironment), String> {
        let non_empty_overrides = overrides.filter(|ov| !ov.is_empty());
        let plan = resolve_request_plan_with_overrides(
            self.collection,
            self.selection,
            request_id,
            non_empty_overrides,
            self.vault,
            &self.exec_ctx.global_proxy,
        )
        .await
        .map_err(|e| e.to_string())?;

        let env_snapshot = plan.env.clone();
        let outcome = execute_resolved_plan(plan, self.exec_ctx, self.executor).await;
        match outcome {
            ExecutionOutcome::Success { response, attempt } => {
                let resp_clone = (*response).clone();
                self.record_request_outcome(
                    request_id,
                    ExecutionOutcome::Success { response, attempt },
                    None,
                );
                Ok((resp_clone, env_snapshot))
            }
            ExecutionOutcome::ValidationFailed(issues) => {
                let msg = format!(
                    "Request validation failed ({} issue(s)): {}",
                    issues.len(),
                    issues
                        .iter()
                        .map(|i| format!("{i:?}"))
                        .collect::<Vec<_>>()
                        .join("; ")
                );
                self.record_request_outcome(
                    request_id,
                    ExecutionOutcome::ValidationFailed(issues),
                    None,
                );
                Err(msg)
            }
            ExecutionOutcome::HttpFailed { error, attempt } => {
                let msg = error.to_string();
                self.record_request_outcome(
                    request_id,
                    ExecutionOutcome::HttpFailed { error, attempt },
                    None,
                );
                Err(msg)
            }
            ExecutionOutcome::Error(msg) => {
                self.record_request_outcome(request_id, ExecutionOutcome::Error(msg.clone()), None);
                Err(msg)
            }
        }
    }

    /// Updates `self.per_request` for `request_id` without clobbering previously captured inline
    /// assertion results when `new_assertions` is `None`.
    fn record_request_outcome(
        &mut self,
        request_id: RequestId,
        outcome: ExecutionOutcome,
        new_assertions: Option<Vec<AssertionResult>>,
    ) {
        if let Some((_, existing_outcome, existing_assertions)) = self
            .per_request
            .iter_mut()
            .find(|(id, _, _)| *id == request_id)
        {
            *existing_outcome = outcome;
            if let Some(assertions) = new_assertions {
                *existing_assertions = assertions;
            }
        } else {
            self.per_request
                .push((request_id, outcome, new_assertions.unwrap_or_default()));
        }
    }
}

fn build_case_index(collection: &Collection) -> HashMap<TestCaseId, IndexedCase<'_>> {
    let mut index = HashMap::new();
    visit_collection_suites(collection, &mut |scope, suite| {
        let owner_request_id = match scope {
            ScriptScope::Request(rid) => Some(rid),
            ScriptScope::Collection | ScriptScope::Folder(_) => None,
        };
        for case in &suite.cases {
            index.insert(
                case.id,
                IndexedCase {
                    owner_request_id,
                    case,
                },
            );
        }
    });
    index
}

fn eval_bindings_to_overrides(
    bindings: &[TestVarBinding],
    ctx: &TestContext,
    ctx_param: &str,
    env: Option<&ResolvedEnvironment>,
) -> Result<RuntimeOverrides, String> {
    let mut out = RuntimeOverrides::new();
    for binding in bindings {
        let val = eval_expr_to_resolved_value(&binding.value, ctx, ctx_param, env)?;
        out.insert(binding.key.clone(), val);
    }
    Ok(out)
}

fn eval_expr_to_resolved_value(
    expr: &TestExpr,
    ctx: &TestContext,
    ctx_param: &str,
    env: Option<&ResolvedEnvironment>,
) -> Result<ResolvedValue, String> {
    match expr {
        TestExpr::CtxPath(segments) => ctx
            .resolve_path(segments, ctx_param)
            .cloned()
            .ok_or_else(|| format!("context path '{}' is not set", segments.join("."))),
        TestExpr::String(raw) => {
            if raw.contains("{{")
                && let Some(env) = env
            {
                let mut issues = Vec::new();
                let expanded = expand_template(raw, "with", env, &mut issues);
                if !issues.is_empty() {
                    return Err(format!(
                        "unresolved template in 'with' expression: {}",
                        issues
                            .iter()
                            .map(|i| format!("{i:?}"))
                            .collect::<Vec<_>>()
                            .join("; ")
                    ));
                }
                return Ok(if expanded.contains_secret {
                    ResolvedValue::Secret(Some(SecretText::new(expanded.value.clone())))
                } else {
                    ResolvedValue::Plain(Some(expanded.value.clone()))
                });
            }
            Ok(ResolvedValue::Plain(Some(raw.clone())))
        }
        TestExpr::Integer(i) => Ok(ResolvedValue::Plain(Some(i.to_string()))),
        TestExpr::Number(n) => Ok(ResolvedValue::Plain(Some(n.clone()))),
        TestExpr::Bool(b) => Ok(ResolvedValue::Plain(Some(b.to_string()))),
        TestExpr::Null => Ok(ResolvedValue::Plain(None)),
    }
}

fn merge_runtime_overrides(target: &mut RuntimeOverrides, src: &RuntimeOverrides) {
    for (k, v) in src.iter() {
        target.insert(k.to_owned(), v.clone());
    }
}

fn outcome_pass_and_error(
    outcome: &ExecutionOutcome,
    assertions: &[AssertionResult],
) -> (bool, Option<String>) {
    match outcome {
        ExecutionOutcome::Success { .. } => (assertions.iter().all(|a| a.passed), None),
        ExecutionOutcome::ValidationFailed(issues) => (
            false,
            Some(format!("Validation failed ({} issue(s))", issues.len())),
        ),
        ExecutionOutcome::HttpFailed { error, .. } => (false, Some(error.to_string())),
        ExecutionOutcome::Error(msg) => (false, Some(msg.clone())),
    }
}
