//! Multi-step declarative test executor (`define` / `when` / `use` / `with` / `extract` / `return`)
//! and bottom-up suite runner (`Request -> Subfolder -> Parent Folder -> Collection`).

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::pin::Pin;
use std::time::Instant;

use hopper_core::{
    AssertionResult, BrokenRefKind, Collection, EnvironmentError, EnvironmentSelection,
    ExecutionContext, ExecutionOutcome, Folder, HttpExecutor, HttpResponse, RequestId,
    ResolvedEnvironment, ResolvedValue, ReturnExpr, RuntimeOverrides, SecretText, SecretVault,
    ServiceError, TestCase, TestCaseId, TestCaseRunResult, TestCaseStatus, TestContext, TestExpr,
    TestInvocation, TestRunReport, TestStep, TestVarBinding, TreeScope, VaultError,
    auth_has_encrypted_secret, collect_assertion_rule_template_references,
    collect_request_execution_template_references, collect_template_references,
    evaluate_assertions_with_ctx_param, evaluate_extractions, execute_resolved_plan,
    expand_template, find_broken_and_transitive_case_ids, find_broken_test_references,
    proxy_has_encrypted_secret, resolve_environment_for_collection_selective,
    resolve_environment_for_folder_selective, resolve_environment_for_request_selective,
    resolve_request_plan_with_overrides, resolve_request_plan_with_overrides_and_keys,
    scope_requires_encrypted_secrets,
};

use crate::ScriptScope;
use crate::scope::visit_collection_suites;

/// Hard defense-in-depth recursion depth limit for nested `when` invocations.
const MAX_WHEN_CALL_DEPTH: usize = 32;

/// Actionable diagnostic message emitted when a test case requires a locked vault secret.
const LOCKED_VAULT_INCONCLUSIVE_MESSAGE: &str = "vault is locked; unlock the workspace vault (or provide HOPPER_MASTER_KEY / --master-key-stdin / --master-key-file / --ask-master-key in CLI) to run secret-dependent tests";

/// Combined output of [`run_test_suite`], containing both per-request outcomes (for updating UI
/// response panes) and the aggregate secret-redacted [`TestRunReport`].
#[derive(Debug, Clone)]
pub struct SuiteRunOutput {
    pub per_request: Vec<(RequestId, ExecutionOutcome, Vec<AssertionResult>)>,
    pub report: TestRunReport,
}

#[derive(Debug, Clone)]
struct IndexedCase<'a> {
    owner_scope: ScriptScope,
    owner_request_id: Option<RequestId>,
    case: &'a TestCase,
}

enum StepError {
    Failed(String),
    Inconclusive(String),
}

impl StepError {
    fn into_status_and_message(self) -> (TestCaseStatus, String) {
        match self {
            Self::Failed(msg) => (TestCaseStatus::Failed, msg),
            Self::Inconclusive(msg) => (TestCaseStatus::Inconclusive, msg),
        }
    }
}

struct CaseExecutionOutcome {
    status: TestCaseStatus,
    assertions: Vec<AssertionResult>,
    returned: Option<RuntimeOverrides>,
    error: Option<String>,
}

impl CaseExecutionOutcome {
    fn from_step_error(err: StepError, assertions: Vec<AssertionResult>) -> Self {
        let (status, msg) = err.into_status_and_message();
        Self {
            status,
            assertions,
            returned: None,
            error: Some(msg),
        }
    }

    fn failed(assertions: Vec<AssertionResult>, error: Option<String>) -> Self {
        Self {
            status: TestCaseStatus::Failed,
            assertions,
            returned: None,
            error,
        }
    }
}

/// Executes all runnable tests at or below `scope` in **bottom-up** order:
/// 1. Deepest nested subfolders first (requests → folder `when` entrypoints).
/// 2. Parent folders and collection root requests (inline assertions/extractions → request `when`
///    entrypoints).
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
    let broken_cases = find_broken_and_transitive_case_ids(collection);
    let cyclic_cases = find_cyclic_case_ids(&case_index);
    let broken_entrypoints: HashMap<(TreeScope, TestCaseId), String> =
        find_broken_test_references(collection)
            .into_iter()
            .filter(|br| br.kind == BrokenRefKind::TopLevelWhen)
            .map(|br| {
                (
                    (br.owner_scope, TestCaseId::from_uuid(br.target_id)),
                    br.reason,
                )
            })
            .collect();
    let vault_locked = !vault.is_unlocked().await;
    let mut runner = SuiteRunner {
        collection,
        selection,
        vault,
        vault_locked,
        exec_ctx,
        executor,
        case_index,
        broken_cases,
        cyclic_cases,
        broken_entrypoints,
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
                .run_entrypoints(
                    ScriptScope::Collection,
                    &collection.tests().entrypoints,
                    &scope_label,
                    TestContext::new(),
                )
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
    vault_locked: bool,
    exec_ctx: &'a ExecutionContext,
    executor: &'a E,
    case_index: HashMap<TestCaseId, IndexedCase<'a>>,
    broken_cases: HashMap<TestCaseId, String>,
    cyclic_cases: HashMap<TestCaseId, String>,
    broken_entrypoints: HashMap<(TreeScope, TestCaseId), String>,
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
            self.run_entrypoints(
                ScriptScope::Folder(folder.id()),
                &folder.tests().entrypoints,
                &prefix,
                TestContext::new(),
            )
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

        let mut scope_ctx = TestContext::new();
        let has_inline =
            !req.tests().inline_assertions.is_empty() || !req.tests().inline_extractions.is_empty();

        // 1. Inline assertions & extractions (if configured on the request).
        if has_inline {
            let start = Instant::now();
            let assertions = &req.tests().inline_assertions;
            let extractions = &req.tests().inline_extractions;
            if self.vault_locked
                && request_requires_locked_secret(
                    self.collection,
                    self.selection,
                    request_id,
                    &HashSet::new(),
                    &HashSet::new(),
                )
            {
                self.results.push(TestCaseRunResult::with_status(
                    None,
                    req.name(),
                    req_label.clone(),
                    TestCaseStatus::Inconclusive,
                    0,
                    Vec::new(),
                    Some(LOCKED_VAULT_INCONCLUSIVE_MESSAGE.to_owned()),
                ));
            } else {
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
                        let env_snapshot = plan.env.clone();
                        let outcome =
                            execute_resolved_plan(plan, self.exec_ctx, self.executor).await;
                        let duration_ms =
                            u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);

                        let mut assertion_results = Vec::new();
                        let mut extract_error = None;
                        if let ExecutionOutcome::Success { ref response, .. } = outcome {
                            for block in extractions {
                                match evaluate_extractions(block.format, &block.entries, response) {
                                    Ok(extracted) => {
                                        if let Some(ns) = &block.alias {
                                            scope_ctx.merge_aliased(ns, &extracted);
                                        } else {
                                            scope_ctx.merge(&extracted);
                                        }
                                    }
                                    Err(err) => {
                                        extract_error = Some(err.to_string());
                                        break;
                                    }
                                }
                            }
                            if !assertions.is_empty() {
                                assertion_results = evaluate_assertions_with_ctx_param(
                                    assertions,
                                    response,
                                    &env_snapshot,
                                    &scope_ctx,
                                    "ctx",
                                );
                            }
                        }
                        drop(env_snapshot);

                        let (base_passed, base_error) =
                            outcome_pass_and_error(&outcome, &assertion_results);
                        let passed = base_passed && extract_error.is_none();
                        let error = base_error.or(extract_error);

                        self.record_request_outcome(request_id, outcome, assertion_results.clone());
                        self.results.push(TestCaseRunResult::with_status(
                            None,
                            req.name(),
                            req_label.clone(),
                            if passed {
                                TestCaseStatus::Passed
                            } else {
                                TestCaseStatus::Failed
                            },
                            duration_ms,
                            assertion_results,
                            error,
                        ));
                    }
                    Err(err) => {
                        let duration_ms =
                            u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
                        let (status, msg) = if is_service_vault_locked(&err) {
                            (
                                TestCaseStatus::Inconclusive,
                                LOCKED_VAULT_INCONCLUSIVE_MESSAGE.to_owned(),
                            )
                        } else {
                            (TestCaseStatus::Failed, err.to_string())
                        };
                        if status == TestCaseStatus::Failed {
                            self.record_request_outcome(
                                request_id,
                                ExecutionOutcome::Error(msg.clone()),
                                Vec::new(),
                            );
                        }
                        self.results.push(TestCaseRunResult::with_status(
                            None,
                            req.name(),
                            req_label.clone(),
                            status,
                            duration_ms,
                            Vec::new(),
                            Some(msg),
                        ));
                    }
                }
            }
        }

        // 2. Top-level `when` entrypoints on the request (seeded with any inline extractions).
        self.run_entrypoints(
            ScriptScope::Request(request_id),
            &req.tests().entrypoints,
            &req_label,
            scope_ctx,
        )
        .await;
    }

    async fn run_entrypoints(
        &mut self,
        caller_scope: ScriptScope,
        entrypoints: &'a [TestInvocation],
        scope_label: &str,
        mut scope_ctx: TestContext,
    ) {
        let caller_tree_scope = script_to_tree_scope(caller_scope);
        for inv in entrypoints {
            let start = Instant::now();
            let mut call_stack = Vec::new();
            let case_name = self
                .case_index
                .get(&inv.target_case_id)
                .map(|c| c.case.name.clone())
                .unwrap_or_else(|| inv.target_case_id.to_string());

            // Pre-execution reachability check: if this entrypoint or any transitive callee has a
            // broken `use`/`when` reference or call cycle, report `Inconclusive` immediately with
            // zero HTTP requests sent (ADR-0007 §3).
            if let Some(reason) = self
                .broken_entrypoints
                .get(&(caller_tree_scope, inv.target_case_id))
                .or_else(|| self.broken_cases.get(&inv.target_case_id))
                .or_else(|| self.cyclic_cases.get(&inv.target_case_id))
            {
                self.results.push(TestCaseRunResult::with_status(
                    Some(inv.target_case_id),
                    case_name.clone(),
                    format!("{scope_label} :: {case_name}"),
                    TestCaseStatus::Inconclusive,
                    0,
                    Vec::new(),
                    Some(reason.clone()),
                ));
                continue;
            }

            // Pre-execution locked-vault reachability check: if the vault is locked and any
            // reachable request or binding in this entrypoint requires an unshadowed encrypted
            // secret, report `Inconclusive` immediately with zero HTTP requests sent (ADR-0008 §4).
            if self.vault_locked
                && invocation_requires_locked_secret(
                    self.collection,
                    self.selection,
                    &self.case_index,
                    caller_scope,
                    inv,
                )
            {
                self.results.push(TestCaseRunResult::with_status(
                    Some(inv.target_case_id),
                    case_name.clone(),
                    format!("{scope_label} :: {case_name}"),
                    TestCaseStatus::Inconclusive,
                    0,
                    Vec::new(),
                    Some(LOCKED_VAULT_INCONCLUSIVE_MESSAGE.to_owned()),
                ));
                continue;
            }

            let base_env = match self
                .resolve_env_for_template_expansion(
                    caller_scope,
                    &inv.with,
                    &RuntimeOverrides::new(),
                    &scope_ctx,
                    "ctx",
                )
                .await
            {
                Ok(env) => env,
                Err(err) => {
                    let duration_ms =
                        u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
                    let (status, msg) = err.into_status_and_message();
                    self.results.push(TestCaseRunResult::with_status(
                        Some(inv.target_case_id),
                        case_name.clone(),
                        format!("{scope_label} :: {case_name}"),
                        status,
                        duration_ms,
                        Vec::new(),
                        Some(msg),
                    ));
                    continue;
                }
            };

            let initial_overrides =
                match eval_bindings_to_overrides(&inv.with, &scope_ctx, "ctx", base_env.as_ref()) {
                    Ok(ov) => ov,
                    Err(err) => {
                        let duration_ms =
                            u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
                        self.results.push(TestCaseRunResult::with_status(
                            Some(inv.target_case_id),
                            case_name.clone(),
                            format!("{scope_label} :: {case_name}"),
                            TestCaseStatus::Failed,
                            duration_ms,
                            Vec::new(),
                            Some(err),
                        ));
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

            if outcome.status == TestCaseStatus::Passed
                && let Some(returned) = outcome.returned
            {
                if let Some(ns) = &inv.alias {
                    scope_ctx.merge_aliased(ns, &returned);
                } else {
                    scope_ctx.merge(&returned);
                }
            }

            self.results.push(TestCaseRunResult::with_status(
                Some(inv.target_case_id),
                case_name.clone(),
                format!("{scope_label} :: {case_name}"),
                outcome.status,
                duration_ms,
                outcome.assertions,
                outcome.error,
            ));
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
                return CaseExecutionOutcome::failed(
                    Vec::new(),
                    Some(format!("test case '{case_id}' not found in collection")),
                );
            };

            if call_stack.contains(&case_id) {
                return CaseExecutionOutcome::failed(
                    Vec::new(),
                    Some(format!(
                        "cyclic 'when' invocation detected at '{}'",
                        indexed.case.name
                    )),
                );
            }
            if call_stack.len() >= MAX_WHEN_CALL_DEPTH {
                return CaseExecutionOutcome::failed(
                    Vec::new(),
                    Some(format!(
                        "maximum nested 'when' depth ({MAX_WHEN_CALL_DEPTH}) exceeded at '{}'",
                        indexed.case.name
                    )),
                );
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

        // `inherited_overrides` flows into `use <request>` steps unless shadowed by that step's
        // own `with`; `pending_self_overrides` accumulates `with` steps for Request-level defines.
        let inherited_overrides = call_overrides.clone();
        let mut pending_self_overrides = call_overrides;
        let mut self_executed = false;
        let mut used_request_step = false;
        let mut last_response: Option<(HttpResponse, ResolvedEnvironment)> = None;
        let mut all_assertions: Vec<AssertionResult> = Vec::new();

        for (step_idx, step) in case.steps.iter().enumerate() {
            match step {
                TestStep::WithOverrides { entries } => {
                    let Some(self_req_id) = indexed.owner_request_id else {
                        return CaseExecutionOutcome::failed(
                            all_assertions,
                            Some(format!(
                                "'with' step inside '{}' is only valid on a Request-level define",
                                case.name
                            )),
                        );
                    };
                    // If a previous self-send already ran, a subsequent `with` starts a fresh
                    // request cycle so following `expect`/`extract` won't read a stale response.
                    if self_executed {
                        self_executed = false;
                        last_response = None;
                    }
                    let base_env = match self
                        .resolve_env_for_template_expansion(
                            ScriptScope::Request(self_req_id),
                            entries,
                            &pending_self_overrides,
                            &local_ctx,
                            ctx_param,
                        )
                        .await
                    {
                        Ok(env) => env,
                        Err(err) => {
                            return CaseExecutionOutcome::from_step_error(err, all_assertions);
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
                            return CaseExecutionOutcome::failed(all_assertions, Some(err));
                        }
                    }
                }
                TestStep::UseRequest { request_id, with } => {
                    let base_env = match self
                        .resolve_env_for_template_expansion(
                            ScriptScope::Request(*request_id),
                            with,
                            &inherited_overrides,
                            &local_ctx,
                            ctx_param,
                        )
                        .await
                    {
                        Ok(env) => env,
                        Err(err) => {
                            return CaseExecutionOutcome::from_step_error(err, all_assertions);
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
                            return CaseExecutionOutcome::failed(all_assertions, Some(err));
                        }
                    };
                    let mut effective_overrides = inherited_overrides.clone();
                    merge_runtime_overrides(&mut effective_overrides, &step_overrides);
                    let segment_keys = collect_segment_evaluation_keys(
                        &case.steps,
                        step_idx + 1,
                        case.return_value.as_ref(),
                    );
                    match self
                        .send_request(*request_id, Some(&effective_overrides), Some(&segment_keys))
                        .await
                    {
                        Ok((resp, env)) => {
                            used_request_step = true;
                            last_response = Some((resp, env));
                        }
                        Err(err) => {
                            return CaseExecutionOutcome::from_step_error(err, all_assertions);
                        }
                    }
                }
                TestStep::When {
                    target_case_id,
                    with,
                    alias,
                } => {
                    let base_env = match self
                        .resolve_env_for_template_expansion(
                            indexed.owner_scope,
                            with,
                            &inherited_overrides,
                            &local_ctx,
                            ctx_param,
                        )
                        .await
                    {
                        Ok(env) => env,
                        Err(err) => {
                            return CaseExecutionOutcome::from_step_error(err, all_assertions);
                        }
                    };
                    let sub_overrides = match eval_bindings_to_overrides(
                        with,
                        &local_ctx,
                        ctx_param,
                        base_env.as_ref(),
                    ) {
                        Ok(ov) => ov,
                        Err(err) => {
                            return CaseExecutionOutcome::failed(all_assertions, Some(err));
                        }
                    };
                    let mut effective_sub_overrides = inherited_overrides.clone();
                    merge_runtime_overrides(&mut effective_sub_overrides, &sub_overrides);
                    let sub_outcome = self
                        .execute_case(
                            *target_case_id,
                            &mut local_ctx,
                            effective_sub_overrides,
                            call_stack,
                        )
                        .await;
                    all_assertions.extend(sub_outcome.assertions);

                    if sub_outcome.status != TestCaseStatus::Passed {
                        let callee_name = self
                            .case_index
                            .get(target_case_id)
                            .map(|c| c.case.name.as_str())
                            .unwrap_or("unknown");
                        let detail = sub_outcome.error.unwrap_or_else(|| {
                            format!("nested 'when {callee_name}' failed assertions")
                        });
                        return CaseExecutionOutcome {
                            status: sub_outcome.status,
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
                    // Request-level `define` implicitly sends its owning request before `expect`
                    // if no response is active yet.
                    if last_response.is_none()
                        && let Some(self_req_id) = indexed.owner_request_id
                        && !self_executed
                    {
                        let segment_keys = collect_segment_evaluation_keys(
                            &case.steps,
                            step_idx,
                            case.return_value.as_ref(),
                        );
                        match self
                            .send_request(
                                self_req_id,
                                Some(&pending_self_overrides),
                                Some(&segment_keys),
                            )
                            .await
                        {
                            Ok((resp, env)) => {
                                self_executed = true;
                                last_response = Some((resp, env));
                            }
                            Err(err) => {
                                return CaseExecutionOutcome::from_step_error(err, all_assertions);
                            }
                        }
                    }

                    let Some((ref resp, ref env)) = last_response else {
                        return CaseExecutionOutcome::failed(
                            all_assertions,
                            Some(format!(
                                "'expect' in '{}' has no preceding HTTP response (add 'use <request>' first)",
                                case.name
                            )),
                        );
                    };

                    let step_results = evaluate_assertions_with_ctx_param(
                        assertions, resp, env, &local_ctx, ctx_param,
                    );
                    let step_failed = step_results.iter().any(|r| !r.passed);
                    all_assertions.extend(step_results);
                    if step_failed {
                        // Short-circuit immediately: skip remaining steps and `return`.
                        return CaseExecutionOutcome::failed(all_assertions, None);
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
                        let segment_keys = collect_segment_evaluation_keys(
                            &case.steps,
                            step_idx,
                            case.return_value.as_ref(),
                        );
                        match self
                            .send_request(
                                self_req_id,
                                Some(&pending_self_overrides),
                                Some(&segment_keys),
                            )
                            .await
                        {
                            Ok((resp, env)) => {
                                self_executed = true;
                                last_response = Some((resp, env));
                            }
                            Err(err) => {
                                return CaseExecutionOutcome::from_step_error(err, all_assertions);
                            }
                        }
                    }

                    let Some((ref resp, _)) = last_response else {
                        return CaseExecutionOutcome::failed(
                            all_assertions,
                            Some(format!(
                                "'extract' in '{}' has no preceding HTTP response (add 'use <request>' first)",
                                case.name
                            )),
                        );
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
                            return CaseExecutionOutcome::failed(
                                all_assertions,
                                Some(err.to_string()),
                            );
                        }
                    }
                }
            }
        }

        // If a Request-level `define` still needs its owning request sent (e.g., `when prep` +
        // `with { ... }` + `return extract(...)`, or a pure `with { ... }` case), send it now.
        let needs_self_send = last_response.is_none()
            && indexed.owner_request_id.is_some()
            && !self_executed
            && !used_request_step
            && (matches!(case.return_value, Some(ReturnExpr::Extract { .. }))
                || case
                    .steps
                    .iter()
                    .any(|s| matches!(s, TestStep::WithOverrides { .. })));

        if needs_self_send && let Some(self_req_id) = indexed.owner_request_id {
            let segment_keys = collect_segment_evaluation_keys(
                &case.steps,
                case.steps.len(),
                case.return_value.as_ref(),
            );
            match self
                .send_request(
                    self_req_id,
                    Some(&pending_self_overrides),
                    Some(&segment_keys),
                )
                .await
            {
                Ok((resp, env)) => {
                    last_response = Some((resp, env));
                }
                Err(err) => {
                    return CaseExecutionOutcome::from_step_error(err, all_assertions);
                }
            }
        }

        let returned = match &case.return_value {
            None => None,
            Some(ReturnExpr::Extract { format, entries }) => {
                let Some((ref resp, _)) = last_response else {
                    return CaseExecutionOutcome::failed(
                        all_assertions,
                        Some(format!(
                            "'return extract(...)' in '{}' has no preceding HTTP response",
                            case.name
                        )),
                    );
                };
                match evaluate_extractions(*format, entries, resp) {
                    Ok(extracted) => Some(extracted),
                    Err(err) => {
                        return CaseExecutionOutcome::failed(all_assertions, Some(err.to_string()));
                    }
                }
            }
            Some(ReturnExpr::Object { entries }) => {
                let env_owned = if let Some((_, ref env)) = last_response {
                    Some(env.clone())
                } else {
                    match self
                        .resolve_env_for_template_expansion(
                            indexed.owner_scope,
                            entries,
                            &inherited_overrides,
                            &local_ctx,
                            ctx_param,
                        )
                        .await
                    {
                        Ok(env) => env,
                        Err(err) => {
                            return CaseExecutionOutcome::from_step_error(err, all_assertions);
                        }
                    }
                };
                match eval_bindings_to_overrides(entries, &local_ctx, ctx_param, env_owned.as_ref())
                {
                    Ok(obj) => Some(obj),
                    Err(err) => {
                        return CaseExecutionOutcome::failed(all_assertions, Some(err));
                    }
                }
            }
        };

        // Explicit drop guarantees decrypted environment buffers zeroize before returning.
        drop(last_response);

        CaseExecutionOutcome {
            status: TestCaseStatus::Passed,
            assertions: all_assertions,
            returned,
            error: None,
        }
    }

    /// Resolves ONLY the cascading environment for `scope` selectively (never auth or proxy, and
    /// never decrypting unreferenced secrets) when at least one binding contains a `{{...}}`
    /// template. Non-templated keys in `bindings` are evaluated and inserted into the shadow
    /// override layer first so persisted vault secrets overridden in the same `with` block are
    /// never decrypted unnecessarily while same-block `{{key}}` references resolve to the newly
    /// overridden value.
    async fn resolve_env_for_template_expansion(
        &self,
        scope: ScriptScope,
        bindings: &[TestVarBinding],
        existing_overrides: &RuntimeOverrides,
        ctx: &TestContext,
        ctx_param: &str,
    ) -> Result<Option<ResolvedEnvironment>, StepError> {
        let mut raw_refs = Vec::new();
        for binding in bindings {
            if let TestExpr::String(s) = &binding.value {
                collect_template_references(s, &mut raw_refs);
            }
        }
        if raw_refs.is_empty() {
            return Ok(None);
        }
        let referenced_keys: HashSet<String> = raw_refs.into_iter().map(|(k, _)| k).collect();

        let mut shadow = existing_overrides.clone();
        for binding in bindings {
            let is_templated = matches!(&binding.value, TestExpr::String(s) if s.contains("{{"));
            if !is_templated {
                let val = eval_expr_to_resolved_value(&binding.value, ctx, ctx_param, None)
                    .map_err(StepError::Failed)?;
                shadow.insert(binding.key.clone(), val);
            }
        }
        let overrides_opt = (!shadow.is_empty()).then_some(&shadow);

        let env = match scope {
            ScriptScope::Collection => {
                resolve_environment_for_collection_selective(
                    self.collection,
                    self.selection,
                    overrides_opt,
                    &referenced_keys,
                    self.vault,
                )
                .await
            }
            ScriptScope::Folder(folder_id) => {
                resolve_environment_for_folder_selective(
                    self.collection,
                    self.selection,
                    folder_id,
                    overrides_opt,
                    &referenced_keys,
                    self.vault,
                )
                .await
            }
            ScriptScope::Request(request_id) => {
                resolve_environment_for_request_selective(
                    self.collection,
                    self.selection,
                    request_id,
                    overrides_opt,
                    &referenced_keys,
                    self.vault,
                )
                .await
            }
        }
        .map_err(|err| match err {
            EnvironmentError::Vault(VaultError::Locked) => {
                StepError::Inconclusive(LOCKED_VAULT_INCONCLUSIVE_MESSAGE.to_owned())
            }
            other => StepError::Failed(other.to_string()),
        })?;

        Ok(Some(env))
    }

    async fn send_request(
        &mut self,
        request_id: RequestId,
        overrides: Option<&RuntimeOverrides>,
        extra_referenced_keys: Option<&HashSet<String>>,
    ) -> Result<(HttpResponse, ResolvedEnvironment), StepError> {
        let non_empty_overrides = overrides.filter(|ov| !ov.is_empty());
        let plan = resolve_request_plan_with_overrides_and_keys(
            self.collection,
            self.selection,
            request_id,
            non_empty_overrides,
            extra_referenced_keys,
            self.vault,
            &self.exec_ctx.global_proxy,
        )
        .await
        .map_err(|err| {
            if is_service_vault_locked(&err) {
                StepError::Inconclusive(LOCKED_VAULT_INCONCLUSIVE_MESSAGE.to_owned())
            } else {
                StepError::Failed(err.to_string())
            }
        })?;

        let env_snapshot = plan.env.clone();
        let outcome = execute_resolved_plan(plan, self.exec_ctx, self.executor).await;
        match outcome {
            ExecutionOutcome::Success { response, attempt } => {
                let resp_clone = (*response).clone();
                self.record_request_outcome(
                    request_id,
                    ExecutionOutcome::Success { response, attempt },
                    Vec::new(),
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
                    Vec::new(),
                );
                Err(StepError::Failed(msg))
            }
            ExecutionOutcome::HttpFailed { error, attempt } => {
                let msg = error.to_string();
                self.record_request_outcome(
                    request_id,
                    ExecutionOutcome::HttpFailed { error, attempt },
                    Vec::new(),
                );
                Err(StepError::Failed(msg))
            }
            ExecutionOutcome::Error(msg) => {
                self.record_request_outcome(
                    request_id,
                    ExecutionOutcome::Error(msg.clone()),
                    Vec::new(),
                );
                Err(StepError::Failed(msg))
            }
        }
    }

    /// Updates `self.per_request` for `request_id`, replacing both outcome and assertions together
    /// so the UI Response pane never displays stale assertions paired with a newer HTTP response.
    fn record_request_outcome(
        &mut self,
        request_id: RequestId,
        outcome: ExecutionOutcome,
        assertions: Vec<AssertionResult>,
    ) {
        if let Some((_, existing_outcome, existing_assertions)) = self
            .per_request
            .iter_mut()
            .find(|(id, _, _)| *id == request_id)
        {
            *existing_outcome = outcome;
            *existing_assertions = assertions;
        } else {
            self.per_request.push((request_id, outcome, assertions));
        }
    }
}

fn is_service_vault_locked(err: &ServiceError) -> bool {
    matches!(
        err,
        ServiceError::Vault(VaultError::Locked)
            | ServiceError::Environment(EnvironmentError::Vault(VaultError::Locked))
    )
}

/// Collects template keys referenced by `expect` steps (and a trailing `return { ... }` object)
/// that evaluate against the HTTP response produced at or just before `start_idx`, stopping at the
/// next step that replaces the active HTTP response (`UseRequest` or `WithOverrides`).
fn collect_segment_evaluation_keys(
    steps: &[TestStep],
    start_idx: usize,
    return_value: Option<&ReturnExpr>,
) -> HashSet<String> {
    let mut raw_refs = Vec::new();
    let mut reached_end = true;
    for step in steps.iter().skip(start_idx) {
        match step {
            TestStep::UseRequest { .. } | TestStep::WithOverrides { .. } => {
                reached_end = false;
                break;
            }
            TestStep::Expect { assertions } => {
                for rule in assertions {
                    collect_assertion_rule_template_references(rule, &mut raw_refs);
                }
            }
            TestStep::Extract { .. } | TestStep::When { .. } => {}
        }
    }
    if reached_end && let Some(ReturnExpr::Object { entries }) = return_value {
        for binding in entries {
            if let TestExpr::String(s) = &binding.value {
                collect_template_references(s, &mut raw_refs);
            }
        }
    }
    raw_refs.into_iter().map(|(k, _)| k).collect()
}

fn bindings_require_locked_secret(
    collection: &Collection,
    selection: EnvironmentSelection,
    scope: ScriptScope,
    bindings: &[TestVarBinding],
    existing_shadowed: &HashSet<String>,
) -> bool {
    let mut raw_refs = Vec::new();
    let mut shadow = existing_shadowed.clone();
    for binding in bindings {
        match &binding.value {
            TestExpr::String(s) if s.contains("{{") => {
                collect_template_references(s, &mut raw_refs);
            }
            _ => {
                shadow.insert(binding.key.clone());
            }
        }
    }
    if raw_refs.is_empty() {
        return false;
    }
    let referenced_keys: HashSet<String> = raw_refs.into_iter().map(|(k, _)| k).collect();
    scope_requires_encrypted_secrets(
        collection,
        selection,
        script_to_tree_scope(scope),
        &shadow,
        &referenced_keys,
    )
    .unwrap_or(false)
}

fn request_requires_locked_secret(
    collection: &Collection,
    selection: EnvironmentSelection,
    request_id: RequestId,
    shadowed_keys: &HashSet<String>,
    extra_referenced_keys: &HashSet<String>,
) -> bool {
    let Some(request) = collection.find_request(request_id) else {
        return false;
    };
    if proxy_has_encrypted_secret(collection.proxy()) {
        return true;
    }
    let Some(effective_auth) = collection.resolve_auth_for_request(request_id) else {
        return false;
    };
    if auth_has_encrypted_secret(&effective_auth) {
        return true;
    }
    let Some(options_chain) = collection.request_options_chain(request_id) else {
        return false;
    };

    let mut raw_refs = Vec::new();
    collect_request_execution_template_references(
        request,
        Some(&effective_auth),
        &options_chain,
        Some(collection.proxy()),
        &[],
        &mut raw_refs,
    );
    let mut referenced_keys: HashSet<String> = raw_refs.into_iter().map(|(k, _)| k).collect();
    referenced_keys.extend(extra_referenced_keys.iter().cloned());

    scope_requires_encrypted_secrets(
        collection,
        selection,
        TreeScope::Request(request_id),
        shadowed_keys,
        &referenced_keys,
    )
    .unwrap_or(false)
}

fn invocation_requires_locked_secret(
    collection: &Collection,
    selection: EnvironmentSelection,
    case_index: &HashMap<TestCaseId, IndexedCase<'_>>,
    caller_scope: ScriptScope,
    inv: &TestInvocation,
) -> bool {
    let empty_shadow = HashSet::new();
    if bindings_require_locked_secret(
        collection,
        selection,
        caller_scope,
        &inv.with,
        &empty_shadow,
    ) {
        return true;
    }
    let call_shadowed: HashSet<String> = inv.with.iter().map(|b| b.key.clone()).collect();
    case_requires_locked_secret(
        collection,
        selection,
        case_index,
        inv.target_case_id,
        &call_shadowed,
        0,
    )
}

fn case_requires_locked_secret(
    collection: &Collection,
    selection: EnvironmentSelection,
    case_index: &HashMap<TestCaseId, IndexedCase<'_>>,
    case_id: TestCaseId,
    inherited_shadowed: &HashSet<String>,
    depth: usize,
) -> bool {
    if depth >= MAX_WHEN_CALL_DEPTH {
        return false;
    }
    let Some(indexed) = case_index.get(&case_id) else {
        return false;
    };
    let case = indexed.case;

    let mut pending_self_shadowed = inherited_shadowed.clone();
    let mut self_executed = false;
    let mut used_request_step = false;
    let mut has_response = false;

    for (step_idx, step) in case.steps.iter().enumerate() {
        match step {
            TestStep::WithOverrides { entries } => {
                if self_executed {
                    self_executed = false;
                    has_response = false;
                }
                if let Some(self_req_id) = indexed.owner_request_id
                    && bindings_require_locked_secret(
                        collection,
                        selection,
                        ScriptScope::Request(self_req_id),
                        entries,
                        &pending_self_shadowed,
                    )
                {
                    return true;
                }
                for entry in entries {
                    pending_self_shadowed.insert(entry.key.clone());
                }
            }
            TestStep::UseRequest { request_id, with } => {
                if bindings_require_locked_secret(
                    collection,
                    selection,
                    ScriptScope::Request(*request_id),
                    with,
                    inherited_shadowed,
                ) {
                    return true;
                }
                let mut effective_shadowed = inherited_shadowed.clone();
                for binding in with {
                    effective_shadowed.insert(binding.key.clone());
                }
                let segment_keys = collect_segment_evaluation_keys(
                    &case.steps,
                    step_idx + 1,
                    case.return_value.as_ref(),
                );
                if request_requires_locked_secret(
                    collection,
                    selection,
                    *request_id,
                    &effective_shadowed,
                    &segment_keys,
                ) {
                    return true;
                }
                used_request_step = true;
                has_response = true;
            }
            TestStep::When {
                target_case_id,
                with,
                ..
            } => {
                if bindings_require_locked_secret(
                    collection,
                    selection,
                    indexed.owner_scope,
                    with,
                    inherited_shadowed,
                ) {
                    return true;
                }
                let mut sub_shadowed = inherited_shadowed.clone();
                for binding in with {
                    sub_shadowed.insert(binding.key.clone());
                }
                if case_requires_locked_secret(
                    collection,
                    selection,
                    case_index,
                    *target_case_id,
                    &sub_shadowed,
                    depth + 1,
                ) {
                    return true;
                }
            }
            TestStep::Expect { .. } | TestStep::Extract { .. } => {
                if !has_response
                    && !self_executed
                    && let Some(self_req_id) = indexed.owner_request_id
                {
                    let segment_keys = collect_segment_evaluation_keys(
                        &case.steps,
                        step_idx,
                        case.return_value.as_ref(),
                    );
                    if request_requires_locked_secret(
                        collection,
                        selection,
                        self_req_id,
                        &pending_self_shadowed,
                        &segment_keys,
                    ) {
                        return true;
                    }
                    self_executed = true;
                    has_response = true;
                }
            }
        }
    }

    let needs_self_send = !has_response
        && !self_executed
        && !used_request_step
        && (matches!(case.return_value, Some(ReturnExpr::Extract { .. }))
            || case
                .steps
                .iter()
                .any(|s| matches!(s, TestStep::WithOverrides { .. })));

    if needs_self_send && let Some(self_req_id) = indexed.owner_request_id {
        let segment_keys = collect_segment_evaluation_keys(
            &case.steps,
            case.steps.len(),
            case.return_value.as_ref(),
        );
        if request_requires_locked_secret(
            collection,
            selection,
            self_req_id,
            &pending_self_shadowed,
            &segment_keys,
        ) {
            return true;
        }
    }

    if !has_response
        && let Some(ReturnExpr::Object { entries }) = &case.return_value
        && bindings_require_locked_secret(
            collection,
            selection,
            indexed.owner_scope,
            entries,
            inherited_shadowed,
        )
    {
        return true;
    }

    false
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
                    owner_scope: scope,
                    owner_request_id,
                    case,
                },
            );
        }
    });
    index
}

const fn script_to_tree_scope(scope: ScriptScope) -> TreeScope {
    match scope {
        ScriptScope::Collection => TreeScope::Collection,
        ScriptScope::Folder(fid) => TreeScope::Folder(fid),
        ScriptScope::Request(rid) => TreeScope::Request(rid),
    }
}

/// Detects every [`TestCaseId`] whose transitive `when` call graph can reach a recursion cycle,
/// enabling zero-side-effect `Inconclusive` reporting before sending any HTTP request.
fn find_cyclic_case_ids(
    case_index: &HashMap<TestCaseId, IndexedCase<'_>>,
) -> HashMap<TestCaseId, String> {
    let mut cyclic = HashMap::new();
    for &start_id in case_index.keys() {
        let mut stack = Vec::new();
        let mut visited = HashSet::new();
        if let Some(cycle_msg) =
            detect_reachable_cycle(start_id, case_index, &mut stack, &mut visited)
        {
            cyclic.insert(start_id, cycle_msg);
        }
    }
    cyclic
}

fn detect_reachable_cycle(
    current: TestCaseId,
    case_index: &HashMap<TestCaseId, IndexedCase<'_>>,
    stack: &mut Vec<TestCaseId>,
    visited: &mut HashSet<TestCaseId>,
) -> Option<String> {
    if let Some(pos) = stack.iter().position(|id| *id == current) {
        let chain: Vec<String> = stack[pos..]
            .iter()
            .chain(std::iter::once(&current))
            .map(|id| {
                case_index
                    .get(id)
                    .map(|c| c.case.name.clone())
                    .unwrap_or_else(|| id.to_string())
            })
            .collect();
        return Some(format!(
            "cyclic 'when' invocation detected: {}",
            chain.join(" -> ")
        ));
    }
    if !visited.insert(current) {
        return None;
    }
    let indexed = case_index.get(&current)?;
    stack.push(current);
    for step in &indexed.case.steps {
        if let TestStep::When { target_case_id, .. } = step
            && let Some(msg) = detect_reachable_cycle(*target_case_id, case_index, stack, visited)
        {
            stack.pop();
            return Some(msg);
        }
    }
    stack.pop();
    None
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

#[cfg(test)]
mod tests {
    use hopper_core::{
        ApiRequest, Collection, EnvironmentEntry, EnvironmentSelection, ExecutionContext, Folder,
        HttpMethod, HttpResponse, InMemorySecretVault, KeyValueEntry, MockHttpExecutor,
        ResponseTimings, SecretVault,
    };

    use crate::{ScriptScope, compile_script, run_test_suite};

    fn json_resp(status: u16, body: &[u8]) -> HttpResponse {
        HttpResponse {
            status,
            protocol: Some("HTTP/1.1".to_owned()),
            headers: vec![("content-type".to_owned(), "application/json".to_owned())],
            body: body.to_vec(),
            remote_addr: None,
            tls_info: None,
            redirect_chain: Vec::new(),
            timings: ResponseTimings::default(),
            decoded_content_encoding: None,
            wire_body_len: None,
        }
    }

    #[tokio::test]
    async fn runner_handles_templates_locked_shadowing_inherited_with_re_send_inline_extract_and_fresh_outcomes()
     {
        // Arrange: locked vault holding a persisted secret `api_key`, plus plain base vars.
        let vault = InMemorySecretVault::new();
        vault.initialize("runner-test-key").await.expect("init");
        let enc_key = vault.encrypt("real-secret-key").await.expect("enc");
        vault.lock().await;

        let mut collection = Collection::new("Runner Edge Cases").expect("col");
        collection.upsert_base_environment_entry(
            EnvironmentEntry::secret("api_key", Some(enc_key)).expect("key"),
        );
        collection.upsert_base_environment_entry(
            EnvironmentEntry::plain("email", Some("base@example.com".to_owned())).expect("key"),
        );
        collection.upsert_base_environment_entry(
            EnvironmentEntry::plain("env_tag", Some("qa".to_owned())).expect("key"),
        );

        let mut req = ApiRequest::new(
            "Target",
            HttpMethod::Get,
            "https://api.test/{{env_tag}}/{{step}}?email={{?email}}",
        )
        .expect("req");
        req.add_header(KeyValueEntry::new("X-Api-Key", "{{api_key}}"));
        let req_id = req.id();

        let mut folder = Folder::new("Edge").expect("folder");
        let folder_id = folder.id();
        folder.add_request(req);
        collection.add_folder(folder);

        // Request-level script:
        // - `inline_extractions` + `inline_assertions` referencing `ctx.extracted`
        // - `prep` returning an object with `{{env_tag}}` (no prior HTTP call)
        // - `multi_send` calling `when prep`, then `with` + `expect`, then second `with` + `expect`
        let req_dsl = r#"
            define prep(ctx)
                return { tag_out: '{{env_tag}}' }
            end

            define multi_send(ctx)
                when prep as p
                with { step: 'first', tag: ctx.p.tag_out, api_key: 'mock-1' }
                expect { code: 200 }
                with { step: 'second', api_key: 'mock-2' }
                expect { code: 201 }
                return extract(json) { final_id: '$.id' }
            end
        "#;
        let req_suite =
            compile_script(&collection, ScriptScope::Request(req_id), req_dsl).expect("req dsl");
        collection
            .find_request_mut(req_id)
            .unwrap()
            .set_tests(req_suite);

        // Folder-level script:
        // - Top-level `when` expands `qa-{{email}}` and `{{env_tag}}` while shadowing locked `api_key`
        // - `folder_flow` delegates to `use 'Target'` WITHOUT repeating `email`/`api_key` (tests inherited overrides)
        // - Also invokes `multi_send` and a negative `403` `use 'Target'`
        let folder_dsl = r#"
            define folder_flow(ctx)
                use 'Target' with { step: 'inherited' }
                expect { code: 200 }
                when multi_send
                expect { code: 200 }
            end

            when folder_flow with { email: 'qa-{{email}}', api_key: 'mock-folder-key', tag: '{{env_tag}}' }
        "#;
        let folder_suite = compile_script(&collection, ScriptScope::Folder(folder_id), folder_dsl)
            .expect("folder dsl");
        collection
            .find_folder_mut(folder_id)
            .unwrap()
            .set_tests(folder_suite);

        let mock = MockHttpExecutor::new();
        // 1. `use 'Target' with { step: 'inherited' }`
        mock.push_response(Ok(json_resp(200, br#"{"id":"0"}"#)));
        // 2. `multi_send` first `with { step: 'first' }`
        mock.push_response(Ok(json_resp(200, br#"{"id":"1"}"#)));
        // 3. `multi_send` second `with { step: 'second' }`
        mock.push_response(Ok(json_resp(201, br#"{"id":"2"}"#)));

        let exec_ctx = ExecutionContext::new();

        // Act 1: Run Folder suite while vault is LOCKED!
        let folder_out = run_test_suite(
            &collection,
            ScriptScope::Folder(folder_id),
            EnvironmentSelection::BaseOnly,
            &vault,
            &exec_ctx,
            &mock,
        )
        .await;

        let recorded = mock.recorded_requests();

        // Assert 1: All 3 HTTP calls succeeded with expanded templates, inherited overrides, and
        // second `with` re-sending cleanly while vault stayed locked.
        assert!(
            folder_out.report.all_passed(),
            "report failed: {:?}",
            folder_out.report
        );
        assert_eq!(recorded.len(), 3);
        assert_eq!(
            recorded[0].url(),
            "https://api.test/qa/inherited?email=qa-base@example.com"
        );
        assert_eq!(
            recorded[0]
                .headers()
                .iter()
                .find(|h| h.name() == "X-Api-Key")
                .map(|h| h.value()),
            Some("mock-folder-key")
        );
        assert_eq!(
            recorded[1].url(),
            "https://api.test/qa/first?email=qa-base@example.com"
        );
        assert_eq!(
            recorded[2].url(),
            "https://api.test/qa/second?email=qa-base@example.com"
        );

        // Act 2: Test Request inline_extractions + per_request stale-assertion clearing.
        let mut col2 = Collection::new("Inline Extract & Fresh Outcome").expect("col2");
        let r2 = ApiRequest::new("Echo", HttpMethod::Get, "https://api.test/echo").expect("r2");
        let r2_id = r2.id();
        let mut f2 = Folder::new("F").expect("f2");
        let f2_id = f2.id();
        f2.add_request(r2);
        col2.add_folder(f2);

        let r2_dsl = r#"
            extract(json) {
                extracted_id: '$.id'
            }
            expect {
                code: 200,
                json: { '$.id': ctx.extracted_id }
            }
        "#;
        let r2_suite = compile_script(&col2, ScriptScope::Request(r2_id), r2_dsl).expect("r2 dsl");
        col2.find_request_mut(r2_id).unwrap().set_tests(r2_suite);

        let f2_dsl = r#"
            define negative_check(ctx)
                use 'Echo'
                expect { code: 403 }
            end
            when negative_check
        "#;
        let f2_suite = compile_script(&col2, ScriptScope::Folder(f2_id), f2_dsl).expect("f2 dsl");
        col2.find_folder_mut(f2_id).unwrap().set_tests(f2_suite);

        let mock2 = MockHttpExecutor::new();
        // Inline run returns 200 OK
        mock2.push_response(Ok(json_resp(200, br#"{"id":"abc"}"#)));
        // Folder negative_check returns 403 Forbidden
        mock2.push_response(Ok(json_resp(403, br#"{"error":"denied"}"#)));

        let out2 = run_test_suite(
            &col2,
            ScriptScope::Folder(f2_id),
            EnvironmentSelection::BaseOnly,
            &vault,
            &exec_ctx,
            &mock2,
        )
        .await;

        // Assert 2: Inline extraction fed inline assertion (`ctx.extracted_id`), AND the later
        // 403 response cleared the earlier 200 inline assertions in `per_request`.
        assert!(out2.report.all_passed(), "out2 failed: {:?}", out2.report);
        assert_eq!(out2.report.total_cases, 2);
        let (_, last_outcome, last_assertions) = out2
            .per_request
            .iter()
            .find(|(id, _, _)| *id == r2_id)
            .expect("Echo recorded");
        assert!(matches!(
            last_outcome,
            hopper_core::ExecutionOutcome::Success { response, .. } if response.status == 403
        ));
        assert!(
            last_assertions.is_empty(),
            "stale 200 inline assertions must be cleared when outcome is replaced by 403"
        );
    }

    #[tokio::test]
    async fn runner_same_block_with_template_uses_sibling_non_templated_override() {
        // Arrange: collection has persisted locked secret `api_key` and plain `host = prod.local`.
        let vault = InMemorySecretVault::new();
        vault.initialize("runner-test-key").await.expect("init");
        let enc_secret = vault.encrypt("real-secret").await.expect("encrypt");
        vault.lock().await;

        let mut col = Collection::new("Same Block Template").expect("col");
        col.set_base_environment(vec![
            EnvironmentEntry::plain("host", Some("prod.local".to_owned())).expect("host"),
            EnvironmentEntry::secret("api_key", Some(enc_secret)).expect("api_key"),
        ]);
        let mut req = ApiRequest::new("Health", HttpMethod::Get, "{{origin}}/health").expect("req");
        req.add_header(KeyValueEntry::new("X-Api-Key", "{{api_key}}"));
        col.add_request(req);

        let col_dsl = r#"
            define check_staging(ctx)
                use 'Health' with {
                    host: 'staging.local',
                    origin: 'https://{{host}}',
                    api_key: 'mock-key'
                }
                expect { code: 200 }
            end
            when check_staging
        "#;
        let suite = compile_script(&col, ScriptScope::Collection, col_dsl).expect("compile");
        col.set_tests(suite);

        let mock = MockHttpExecutor::new();
        mock.push_response(Ok(json_resp(200, br#"{"ok":true}"#)));
        let exec_ctx = ExecutionContext::new();

        // Act: run while vault is locked.
        let out = run_test_suite(
            &col,
            ScriptScope::Collection,
            EnvironmentSelection::BaseOnly,
            &vault,
            &exec_ctx,
            &mock,
        )
        .await;

        // Assert: `origin` expanded `{{host}}` to `'staging.local'` and locked `api_key` stayed shadowed.
        assert!(out.report.all_passed(), "report failed: {:?}", out.report);
        let recorded = mock.recorded_requests();
        assert_eq!(recorded.len(), 1);
        assert_eq!(recorded[0].url(), "https://staging.local/health");
        assert_eq!(
            recorded[0]
                .headers()
                .iter()
                .find(|h| h.name() == "X-Api-Key")
                .map(|h| h.value()),
            Some("mock-key")
        );
    }
}
