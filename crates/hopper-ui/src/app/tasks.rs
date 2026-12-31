//! Background Tokio task spawners and frame pollers for HTTP, Vault KDF, and OAuth2/OIDC.

use std::sync::mpsc::{self, Receiver};
use std::time::Instant;

use eframe::egui;
use hopper_core::{
    AssertionResult, OidcDiscoveryDocument, RequestId, SecretVault, ServiceError, TestRunReport,
    VaultHeaderStore, acquire_client_credentials_token, discover_oidc_configuration_with_proxy,
    execute_resolved_plan_with_assertions,
};
use hopper_scripting::run_test_suite;
use hopper_storage::LocalVaultHeaderStore;
use tokio::task::AbortHandle;
use zeroize::Zeroizing;

use crate::state::{ExecutionOutcome, SecretFieldKey, SelectedItem, UiError};
use crate::update::{UpdateCheckStatus, check_latest_release};
use crate::views::modals::ActiveModal;

use super::HopperApp;

pub(super) struct InFlightExecution {
    pub(super) collection_id: hopper_core::CollectionId,
    pub(super) request_id: RequestId,
    pub(super) started_at: Instant,
    pub(super) abort_handle: AbortHandle,
    rx: Receiver<(ExecutionOutcome, Vec<AssertionResult>)>,
}

type TestRunTaskOutput = (
    String,
    Vec<(RequestId, ExecutionOutcome, Vec<AssertionResult>)>,
    TestRunReport,
);

pub(super) struct PendingTestRun {
    pub(super) collection_id: hopper_core::CollectionId,
    pub(super) started_at: Instant,
    pub(super) abort_handle: AbortHandle,
    rx: Receiver<TestRunTaskOutput>,
}

enum VaultOpOutcome {
    Unlocked(Result<(), String>),
    Initialized(Result<(), String>),
}

pub(super) struct PendingVaultOp {
    pub(super) abort_handle: AbortHandle,
    rx: Receiver<VaultOpOutcome>,
}

enum OAuth2OpOutcome {
    Discovered {
        target: SecretFieldKey,
        result: Result<OidcDiscoveryDocument, String>,
    },
    TokenFetched {
        result: Result<String, String>,
    },
}

pub(super) struct PendingOAuth2Op {
    pub(super) abort_handle: AbortHandle,
    rx: Receiver<OAuth2OpOutcome>,
}

pub(super) struct PendingUpdateCheck {
    pub(super) abort_handle: AbortHandle,
    rx: Receiver<Result<UpdateCheckStatus, String>>,
}

impl HopperApp {
    pub(super) fn abort_all_in_flight(&mut self) {
        for (_, exec) in self.in_flight.drain() {
            exec.abort_handle.abort();
        }
        if let Some(pending) = self.pending_test_run.take() {
            pending.abort_handle.abort();
        }
    }

    pub(super) fn abort_test_run_for_collection(&mut self, col_id: hopper_core::CollectionId) {
        if self
            .pending_test_run
            .as_ref()
            .is_some_and(|p| p.collection_id == col_id)
            && let Some(pending) = self.pending_test_run.take()
        {
            pending.abort_handle.abort();
        }
    }

    pub(super) fn abort_in_flight_for_collection(&mut self, col_id: hopper_core::CollectionId) {
        self.abort_test_run_for_collection(col_id);
        let to_cancel: Vec<RequestId> = self
            .in_flight
            .iter()
            .filter(|(_, exec)| exec.collection_id == col_id)
            .map(|(req_id, _)| *req_id)
            .collect();
        for req_id in to_cancel {
            if let Some(exec) = self.in_flight.remove(&req_id) {
                exec.abort_handle.abort();
            }
        }
    }

    pub(super) fn abort_in_flight_for_folder(
        &mut self,
        col_id: hopper_core::CollectionId,
        folder_id: hopper_core::FolderId,
    ) -> Vec<RequestId> {
        self.abort_test_run_for_collection(col_id);
        let mut req_ids = Vec::new();
        if let Some(folder) = self
            .controller
            .find_collection(col_id)
            .and_then(|c| c.find_folder(folder_id))
        {
            collect_folder_request_ids(folder, &mut req_ids);
        }
        for &req_id in &req_ids {
            if let Some(exec) = self.in_flight.remove(&req_id) {
                exec.abort_handle.abort();
            }
        }
        req_ids
    }

    pub(super) fn poll_in_flight(&mut self, ctx: &egui::Context) {
        if self.in_flight.is_empty() {
            return;
        }
        let mut finished: Vec<(RequestId, ExecutionOutcome, Vec<AssertionResult>)> = Vec::new();
        for (&req_id, exec) in &self.in_flight {
            match exec.rx.try_recv() {
                Ok((outcome, assertions)) => finished.push((req_id, outcome, assertions)),
                Err(mpsc::TryRecvError::Empty) => {}
                Err(mpsc::TryRecvError::Disconnected) => finished.push((
                    req_id,
                    ExecutionOutcome::Error("Request task terminated unexpectedly".to_owned()),
                    Vec::new(),
                )),
            }
        }

        for (request_id, outcome, assertions) in finished {
            self.in_flight.remove(&request_id);
            self.response_generation = self.response_generation.saturating_add(1);
            self.response_view.invalidate(request_id);
            self.status_message = match &outcome {
                ExecutionOutcome::Success { response, .. } => {
                    let base = format!(
                        "HTTP {} in {}",
                        response.status,
                        crate::views::format_duration(response.elapsed())
                    );
                    if assertions.is_empty() {
                        Some(base)
                    } else {
                        let passed = assertions.iter().filter(|a| a.passed).count();
                        Some(format!(
                            "{base} — {passed}/{} assertions passed",
                            assertions.len()
                        ))
                    }
                }
                ExecutionOutcome::ValidationFailed(issues) => {
                    self.controller
                        .set_validation_issues(request_id, issues.clone());
                    Some(format!("Validation failed ({} issue(s))", issues.len()))
                }
                ExecutionOutcome::HttpFailed { error, .. } => {
                    Some(format!("Request failed: {error}"))
                }
                ExecutionOutcome::Error(msg) => Some(msg.clone()),
            };
            self.controller.set_execution_outcome(request_id, outcome);
            self.controller
                .set_assertion_results(request_id, assertions);
        }

        if !self.in_flight.is_empty() {
            ctx.request_repaint_after(std::time::Duration::from_millis(50));
        }
    }

    pub(super) fn poll_test_run(&mut self, ctx: &egui::Context) {
        let outcome = if let Some(pending) = &self.pending_test_run {
            match pending.rx.try_recv() {
                Ok(out) => Some(Ok(out)),
                Err(mpsc::TryRecvError::Empty) => {
                    ctx.request_repaint_after(std::time::Duration::from_millis(50));
                    None
                }
                Err(mpsc::TryRecvError::Disconnected) => {
                    Some(Err("Test run task terminated unexpectedly.".to_owned()))
                }
            }
        } else {
            None
        };

        let Some(outcome) = outcome else {
            return;
        };
        self.pending_test_run = None;

        match outcome {
            Ok((scope_title, per_request, report)) => {
                self.response_generation = self.response_generation.saturating_add(1);
                for (req_id, exec_outcome, assertions) in per_request {
                    self.response_view.invalidate(req_id);
                    self.controller.set_execution_outcome(req_id, exec_outcome);
                    self.controller.set_assertion_results(req_id, assertions);
                }
                let status_line = if report.inconclusive_cases > 0 {
                    format!(
                        "Test run finished: {}/{} passed, {} inconclusive ({}/{} assertions) in {} ms.",
                        report.passed_cases,
                        report.total_cases,
                        report.inconclusive_cases,
                        report.passed_assertions,
                        report.total_assertions,
                        report.duration_ms
                    )
                } else {
                    format!(
                        "Test run finished: {}/{} passed ({}/{} assertions) in {} ms.",
                        report.passed_cases,
                        report.total_cases,
                        report.passed_assertions,
                        report.total_assertions,
                        report.duration_ms
                    )
                };
                self.status_message = Some(status_line);
                self.controller.set_last_test_report(scope_title, report);
            }
            Err(err) => {
                self.error_banner = Some(err);
            }
        }
    }

    pub(super) fn start_test_run(
        &mut self,
        ctx: &egui::Context,
        item: SelectedItem,
        env_override: Option<(hopper_core::EnvironmentSelection, String)>,
    ) {
        if let Some(prev) = self.pending_test_run.take() {
            prev.abort_handle.abort();
        }

        let exec_ctx = self
            .controller
            .execution_context(self.app_config.global_proxy_config());
        let prepared = match self
            .controller
            .prepare_collection_for_test_run_with_diagnostics(item)
        {
            Ok(p) => p,
            Err(err) => {
                self.report_ui_error(err);
                return;
            }
        };
        let mut scope_title = prepared.scope_title;
        let collection_snapshot = prepared.collection;
        let script_scope = prepared.script_scope;
        let mut selection = prepared.selection;
        let preflight_inconclusive = prepared.preflight_inconclusive;
        if let Some((override_sel, env_label)) = env_override {
            selection = override_sel;
            scope_title = format!("{scope_title} [Env: {env_label}]");
        }

        let executor = match &self.executor {
            Ok(exec) => exec.clone(),
            Err(err_msg) => {
                self.error_banner = Some(format!("Cannot run tests: {err_msg}"));
                return;
            }
        };

        let vault = self.controller.vault_handle();
        let col_id = item.collection_id();
        let (tx, rx) = mpsc::channel();
        let repaint_ctx = ctx.clone();

        let join = self.runtime.spawn(async move {
            let out = run_test_suite(
                &collection_snapshot,
                script_scope,
                selection,
                &vault,
                &exec_ctx,
                &executor,
            )
            .await;
            let report = if preflight_inconclusive.is_empty() {
                out.report
            } else {
                let mut combined = preflight_inconclusive;
                combined.extend(out.report.results);
                TestRunReport::from_results(combined, out.report.duration_ms)
            };
            let _ = tx.send((scope_title, out.per_request, report));
            repaint_ctx.request_repaint();
        });

        self.pending_test_run = Some(PendingTestRun {
            collection_id: col_id,
            started_at: Instant::now(),
            abort_handle: join.abort_handle(),
            rx,
        });
        self.status_message = Some("Running tests...".to_owned());
    }

    pub(super) fn poll_vault_op(&mut self, ctx: &egui::Context) {
        let outcome = if let Some(pending) = &self.pending_vault_op {
            match pending.rx.try_recv() {
                Ok(result) => Some(result),
                Err(mpsc::TryRecvError::Empty) => {
                    ctx.request_repaint_after(std::time::Duration::from_millis(30));
                    None
                }
                Err(mpsc::TryRecvError::Disconnected) => Some(VaultOpOutcome::Unlocked(Err(
                    "Vault operation terminated unexpectedly".to_owned(),
                ))),
            }
        } else {
            None
        };

        let Some(outcome) = outcome else {
            return;
        };
        self.pending_vault_op = None;

        match outcome {
            VaultOpOutcome::Unlocked(Ok(())) => {
                self.controller.mark_vault_unlocked();
                self.replace_modal(None);
                crate::views::modals::clear_sensitive_modal_text_states(ctx);
                self.status_message = Some("Workspace vault unlocked.".to_owned());
            }
            VaultOpOutcome::Unlocked(Err(err_msg)) => {
                self.controller.mark_vault_locked();
                crate::views::modals::clear_sensitive_modal_text_states(ctx);
                if let Some(ActiveModal::UnlockVault {
                    master_key,
                    busy,
                    error,
                    ..
                }) = &mut self.modal
                {
                    zeroize::Zeroize::zeroize(master_key);
                    *busy = false;
                    *error = Some(err_msg);
                }
            }
            VaultOpOutcome::Initialized(Ok(())) => {
                self.controller.mark_vault_unlocked();
                self.replace_modal(None);
                crate::views::modals::clear_sensitive_modal_text_states(ctx);
                self.status_message = Some("Workspace vault initialized and unlocked.".to_owned());
            }
            VaultOpOutcome::Initialized(Err(err_msg)) => {
                if let Some(ActiveModal::InitVault { busy, error, .. }) = &mut self.modal {
                    *busy = false;
                    *error = Some(err_msg);
                }
            }
        }
    }

    pub(super) fn poll_oauth2_op(&mut self, ctx: &egui::Context) {
        let outcome = if let Some(pending) = &self.pending_oauth2_op {
            match pending.rx.try_recv() {
                Ok(out) => Some(out),
                Err(mpsc::TryRecvError::Empty) => {
                    ctx.request_repaint_after(std::time::Duration::from_millis(50));
                    None
                }
                Err(mpsc::TryRecvError::Disconnected) => Some(OAuth2OpOutcome::TokenFetched {
                    result: Err("OAuth2/OIDC background task terminated unexpectedly".to_owned()),
                }),
            }
        } else {
            None
        };

        let Some(outcome) = outcome else {
            return;
        };
        self.pending_oauth2_op = None;

        match outcome {
            OAuth2OpOutcome::Discovered { target, result } => match result {
                Ok(doc) => {
                    let endpoint = doc.token_endpoint.clone();
                    self.controller.apply_oidc_discovery_to_draft(&target, &doc);
                    self.status_message =
                        Some(format!("OIDC discovery applied token endpoint: {endpoint}"));
                }
                Err(err) => {
                    self.error_banner = Some(format!("OIDC discovery failed: {err}"));
                }
            },
            OAuth2OpOutcome::TokenFetched { result } => match result {
                Ok(msg) => {
                    self.status_message = Some(msg);
                }
                Err(err) => {
                    self.error_banner = Some(format!("OAuth2 token fetch failed: {err}"));
                }
            },
        }
    }

    pub(super) fn start_update_check(&mut self, ctx: &egui::Context) {
        if let Some(prev) = self.pending_update_check.take() {
            prev.abort_handle.abort();
        }
        let executor = match &self.executor {
            Ok(exec) => exec.clone().with_max_wire_body_bytes(1024 * 1024),
            Err(err) => {
                if let Some(ActiveModal::CheckForUpdates {
                    checking, result, ..
                }) = &mut self.modal
                {
                    *checking = false;
                    *result = Some(Err(err.clone()));
                }
                return;
            }
        };
        let proxy = match self
            .app_config
            .global_proxy_config()
            .resolve_for_scheme("https")
        {
            Ok(proxy) => proxy,
            Err(err) => {
                if let Some(ActiveModal::CheckForUpdates {
                    checking, result, ..
                }) = &mut self.modal
                {
                    *checking = false;
                    *result = Some(Err(format!("Invalid default proxy in Settings: {err}")));
                }
                return;
            }
        };

        let (tx, rx) = mpsc::channel();
        let repaint_ctx = ctx.clone();
        let handle = self.runtime.spawn(async move {
            let outcome = check_latest_release(&executor, proxy).await;
            let _ = tx.send(outcome);
            repaint_ctx.request_repaint();
        });
        self.pending_update_check = Some(PendingUpdateCheck {
            abort_handle: handle.abort_handle(),
            rx,
        });
    }

    pub(super) fn poll_update_check(&mut self, ctx: &egui::Context) {
        let outcome = if let Some(pending) = &self.pending_update_check {
            match pending.rx.try_recv() {
                Ok(res) => Some(res),
                Err(mpsc::TryRecvError::Empty) => {
                    ctx.request_repaint_after(std::time::Duration::from_millis(40));
                    None
                }
                Err(mpsc::TryRecvError::Disconnected) => {
                    Some(Err("Update check terminated unexpectedly.".to_owned()))
                }
            }
        } else {
            None
        };

        let Some(res) = outcome else {
            return;
        };
        self.pending_update_check = None;

        if let Some(ActiveModal::CheckForUpdates {
            checking, result, ..
        }) = &mut self.modal
        {
            *checking = false;
            *result = Some(res);
        }
    }

    pub(super) fn start_http_request(
        &mut self,
        ctx: &egui::Context,
        col_id: hopper_core::CollectionId,
        req_id: RequestId,
    ) {
        if let Some(prev) = self.in_flight.remove(&req_id) {
            prev.abort_handle.abort();
        }

        let exec_ctx = self
            .controller
            .execution_context(self.app_config.global_proxy_config());
        let plan = match self
            .runtime
            .block_on(self.controller.collect_execution_plan(
                col_id,
                req_id,
                &exec_ctx.global_proxy,
            )) {
            Ok(plan) => plan,
            Err(UiError::Service(ServiceError::Validation(issues))) => {
                self.controller
                    .set_validation_issues(req_id, issues.clone());
                self.controller
                    .set_execution_outcome(req_id, ExecutionOutcome::ValidationFailed(issues));
                self.status_message = Some("Blocked by pre-flight validation.".to_owned());
                return;
            }
            Err(err) => {
                self.report_ui_error(err);
                return;
            }
        };

        let assertions = match self.controller.request_inline_assertions(col_id, req_id) {
            Ok(rules) => rules,
            Err(err) => {
                self.report_ui_error(err);
                return;
            }
        };

        let executor = match &self.executor {
            Ok(exec) => exec.clone(),
            Err(err_msg) => {
                self.error_banner = Some(format!("Cannot send request: {err_msg}"));
                return;
            }
        };
        let (tx, rx) = mpsc::channel();
        let repaint_ctx = ctx.clone();

        let join = self.runtime.spawn(async move {
            let result =
                execute_resolved_plan_with_assertions(plan, &assertions, &exec_ctx, &executor)
                    .await;
            let _ = tx.send(result);
            repaint_ctx.request_repaint();
        });

        self.in_flight.insert(
            req_id,
            InFlightExecution {
                collection_id: col_id,
                request_id: req_id,
                started_at: Instant::now(),
                abort_handle: join.abort_handle(),
                rx,
            },
        );
        self.status_message = Some("Sending HTTP request...".to_owned());
    }

    pub(super) fn start_oidc_discovery(
        &mut self,
        ctx: &egui::Context,
        target: SecretFieldKey,
        issuer_url: &str,
    ) {
        if let Some(prev) = self.pending_oauth2_op.take() {
            prev.abort_handle.abort();
        }

        let (resolved_issuer, options) = match self.runtime.block_on(
            self.controller
                .resolve_oidc_discovery_target(&target, issuer_url),
        ) {
            Ok(pair) => pair,
            Err(err) => {
                self.report_ui_error(err);
                return;
            }
        };

        let global_proxy = self.app_config.global_proxy_config();
        let effective_proxy =
            match self
                .runtime
                .block_on(self.controller.resolve_effective_proxy_for_scope(
                    &target,
                    &global_proxy,
                    &resolved_issuer,
                )) {
                Ok(proxy) => proxy,
                Err(err) => {
                    self.report_ui_error(err);
                    return;
                }
            };

        let executor = match &self.executor {
            Ok(exec) => exec.clone(),
            Err(err_msg) => {
                self.error_banner = Some(format!("Cannot run OIDC discovery: {err_msg}"));
                return;
            }
        };

        let (tx, rx) = mpsc::channel();
        let repaint_ctx = ctx.clone();
        let join = self.runtime.spawn(async move {
            let result = discover_oidc_configuration_with_proxy(
                &resolved_issuer,
                options,
                effective_proxy,
                &executor,
            )
            .await
            .map_err(|err| err.to_string());
            let _ = tx.send(OAuth2OpOutcome::Discovered { target, result });
            repaint_ctx.request_repaint();
        });

        self.pending_oauth2_op = Some(PendingOAuth2Op {
            abort_handle: join.abort_handle(),
            rx,
        });
        self.status_message = Some("Discovering OIDC configuration...".to_owned());
    }

    pub(super) fn start_oauth2_token_fetch(
        &mut self,
        ctx: &egui::Context,
        target: SecretFieldKey,
        force_refresh: bool,
    ) {
        if let Some(prev) = self.pending_oauth2_op.take() {
            prev.abort_handle.abort();
        }

        let mut creds = match self.runtime.block_on(
            self.controller
                .resolve_oauth2_credentials_for_scope(&target),
        ) {
            Ok(creds) => creds,
            Err(err) => {
                self.report_ui_error(err);
                return;
            }
        };

        let global_proxy = self.app_config.global_proxy_config();
        creds.proxy =
            match self
                .runtime
                .block_on(self.controller.resolve_effective_proxy_for_scope(
                    &target,
                    &global_proxy,
                    &creds.token_url,
                )) {
                Ok(proxy) => proxy,
                Err(err) => {
                    self.report_ui_error(err);
                    return;
                }
            };

        let executor = match &self.executor {
            Ok(exec) => exec.clone(),
            Err(err_msg) => {
                self.error_banner = Some(format!("Cannot fetch OAuth2 token: {err_msg}"));
                return;
            }
        };

        let cache = self.controller.oauth2_cache();
        let (tx, rx) = mpsc::channel();
        let repaint_ctx = ctx.clone();
        let join = self.runtime.spawn(async move {
            let result = acquire_client_credentials_token(&creds, &cache, &executor, force_refresh)
                .await
                .map(|tok| match tok.remaining_ttl() {
                    Some(ttl) => format!(
                        "OAuth2 {} token cached in memory ({}s TTL).",
                        tok.token_type(),
                        ttl.as_secs()
                    ),
                    None => format!("OAuth2 {} token cached in memory.", tok.token_type()),
                })
                .map_err(|err| err.to_string());
            let _ = tx.send(OAuth2OpOutcome::TokenFetched { result });
            repaint_ctx.request_repaint();
        });

        self.pending_oauth2_op = Some(PendingOAuth2Op {
            abort_handle: join.abort_handle(),
            rx,
        });
        self.status_message = Some("Fetching OAuth2 access token...".to_owned());
    }

    pub(super) fn start_background_unlock(&mut self, ctx: &egui::Context, key: Zeroizing<String>) {
        let header = match self.runtime.block_on(self.controller.load_vault_header()) {
            Ok(h) => h,
            Err(err) => {
                if let Some(ActiveModal::UnlockVault { error, busy, .. }) = &mut self.modal {
                    *busy = false;
                    *error = Some(err.to_string());
                }
                return;
            }
        };

        let vault = self.controller.vault_handle();
        let (tx, rx) = mpsc::channel();
        let repaint_ctx = ctx.clone();
        let join = self.runtime.spawn(async move {
            let res = vault
                .unlock(&header, &key)
                .await
                .map_err(|err| err.to_string());
            let _ = tx.send(VaultOpOutcome::Unlocked(res));
            repaint_ctx.request_repaint();
        });

        self.pending_vault_op = Some(PendingVaultOp {
            abort_handle: join.abort_handle(),
            rx,
        });
    }

    pub(super) fn start_background_init_vault(
        &mut self,
        ctx: &egui::Context,
        key: Zeroizing<String>,
    ) {
        let dir = match self
            .runtime
            .block_on(self.controller.prepare_vault_init_dir())
        {
            Ok(d) => d,
            Err(err) => {
                if let Some(ActiveModal::InitVault { error, busy, .. }) = &mut self.modal {
                    *busy = false;
                    *error = Some(err.to_string());
                }
                return;
            }
        };

        let vault = self.controller.vault_handle();
        let (tx, rx) = mpsc::channel();
        let repaint_ctx = ctx.clone();
        let join = self.runtime.spawn(async move {
            let res = async {
                let header = vault.initialize(&key).await.map_err(|e| e.to_string())?;
                let store = LocalVaultHeaderStore::new(&dir);
                store
                    .save_header(&header)
                    .await
                    .map_err(|e| e.to_string())?;
                Ok(())
            }
            .await;
            let _ = tx.send(VaultOpOutcome::Initialized(res));
            repaint_ctx.request_repaint();
        });

        self.pending_vault_op = Some(PendingVaultOp {
            abort_handle: join.abort_handle(),
            rx,
        });
    }
}

fn collect_folder_request_ids(folder: &hopper_core::Folder, out: &mut Vec<RequestId>) {
    for req in folder.requests() {
        out.push(req.id());
    }
    for sub in folder.folders() {
        collect_folder_request_ids(sub, out);
    }
}
