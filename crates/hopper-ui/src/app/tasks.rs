//! Background Tokio task spawners and frame pollers for HTTP, Vault KDF, and OAuth2/OIDC.

use std::sync::mpsc::{self, Receiver};
use std::time::Instant;

use eframe::egui;
use hopper_core::{
    HttpError, HttpExecutor, OidcDiscoveryDocument, RequestId, RequestOptionsOverrides,
    ResolvedProxy, SecretVault, ServiceError, VaultHeaderStore, acquire_client_credentials_token,
    discover_oidc_configuration_with_proxy, expand_oauth2_client_credentials,
    prepare_request_with_options,
};
use hopper_storage::LocalVaultHeaderStore;
use tokio::task::AbortHandle;
use zeroize::Zeroizing;

use crate::config::AppProxyMode;

use crate::state::{ExecutionOutcome, RequestAttemptSummary, SecretFieldKey, UiError};
use crate::views::modals::ActiveModal;

use super::HopperApp;

pub(super) struct InFlightExecution {
    pub(super) collection_id: hopper_core::CollectionId,
    pub(super) request_id: RequestId,
    pub(super) started_at: Instant,
    pub(super) abort_handle: AbortHandle,
    rx: Receiver<ExecutionOutcome>,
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

impl HopperApp {
    pub(super) fn abort_all_in_flight(&mut self) {
        for (_, exec) in self.in_flight.drain() {
            exec.abort_handle.abort();
        }
    }

    pub(super) fn abort_in_flight_for_collection(&mut self, col_id: hopper_core::CollectionId) {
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
    ) {
        let mut req_ids = Vec::new();
        if let Some(folder) = self
            .controller
            .find_collection(col_id)
            .and_then(|c| c.find_folder(folder_id))
        {
            collect_folder_request_ids(folder, &mut req_ids);
        }
        for req_id in req_ids {
            if let Some(exec) = self.in_flight.remove(&req_id) {
                exec.abort_handle.abort();
            }
        }
    }

    pub(super) fn poll_in_flight(&mut self, ctx: &egui::Context) {
        if self.in_flight.is_empty() {
            return;
        }
        let mut finished: Vec<(RequestId, ExecutionOutcome)> = Vec::new();
        for (&req_id, exec) in &self.in_flight {
            match exec.rx.try_recv() {
                Ok(outcome) => finished.push((req_id, outcome)),
                Err(mpsc::TryRecvError::Empty) => {}
                Err(mpsc::TryRecvError::Disconnected) => finished.push((
                    req_id,
                    ExecutionOutcome::Error("Request task terminated unexpectedly".to_owned()),
                )),
            }
        }

        for (request_id, outcome) in finished {
            self.in_flight.remove(&request_id);
            self.response_generation = self.response_generation.saturating_add(1);
            self.response_view.invalidate(request_id);
            self.status_message = match &outcome {
                ExecutionOutcome::Success { response, .. } => Some(format!(
                    "HTTP {} in {}",
                    response.status,
                    crate::views::format_duration(response.elapsed())
                )),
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
        }

        if !self.in_flight.is_empty() {
            ctx.request_repaint_after(std::time::Duration::from_millis(50));
        }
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

    pub(super) fn start_http_request(
        &mut self,
        ctx: &egui::Context,
        col_id: hopper_core::CollectionId,
        req_id: RequestId,
    ) {
        if let Some(prev) = self.in_flight.remove(&req_id) {
            prev.abort_handle.abort();
        }

        let inputs = match self
            .runtime
            .block_on(self.controller.collect_execution_inputs(col_id, req_id))
        {
            Ok(inputs) => inputs,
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

        // Determine target scheme for SystemEnv default proxy lookup (HTTP_PROXY vs HTTPS_PROXY).
        let preview_url = match self.controller.preview_request_url(col_id, req_id) {
            Some(crate::state::UrlPreview::Resolved { url, .. }) => url,
            _ => inputs.request.url().to_owned(),
        };
        let target_scheme = preview_url
            .split_once("://")
            .map(|(scheme, _)| scheme)
            .unwrap_or("https");
        let app_default_proxy = match self.app_config.resolve_default_proxy(target_scheme) {
            Ok(proxy) => proxy,
            Err(err) => {
                self.error_banner = Some(format!("Invalid default proxy in Settings: {err}"));
                return;
            }
        };
        let effective_proxy =
            match self
                .runtime
                .block_on(self.controller.resolve_effective_proxy_for_request(
                    col_id,
                    req_id,
                    app_default_proxy,
                )) {
                Ok(proxy) => proxy,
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

        let col_inherits_default_proxy = self.controller.collection_inherits_default_proxy(col_id);
        let app_proxy_mode = self.app_config.default_proxy_mode;
        let cookie_jar_attachment = if self.controller.is_cookie_jar_enabled(col_id) {
            Some((col_id, self.controller.cookie_jar()))
        } else {
            None
        };

        let executor = match &self.executor {
            Ok(exec) => exec.clone(),
            Err(err_msg) => {
                self.error_banner = Some(format!("Cannot send request: {err_msg}"));
                return;
            }
        };
        let oauth2_cache = self.controller.oauth2_cache();
        let (tx, rx) = mpsc::channel();
        let repaint_ctx = ctx.clone();

        let join = self.runtime.spawn(async move {
            // Materialize request & read any multipart upload files off the UI thread.
            let prepared_result = tokio::task::spawn_blocking(move || {
                let option_refs: Vec<&RequestOptionsOverrides> =
                    inputs.options_chain.iter().collect();
                let prepared = prepare_request_with_options(
                    &inputs.request,
                    &inputs.env,
                    &inputs.auth,
                    &option_refs,
                )?;
                let oauth2_creds = if prepared.has_header("Authorization") {
                    None
                } else {
                    expand_oauth2_client_credentials(
                        &inputs.auth,
                        &inputs.env,
                        *prepared.options(),
                    )?
                };
                Ok::<_, Vec<hopper_core::ValidationIssue>>((prepared, oauth2_creds))
            })
            .await;

            let (mut prepared, mut oauth2_creds) = match prepared_result {
                Ok(Ok(pair)) => pair,
                Ok(Err(issues)) => {
                    let _ = tx.send(ExecutionOutcome::ValidationFailed(issues));
                    repaint_ctx.request_repaint();
                    return;
                }
                Err(err) => {
                    let _ = tx.send(ExecutionOutcome::Error(format!(
                        "Request preparation failed: {err}"
                    )));
                    repaint_ctx.request_repaint();
                    return;
                }
            };

            prepared.set_proxy(effective_proxy.clone());
            prepared.set_cookie_jar(cookie_jar_attachment);

            if let Some(creds) = &mut oauth2_creds {
                creds.proxy =
                    if col_inherits_default_proxy && app_proxy_mode == AppProxyMode::SystemEnv {
                        let token_scheme = creds
                            .token_url
                            .split_once("://")
                            .map(|(s, _)| s)
                            .unwrap_or("https");
                        ResolvedProxy::from_system_env(token_scheme)
                    } else {
                        effective_proxy
                    };
                match acquire_client_credentials_token(creds, &oauth2_cache, &executor, false).await
                {
                    Ok(token) => {
                        prepared
                            .set_authorization_if_absent(token.token_type(), token.access_token());
                    }
                    Err(err) => {
                        let attempt = Box::new(RequestAttemptSummary::from_prepared(&prepared));
                        let _ = tx.send(ExecutionOutcome::HttpFailed {
                            error: HttpError::Transport(format!("OAuth2 token error: {err}")),
                            attempt,
                        });
                        repaint_ctx.request_repaint();
                        return;
                    }
                }
            }

            let attempt = Box::new(RequestAttemptSummary::from_prepared(&prepared));
            let outcome = match executor.execute(&prepared).await {
                Ok(resp) => ExecutionOutcome::Success {
                    response: Box::new(resp),
                    attempt,
                },
                Err(err) => ExecutionOutcome::HttpFailed {
                    error: err,
                    attempt,
                },
            };
            let _ = tx.send(outcome);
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

        let scheme = resolved_issuer
            .split_once("://")
            .map(|(s, _)| s)
            .unwrap_or("https");
        let app_default_proxy = match self.app_config.resolve_default_proxy(scheme) {
            Ok(proxy) => proxy,
            Err(err) => {
                self.error_banner = Some(format!("Invalid default proxy in Settings: {err}"));
                return;
            }
        };
        let effective_proxy = match self.runtime.block_on(
            self.controller
                .resolve_effective_proxy_for_scope(&target, app_default_proxy),
        ) {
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

        let scheme = creds
            .token_url
            .split_once("://")
            .map(|(s, _)| s)
            .unwrap_or("https");
        let app_default_proxy = match self.app_config.resolve_default_proxy(scheme) {
            Ok(proxy) => proxy,
            Err(err) => {
                self.error_banner = Some(format!("Invalid default proxy in Settings: {err}"));
                return;
            }
        };
        creds.proxy = match self.runtime.block_on(
            self.controller
                .resolve_effective_proxy_for_scope(&target, app_default_proxy),
        ) {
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
