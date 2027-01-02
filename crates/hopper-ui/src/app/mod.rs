//! Main `eframe::App` shell wiring `egui_dock`, Tokio async execution, and [`WorkspaceController`].

mod modals;
mod tasks;

use std::collections::HashMap;
use std::path::PathBuf;
use std::time::Instant;

use eframe::egui::{self, Color32};
use egui_dock::{DockArea, DockState, NodeIndex, Style, TabViewer};
use hopper_core::{HttpMethod, RequestId};
use hopper_http::HyperHttpExecutor;
use hopper_import::{CurlShell, import_hopper_collection_json, parse_openapi_preview};
use tokio::runtime::Runtime;

use crate::config::AppConfig;

use crate::state::{
    ExecutionOutcome, SelectedItem, TraceExportFormat, UiError, VaultStatus, WorkspaceController,
    format_outcome_trace_with_limit,
};
use crate::views::UiAction;
use crate::views::editor::{EditorViewState, render_editor_pane};
use crate::views::modals::{ActiveModal, DeleteTarget};
use crate::views::palette::{CommandPaletteState, PaletteOutcome, render_command_palette};
use crate::views::response::{ResponseViewState, render_response_pane};
use crate::views::toolbar::{render_menu_bar, render_status_bar, render_toolbar};
use crate::views::tree::render_tree_pane;

/// Logical panes arranged inside the resizable `egui_dock` layout.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum WorkspacePane {
    Collections,
    Editor,
    Response,
}

use tasks::{
    InFlightExecution, PendingOAuth2Op, PendingTestRun, PendingUpdateCheck, PendingVaultOp,
};

/// Top-level native Hopper desktop application.
pub struct HopperApp {
    runtime: Runtime,
    executor: Result<HyperHttpExecutor, String>,
    controller: WorkspaceController,
    app_config: AppConfig,
    dock_state: DockState<WorkspacePane>,
    stacked_split: bool,
    editor_view: EditorViewState,
    response_view: ResponseViewState,
    response_generation: u64,
    modal: Option<ActiveModal>,
    palette: Option<CommandPaletteState>,
    in_flight: HashMap<RequestId, InFlightExecution>,
    pending_test_run: Option<PendingTestRun>,
    pending_vault_op: Option<PendingVaultOp>,
    pending_oauth2_op: Option<PendingOAuth2Op>,
    pending_update_check: Option<PendingUpdateCheck>,
    status_message: Option<String>,
    error_banner: Option<String>,
    focus_search_next_frame: bool,
}

impl HopperApp {
    /// Initializes the Hopper UI with a Tokio runtime and default 3-pane dock layout.
    pub fn new(cc: &eframe::CreationContext<'_>) -> Self {
        let app_config = AppConfig::load_default();
        install_icon_fonts(&cc.egui_ctx);
        apply_theme_visuals(&cc.egui_ctx, app_config.dark_mode);

        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .expect("failed to start Tokio runtime for Hopper UI");

        let (executor, startup_error) = match HyperHttpExecutor::new() {
            Ok(exec) => (Ok(exec), None),
            Err(err) => (
                Err(err.to_string()),
                Some(format!(
                    "HTTP executor TLS initialization failed (browsing/editing still works): {err}"
                )),
            ),
        };

        let mut controller = WorkspaceController::new();
        if app_config.persist_search_history {
            controller.load_search_history(
                app_config.saved_search_history.clone(),
                app_config.max_search_history,
            );
        } else {
            controller.set_search_history_limit(app_config.max_search_history);
        }

        let mut response_view = ResponseViewState::default();
        response_view.set_limits(
            app_config.inline_preview_limit_bytes(),
            app_config.trace_body_limit_bytes(),
        );

        let auto_reopen_dir = if app_config.reopen_last_workspace {
            app_config
                .recent_workspaces
                .first()
                .filter(|dir| dir.is_dir())
                .cloned()
        } else {
            None
        };

        let mut app = Self {
            runtime,
            executor,
            controller,
            app_config,
            dock_state: build_dock_layout(false),
            stacked_split: false,
            editor_view: EditorViewState::default(),
            response_view,
            response_generation: 0,
            modal: None,
            palette: None,
            in_flight: HashMap::new(),
            pending_test_run: None,
            pending_vault_op: None,
            pending_oauth2_op: None,
            pending_update_check: None,
            status_message: Some("Open a workspace folder to begin.".to_owned()),
            error_banner: startup_error,
            focus_search_next_frame: false,
        };

        if let Some(dir) = auto_reopen_dir {
            app.open_workspace_dir(None, dir);
        }

        app
    }

    fn handle_keyboard_shortcuts(&mut self, ctx: &egui::Context, actions: &mut Vec<UiAction>) {
        if self.modal.is_some() || self.palette.is_some() {
            return;
        }
        ctx.input_mut(|i| {
            let cmd = egui::Modifiers::COMMAND;
            let cmd_shift = egui::Modifiers::COMMAND | egui::Modifiers::SHIFT;
            if i.consume_key(cmd, egui::Key::P) {
                actions.push(UiAction::OpenCommandPalette);
            }
            if i.consume_key(cmd, egui::Key::O) {
                actions.push(UiAction::OpenWorkspaceDialog);
            }
            if i.consume_key(cmd_shift, egui::Key::S) {
                actions.push(UiAction::SaveAll);
            } else if i.consume_key(cmd, egui::Key::S) {
                actions.push(UiAction::SaveCurrent);
            }
            if i.consume_key(cmd, egui::Key::Enter)
                && let Some(SelectedItem::Request {
                    collection_id,
                    request_id,
                }) = self.controller.selected()
            {
                actions.push(UiAction::SendRequest(collection_id, request_id));
            }
            if i.consume_key(cmd, egui::Key::K) || i.consume_key(cmd, egui::Key::F) {
                self.focus_search_next_frame = true;
            }
            if self.controller.vault_status() == VaultStatus::Unlocked
                && i.consume_key(cmd, egui::Key::L)
            {
                actions.push(UiAction::LockVault);
            }
        });
    }

    fn handle_action(&mut self, ctx: &egui::Context, action: UiAction) {
        self.error_banner = None;

        match action {
            UiAction::OpenWorkspaceDialog => {
                if let Some(dir) = rfd::FileDialog::new()
                    .set_title("Open Hopper Workspace Folder")
                    .pick_folder()
                {
                    self.open_workspace_dir(Some(ctx), dir);
                }
            }
            UiAction::OpenRecentWorkspace(dir) => {
                if !dir.is_dir() {
                    self.app_config.remove_recent_workspace(&dir);
                    self.app_config.save_default();
                    self.error_banner = Some(format!(
                        "Recent workspace folder no longer exists: {}",
                        dir.display()
                    ));
                } else {
                    self.open_workspace_dir(Some(ctx), dir);
                }
            }
            UiAction::RemoveRecentWorkspace(dir) => {
                self.app_config.remove_recent_workspace(&dir);
                self.app_config.save_default();
            }
            UiAction::OpenNewCollectionModal => {
                self.replace_modal(Some(ActiveModal::NewCollection {
                    name: String::new(),
                    focus_input: true,
                    error: None,
                }));
            }
            UiAction::OpenNewFolderModal {
                collection_id,
                parent_folder_id,
            } => {
                self.replace_modal(Some(ActiveModal::NewFolder {
                    collection_id,
                    parent_folder_id,
                    name: String::new(),
                    focus_input: true,
                    error: None,
                }));
            }
            UiAction::OpenNewRequestModal {
                collection_id,
                parent_folder_id,
            } => {
                self.replace_modal(Some(ActiveModal::NewRequest {
                    collection_id,
                    parent_folder_id,
                    name: String::new(),
                    method: HttpMethod::Get,
                    url: String::new(),
                    focus_input: true,
                    error: None,
                }));
            }
            UiAction::OpenNewEnvironmentModal { collection_id } => {
                self.replace_modal(Some(ActiveModal::NewEnvironment {
                    collection_id,
                    name: String::new(),
                    focus_input: true,
                    error: None,
                }));
            }
            UiAction::OpenImportOpenApiDialog => self.open_import_openapi_dialog(),
            UiAction::OpenImportCurlModal {
                collection_id,
                parent_folder_id,
            } => {
                self.replace_modal(Some(ActiveModal::ImportCurl {
                    target_collection_id: collection_id,
                    parent_folder_id,
                    command: String::new(),
                    focus_input: true,
                    error: None,
                }));
            }
            UiAction::OpenImportHopperJsonDialog => self.open_import_hopper_json_dialog(),
            UiAction::OpenExportCollectionModal(collection_id) => {
                if let Some(col) = self.controller.find_collection(collection_id) {
                    self.replace_modal(Some(ActiveModal::ExportCollection {
                        collection_id,
                        collection_name: col.name().to_owned(),
                        include_named_environments: true,
                        error: None,
                    }));
                }
            }
            UiAction::OpenCurlPreviewModal(col_id, req_id) => {
                if let Some(preview) = self.controller.build_curl_export_preview(col_id, req_id) {
                    #[cfg(target_os = "windows")]
                    let default_shell = CurlShell::PowerShell;
                    #[cfg(not(target_os = "windows"))]
                    let default_shell = CurlShell::Posix;
                    let editable_command = preview.command_for(default_shell).to_owned();
                    self.replace_modal(Some(ActiveModal::PreviewCurl {
                        request_name: preview.request_name,
                        shell: default_shell,
                        posix: preview.posix,
                        powershell: preview.powershell,
                        cmd: preview.cmd,
                        editable_command,
                        warnings: preview.warnings,
                    }));
                }
            }
            UiAction::OpenUnlockModal => {
                self.replace_modal(Some(ActiveModal::UnlockVault {
                    master_key: String::new(),
                    reveal: false,
                    busy: false,
                    focus_input: true,
                    error: None,
                }));
            }
            UiAction::OpenInitVaultModal => {
                self.replace_modal(Some(ActiveModal::InitVault {
                    master_key: String::new(),
                    confirm_key: String::new(),
                    reveal: false,
                    busy: false,
                    focus_input: true,
                    error: None,
                    reason: None,
                }));
            }
            UiAction::OpenResetVaultModal => {
                self.replace_modal(Some(ActiveModal::ConfirmResetVault {
                    secret_count: self.controller.count_stored_secrets(),
                    corrupted_vault: self.controller.vault_status() == VaultStatus::CorruptedVault,
                    error: None,
                }));
            }
            UiAction::LockVault => {
                self.abort_all_in_flight();
                if let Some(prev) = self.pending_oauth2_op.take() {
                    prev.abort_handle.abort();
                }
                self.runtime.block_on(self.controller.lock_vault());
                self.editor_view.zeroize_and_clear_secrets();
                self.response_view.clear_cache();
                crate::views::modals::clear_sensitive_modal_text_states(ctx);
                self.status_message = Some(
                    "Vault locked; derived key, OAuth2 tokens, cookies, responses, and revealed secrets cleared."
                        .to_owned(),
                );
            }
            UiAction::ToggleTheme => {
                self.app_config.dark_mode = !self.app_config.dark_mode;
                self.app_config.save_default();
                apply_theme_visuals(ctx, self.app_config.dark_mode);
            }
            UiAction::ResetLayout => {
                self.stacked_split = false;
                self.dock_state = build_dock_layout(false);
            }
            UiAction::ToggleSplitOrientation => {
                self.stacked_split = !self.stacked_split;
                self.dock_state = build_dock_layout(self.stacked_split);
            }
            UiAction::OpenSettingsModal => {
                self.palette = None;
                self.replace_modal(Some(ActiveModal::Settings {
                    reopen_last_workspace: self.app_config.reopen_last_workspace,
                    remember_recent_workspaces: self.app_config.remember_recent_workspaces,
                    max_recent_workspaces: self.app_config.max_recent_workspaces,
                    persist_search_history: self.app_config.persist_search_history,
                    max_search_history: self.app_config.max_search_history,
                    inline_preview_limit_kib: self.app_config.inline_preview_limit_kib,
                    trace_body_limit_kib: self.app_config.trace_body_limit_kib,
                    default_proxy_mode: self.app_config.default_proxy_mode,
                    default_proxy_url: self.app_config.default_proxy_url.clone(),
                    default_no_proxy: self.app_config.default_no_proxy.clone(),
                    recent_count: self.app_config.recent_workspaces.len(),
                    search_history_count: self.controller.search_history().len(),
                    clear_recent_requested: false,
                    clear_search_requested: false,
                    error: None,
                }));
            }
            UiAction::OpenCommandPalette => {
                self.replace_modal(None);
                self.palette = Some(CommandPaletteState::default());
            }
            UiAction::OpenHelpModal => {
                self.replace_modal(Some(ActiveModal::Help));
            }
            UiAction::OpenCheckForUpdatesModal => {
                self.replace_modal(Some(ActiveModal::CheckForUpdates {
                    checking: true,
                    result: None,
                    status_note: None,
                }));
                self.start_update_check(ctx);
            }
            UiAction::SelectItem(item) => {
                self.controller.select_item(item);
            }
            UiAction::CloseTab(item) => {
                if self.controller.is_item_dirty(item) {
                    let label = self.item_display_label(item);
                    self.replace_modal(Some(ActiveModal::ConfirmCloseDirtyTab { item, label }));
                } else {
                    self.controller.close_tab(item);
                }
            }
            UiAction::DeleteCollection(id) => {
                let label = self
                    .controller
                    .find_collection(id)
                    .map(|c| c.name().to_owned())
                    .unwrap_or_else(|| "Collection".to_owned());
                self.replace_modal(Some(ActiveModal::ConfirmDelete {
                    target: DeleteTarget::Collection(id),
                    entity_kind: "Collection",
                    label,
                    impact: None,
                }));
            }
            UiAction::DeleteFolder(col_id, folder_id) => {
                let label = self
                    .controller
                    .find_collection(col_id)
                    .and_then(|c| c.find_folder(folder_id))
                    .map(|f| f.name().to_owned())
                    .unwrap_or_else(|| "Folder".to_owned());
                let impact = self
                    .controller
                    .analyze_delete_item(col_id, hopper_core::TreeNodeRef::Folder(folder_id))
                    .ok();
                self.replace_modal(Some(ActiveModal::ConfirmDelete {
                    target: DeleteTarget::Folder(col_id, folder_id),
                    entity_kind: "Folder",
                    label,
                    impact,
                }));
            }
            UiAction::DuplicateFolder(col_id, folder_id) => {
                match self
                    .runtime
                    .block_on(self.controller.duplicate_folder(col_id, folder_id))
                {
                    Ok(_) => self.status_message = Some("Folder duplicated.".to_owned()),
                    Err(err) => self.report_ui_error(err),
                }
            }
            UiAction::DeleteRequest(col_id, req_id) => {
                let label = self
                    .controller
                    .find_collection(col_id)
                    .and_then(|c| c.find_request(req_id))
                    .map(|r| r.name().to_owned())
                    .unwrap_or_else(|| "Request".to_owned());
                let impact = self
                    .controller
                    .analyze_delete_item(col_id, hopper_core::TreeNodeRef::Request(req_id))
                    .ok();
                self.replace_modal(Some(ActiveModal::ConfirmDelete {
                    target: DeleteTarget::Request(col_id, req_id),
                    entity_kind: "Request",
                    label,
                    impact,
                }));
            }
            UiAction::DuplicateRequest(col_id, req_id) => {
                match self
                    .runtime
                    .block_on(self.controller.duplicate_request(col_id, req_id))
                {
                    Ok(_) => self.status_message = Some("Request duplicated.".to_owned()),
                    Err(err) => self.report_ui_error(err),
                }
            }
            UiAction::OpenMoveItemModal(col_id, node) => {
                self.open_move_item_modal(col_id, node);
            }
            UiAction::OpenCleanupBrokenTestsModal(col_id) => {
                self.open_cleanup_broken_tests_modal(col_id);
            }
            UiAction::SearchHistoryUpdated => {
                if self.app_config.persist_search_history {
                    self.app_config
                        .sync_search_history(self.controller.search_history());
                    self.app_config.save_default();
                }
            }
            UiAction::ClearSearchHistory => {
                self.controller.clear_search_history();
                self.app_config.clear_search_history();
                self.app_config.save_default();
                self.status_message = Some("Cleared search history.".to_owned());
            }
            UiAction::DeleteNamedEnvironment(col_id, env_id) => {
                let label = self
                    .controller
                    .find_collection(col_id)
                    .and_then(|c| c.find_environment(env_id))
                    .map(|e| e.name().to_owned())
                    .unwrap_or_else(|| "Environment".to_owned());
                self.replace_modal(Some(ActiveModal::ConfirmDelete {
                    target: DeleteTarget::NamedEnvironment(col_id, env_id),
                    entity_kind: "Environment",
                    label,
                    impact: None,
                }));
            }
            UiAction::SetDefaultEnvironment(col_id, env_id) => {
                if let Err(err) = self
                    .runtime
                    .block_on(self.controller.set_default_environment(col_id, env_id))
                {
                    self.report_ui_error(err);
                } else {
                    self.status_message = Some("Default environment updated.".to_owned());
                }
            }
            UiAction::SetActiveEnvironment(col_id, env_id) => {
                self.controller.set_active_environment(col_id, env_id);
                self.app_config.set_last_active_environment(col_id, env_id);
                self.app_config.save_default();
            }
            UiAction::SaveCurrent => self.save_current_draft(),
            UiAction::SaveAll => match self.runtime.block_on(self.controller.save_all_dirty()) {
                Ok(count) => {
                    self.editor_view.zeroize_and_clear_secrets();
                    self.status_message = Some(format!("Saved {count} item(s)."));
                }
                Err(err) => self.report_ui_error(err),
            },
            UiAction::DiscardCurrent => self.discard_current_draft(),
            UiAction::ValidateRequest(col_id, req_id) => {
                match self
                    .runtime
                    .block_on(self.controller.validate_request(col_id, req_id))
                {
                    Ok(issues) if issues.is_empty() => {
                        self.status_message = Some("Validation passed: ready to send.".to_owned());
                    }
                    Ok(issues) => {
                        self.status_message =
                            Some(format!("Validation found {} issue(s).", issues.len()));
                    }
                    Err(err) => self.report_ui_error(err),
                }
            }
            UiAction::SendRequest(col_id, req_id) => {
                self.start_http_request(ctx, col_id, req_id);
            }
            UiAction::RunTests(item) => {
                self.start_test_run(ctx, item, None);
            }
            UiAction::RunTestsWithEnv {
                item,
                env,
                env_label,
            } => {
                self.start_test_run(ctx, item, Some((env, env_label)));
            }
            UiAction::FormatTestScript(item) => match self.controller.format_draft_script(item) {
                Ok(()) => self.status_message = Some("Formatted test DSL script.".to_owned()),
                Err(err) => self.report_ui_error(err),
            },
            UiAction::ClearTestReport => {
                self.controller.clear_last_test_report();
            }
            UiAction::CancelInFlight(req_id) => {
                if let Some(in_flight) = self.in_flight.remove(&req_id) {
                    in_flight.abort_handle.abort();
                    self.status_message = Some("Request cancelled.".to_owned());
                }
            }
            UiAction::RevealSecret(key) => {
                if let Err(err) = self.runtime.block_on(self.controller.reveal_secret(key)) {
                    self.report_ui_error(err);
                }
            }
            UiAction::HideSecret(key) => {
                self.controller.hide_secret(&key);
            }
            UiAction::DiscoverOidc { target, issuer_url } => {
                self.start_oidc_discovery(ctx, target, &issuer_url);
            }
            UiAction::FetchOAuth2Token {
                target,
                force_refresh,
            } => {
                self.start_oauth2_token_fetch(ctx, target, force_refresh);
            }
            UiAction::ClearOAuth2Token(target) => {
                self.controller.clear_oauth2_token_for_scope(&target);
                self.status_message = Some("Cleared cached OAuth2 access token.".to_owned());
            }
            UiAction::RefreshJwtToken(target) => {
                match self
                    .runtime
                    .block_on(self.controller.refresh_jwt_token_for_scope(&target))
                {
                    Ok(_) => {
                        self.error_banner = None;
                        self.status_message =
                            Some("Signed and cached fresh JWT (HMAC) token in memory.".to_owned());
                    }
                    Err(err) => self.report_ui_error(err),
                }
            }
            UiAction::ClearJwtToken(target) => {
                self.controller.clear_jwt_token_for_scope(&target);
                self.status_message = Some("Cleared cached JWT (HMAC) token.".to_owned());
            }
            UiAction::ClearCollectionCookies(col_id) => {
                self.controller.clear_collection_cookies(col_id);
                self.status_message = Some("Cleared in-memory cookies for collection.".to_owned());
            }
            UiAction::PickMultipartFile {
                request_id,
                row_index,
            } => {
                if let Some(path) = rfd::FileDialog::new()
                    .set_title("Select File for Multipart Upload")
                    .pick_file()
                    && let Some(draft) = self.controller.request_draft_mut(request_id)
                    && let Some(field) = draft.body_multipart_fields.get_mut(row_index)
                    && let hopper_core::MultipartFieldValue::File { path: target, .. } =
                        &mut field.value
                {
                    *target = path.display().to_string();
                }
            }
            UiAction::SaveResponseToFile(req_id) => self.save_response_to_file(req_id),
            UiAction::SaveTraceToFile(req_id, format) => self.save_trace_to_file(req_id, format),
            UiAction::CopyToClipboard { text, confirmation } => {
                ctx.copy_text(text);
                self.status_message = Some(confirmation);
            }
            UiAction::ReportError(msg) => {
                self.error_banner = Some(msg);
            }
            UiAction::JumpToEnvironments => {
                if let Some(sel) = self.controller.selected() {
                    self.controller
                        .select_item(SelectedItem::Collection(sel.collection_id()));
                }
            }
        }
    }

    fn open_import_openapi_dialog(&mut self) {
        let Some(path) = rfd::FileDialog::new()
            .set_title("Import OpenAPI / Swagger Specification")
            .add_filter("OpenAPI / Swagger (JSON, YAML)", &["json", "yaml", "yml"])
            .pick_file()
        else {
            return;
        };

        let raw = match std::fs::read_to_string(&path) {
            Ok(raw) => raw,
            Err(err) => {
                self.error_banner = Some(format!("Failed to read '{}': {err}", path.display()));
                return;
            }
        };

        match parse_openapi_preview(&raw) {
            Ok(preview) => {
                let collection_name = preview.title.clone();
                let base_url = preview
                    .servers
                    .first()
                    .map(|s| s.base_url.clone())
                    .unwrap_or_default();
                let servers: Vec<(String, String)> = preview
                    .servers
                    .iter()
                    .map(|s| (s.name.clone(), s.base_url.clone()))
                    .collect();
                self.replace_modal(Some(ActiveModal::ImportOpenApi {
                    preview: Box::new(preview),
                    collection_name,
                    base_url,
                    servers,
                    focus_input: true,
                    error: None,
                }));
            }
            Err(err) => {
                self.error_banner = Some(format!("OpenAPI import failed: {err}"));
            }
        }
    }

    fn open_import_hopper_json_dialog(&mut self) {
        let Some(path) = rfd::FileDialog::new()
            .set_title("Import Hopper Collection JSON")
            .add_filter("Hopper Collection JSON", &["json"])
            .pick_file()
        else {
            return;
        };

        let raw = match std::fs::read_to_string(&path) {
            Ok(raw) => raw,
            Err(err) => {
                self.error_banner = Some(format!("Failed to read '{}': {err}", path.display()));
                return;
            }
        };

        match import_hopper_collection_json(&raw) {
            Ok((collection, summary)) => {
                let col_name = collection.name().to_owned();
                match self
                    .runtime
                    .block_on(self.controller.import_collection(collection))
                {
                    Ok(_) => {
                        let stripped = summary.env_secrets_stripped + summary.auth_secrets_stripped;
                        let mut notes = Vec::new();
                        if stripped > 0 {
                            notes.push(format!("{stripped} foreign secret(s) stripped to unset"));
                        }
                        if summary.file_paths_stripped > 0 {
                            notes.push(format!(
                                "{} local file path(s) cleared — re-select files before sending",
                                summary.file_paths_stripped
                            ));
                        }
                        self.status_message = Some(if notes.is_empty() {
                            format!("Imported collection '{col_name}'.")
                        } else {
                            format!("Imported '{col_name}' ({}).", notes.join("; "))
                        });
                    }
                    Err(err) => self.report_ui_error(err),
                }
            }
            Err(err) => {
                self.error_banner = Some(format!("Hopper JSON import failed: {err}"));
            }
        }
    }

    fn delete_named_environment_and_fallback(
        &mut self,
        col_id: hopper_core::CollectionId,
        env_id: hopper_core::EnvironmentId,
    ) {
        if let Err(err) = self
            .runtime
            .block_on(self.controller.delete_named_environment(col_id, env_id))
        {
            self.report_ui_error(err);
            return;
        }
        if self
            .app_config
            .last_active_environments
            .get(&col_id)
            .copied()
            .flatten()
            == Some(env_id)
        {
            let fallback = self
                .controller
                .find_collection(col_id)
                .and_then(|c| c.default_environment_id());
            self.controller.set_active_environment(col_id, fallback);
            self.app_config
                .set_last_active_environment(col_id, fallback);
            self.app_config.save_default();
        }
        self.status_message = Some("Named environment deleted.".to_owned());
    }

    pub(super) fn execute_delete_collection(&mut self, id: hopper_core::CollectionId) {
        self.abort_in_flight_for_collection(id);
        if let Some(prev) = self.pending_oauth2_op.take() {
            prev.abort_handle.abort();
        }
        if let Err(err) = self.runtime.block_on(self.controller.delete_collection(id)) {
            self.report_ui_error(err);
        } else {
            self.app_config.remove_collection_preference(id);
            self.app_config.save_default();
            self.editor_view.reset_transient_move_state();
            self.response_view.clear_cache();
            self.status_message = Some("Collection deleted.".to_owned());
        }
    }

    pub(super) fn execute_delete_folder(
        &mut self,
        col_id: hopper_core::CollectionId,
        folder_id: hopper_core::FolderId,
        mode: crate::state::TreeMutationMode,
    ) {
        let req_ids = self.abort_in_flight_for_folder(col_id, folder_id);
        if let Some(prev) = self.pending_oauth2_op.take() {
            prev.abort_handle.abort();
        }
        match self.runtime.block_on(
            self.controller
                .delete_folder_with_mode(col_id, folder_id, mode),
        ) {
            Err(err) => self.report_ui_error(err),
            Ok(Some(summary)) if !summary.is_empty() => {
                self.editor_view.reset_transient_move_state();
                for req_id in req_ids {
                    self.response_view.invalidate(req_id);
                }
                self.status_message = Some(format!(
                    "Folder deleted and pruned {} broken test item(s).",
                    summary.total_removed()
                ));
            }
            Ok(_) => {
                self.editor_view.reset_transient_move_state();
                for req_id in req_ids {
                    self.response_view.invalidate(req_id);
                }
                self.status_message = Some(if mode == crate::state::TreeMutationMode::Force {
                    "Folder deleted (affected parent tests marked broken).".to_owned()
                } else {
                    "Folder deleted.".to_owned()
                });
            }
        }
    }

    pub(super) fn execute_delete_request(
        &mut self,
        col_id: hopper_core::CollectionId,
        req_id: RequestId,
        mode: crate::state::TreeMutationMode,
    ) {
        self.abort_test_run_for_collection(col_id);
        if let Some(prev) = self.in_flight.remove(&req_id) {
            prev.abort_handle.abort();
        }
        if let Some(prev) = self.pending_oauth2_op.take() {
            prev.abort_handle.abort();
        }
        match self.runtime.block_on(
            self.controller
                .delete_request_with_mode(col_id, req_id, mode),
        ) {
            Err(err) => self.report_ui_error(err),
            Ok(Some(summary)) if !summary.is_empty() => {
                self.editor_view.reset_transient_move_state();
                self.response_view.invalidate(req_id);
                self.status_message = Some(format!(
                    "Request deleted and pruned {} broken test item(s).",
                    summary.total_removed()
                ));
            }
            Ok(_) => {
                self.editor_view.reset_transient_move_state();
                self.response_view.invalidate(req_id);
                self.status_message = Some(if mode == crate::state::TreeMutationMode::Force {
                    "Request deleted (affected parent tests marked broken).".to_owned()
                } else {
                    "Request deleted.".to_owned()
                });
            }
        }
    }

    fn open_move_item_modal(
        &mut self,
        col_id: hopper_core::CollectionId,
        node: hopper_core::TreeNodeRef,
    ) {
        let Some(col) = self.controller.find_collection(col_id) else {
            return;
        };
        let item_label = match node {
            hopper_core::TreeNodeRef::Request(rid) => col
                .find_request(rid)
                .map(|r| format!("Request '{}'", r.name()))
                .unwrap_or_else(|| "Request".to_owned()),
            hopper_core::TreeNodeRef::Folder(fid) => col
                .find_folder(fid)
                .map(|f| format!("Folder '{}'", f.name()))
                .unwrap_or_else(|| "Folder".to_owned()),
        };

        let current_parent = self.controller.item_parent_folder(col_id, node);
        let mut excluded_folders = std::collections::HashSet::new();
        if let hopper_core::TreeNodeRef::Folder(moving_fid) = node
            && let Some(folder) = col.find_folder(moving_fid)
        {
            collect_excluded_folder_ids(folder, &mut excluded_folders);
        }

        let mut destinations = Vec::new();
        for c in self.controller.collections() {
            // Exclude the item's own current parent container since the modal appends (`index: None`).
            if !(c.id() == col_id && current_parent.is_none()) {
                destinations.push(crate::views::modals::MoveDestinationOption {
                    label: format!("Collection: {} (root)", c.name()),
                    collection_id: c.id(),
                    folder_id: None,
                });
            }
            collect_move_destination_folders(
                c.id(),
                c.name(),
                c.folders(),
                "",
                &excluded_folders,
                (c.id() == col_id).then_some(current_parent).flatten(),
                &mut destinations,
            );
        }

        let has_dirty_drafts = self.controller.has_dirty_drafts_in_subtree(col_id, node);
        self.replace_modal(Some(ActiveModal::MoveItem {
            source_collection_id: col_id,
            node,
            item_label,
            destinations,
            selected_dest: 0,
            cached_dest_idx: None,
            impact: None,
            has_dirty_drafts,
            error: None,
        }));
    }

    fn open_cleanup_broken_tests_modal(&mut self, col_id: hopper_core::CollectionId) {
        let Some(col) = self.controller.find_collection(col_id).cloned() else {
            return;
        };
        let broken_refs = hopper_core::find_broken_test_references(&col);
        if broken_refs.is_empty() {
            self.status_message = Some("No broken test references found.".to_owned());
            return;
        }
        let mut dry_run = col.clone();
        let preview = hopper_core::prune_broken_test_references(&mut dry_run);
        self.replace_modal(Some(ActiveModal::CleanupBrokenTests {
            collection_id: col_id,
            collection_name: col.name().to_owned(),
            broken_refs,
            preview,
            error: None,
        }));
    }

    pub(super) fn execute_move_item(
        &mut self,
        src_col_id: hopper_core::CollectionId,
        node: hopper_core::TreeNodeRef,
        destination: hopper_core::MoveDestination,
        mode: crate::state::TreeMutationMode,
    ) -> Result<(), String> {
        // Abort affected in-flight HTTP, test-run, and OAuth2 discovery tasks before moving
        // (ADR-0007 §5).
        self.abort_in_flight_for_collection(src_col_id);
        if destination.collection_id != src_col_id {
            self.abort_in_flight_for_collection(destination.collection_id);
        }
        if let Some(prev) = self.pending_oauth2_op.take() {
            prev.abort_handle.abort();
        }

        let summary = self
            .runtime
            .block_on(
                self.controller
                    .move_item(src_col_id, node, destination, mode),
            )
            .map_err(|e| e.to_string())?;

        self.editor_view.reset_transient_move_state();
        self.response_view.clear_cache();

        self.status_message = Some(match summary {
            Some(s) if !s.is_empty() => format!(
                "Item moved and pruned {} broken test item(s).",
                s.total_removed()
            ),
            _ if mode == crate::state::TreeMutationMode::Force => {
                "Item moved (affected parent tests marked broken).".to_owned()
            }
            _ => "Item moved.".to_owned(),
        });
        Ok(())
    }

    pub(super) fn execute_cleanup_broken_tests(
        &mut self,
        col_id: hopper_core::CollectionId,
    ) -> Result<(), String> {
        self.abort_test_run_for_collection(col_id);
        let summary = self
            .runtime
            .block_on(self.controller.prune_broken_tests(col_id))
            .map_err(|e| e.to_string())?;
        self.status_message = Some(format!(
            "Cleaned up {} broken test case(s) and {} orphaned entrypoint(s).",
            summary.removed_cases.len(),
            summary.removed_entrypoints.len()
        ));
        Ok(())
    }

    fn item_display_label(&self, item: SelectedItem) -> String {
        match item {
            SelectedItem::Collection(id) => self
                .controller
                .find_collection(id)
                .map(|c| c.name().to_owned())
                .unwrap_or_else(|| "Collection".to_owned()),
            SelectedItem::Folder {
                collection_id,
                folder_id,
            } => self
                .controller
                .find_collection(collection_id)
                .and_then(|c| c.find_folder(folder_id))
                .map(|f| f.name().to_owned())
                .unwrap_or_else(|| "Folder".to_owned()),
            SelectedItem::Request {
                collection_id,
                request_id,
            } => self
                .controller
                .find_collection(collection_id)
                .and_then(|c| c.find_request(request_id))
                .map(|r| r.name().to_owned())
                .unwrap_or_else(|| "Request".to_owned()),
        }
    }

    fn save_current_draft(&mut self) {
        let Some(selected) = self.controller.selected() else {
            return;
        };
        if !self.controller.is_item_dirty(selected) {
            self.status_message = Some("No unsaved changes.".to_owned());
            return;
        }
        self.save_draft_for_item(selected);
    }

    pub(super) fn save_draft_for_item(&mut self, item: SelectedItem) -> bool {
        let res = match item {
            SelectedItem::Request { request_id, .. } => self
                .runtime
                .block_on(self.controller.save_request_draft(request_id)),
            SelectedItem::Collection(collection_id) => self
                .runtime
                .block_on(self.controller.save_collection_draft(collection_id)),
            SelectedItem::Folder { folder_id, .. } => self
                .runtime
                .block_on(self.controller.save_folder_draft(folder_id)),
        };
        match res {
            Ok(()) => {
                self.editor_view.zeroize_and_clear_secrets();
                self.status_message = Some("Saved.".to_owned());
                true
            }
            Err(err) => {
                self.report_ui_error(err);
                false
            }
        }
    }

    fn discard_current_draft(&mut self) {
        match self.controller.selected() {
            Some(SelectedItem::Request {
                collection_id,
                request_id,
            }) => {
                self.controller
                    .discard_request_draft(collection_id, request_id);
                self.editor_view.zeroize_and_clear_secrets();
                self.status_message = Some("Reverted unsaved request changes.".to_owned());
            }
            Some(SelectedItem::Collection(collection_id)) => {
                self.controller.discard_collection_draft(collection_id);
                self.editor_view.zeroize_and_clear_secrets();
                self.status_message = Some("Reverted unsaved collection changes.".to_owned());
            }
            Some(SelectedItem::Folder {
                collection_id,
                folder_id,
            }) => {
                self.controller
                    .discard_folder_draft(collection_id, folder_id);
                self.editor_view.zeroize_and_clear_secrets();
                self.status_message = Some("Reverted unsaved folder changes.".to_owned());
            }
            None => {}
        }
    }

    fn save_response_to_file(&mut self, req_id: RequestId) {
        if let Some(ExecutionOutcome::Success { response: resp, .. }) =
            self.controller.last_response(req_id)
            && let Some(path) = rfd::FileDialog::new()
                .set_title("Save Response Body")
                .set_file_name("response.json")
                .save_file()
        {
            match std::fs::write(&path, &resp.body) {
                Ok(()) => {
                    self.status_message = Some(format!("Saved response to {}", path.display()));
                }
                Err(err) => {
                    self.error_banner = Some(format!("Failed to write file: {err}"));
                }
            }
        }
    }

    fn save_trace_to_file(&mut self, req_id: RequestId, format: TraceExportFormat) {
        if let Some(outcome) = self.controller.last_response(req_id)
            && let Some(rendered) = format_outcome_trace_with_limit(
                outcome,
                format,
                self.app_config.trace_body_limit_bytes(),
            )
        {
            let (title, default_name) = match format {
                TraceExportFormat::Markdown => ("Save HTTP Trace (Markdown)", "hopper-trace.md"),
                TraceExportFormat::Json => ("Save HTTP Trace (JSON)", "hopper-trace.json"),
            };
            if let Some(path) = rfd::FileDialog::new()
                .set_title(title)
                .set_file_name(default_name)
                .save_file()
            {
                match std::fs::write(&path, rendered) {
                    Ok(()) => {
                        self.status_message =
                            Some(format!("Saved redacted trace to {}", path.display()));
                    }
                    Err(err) => {
                        self.error_banner = Some(format!("Failed to write trace file: {err}"));
                    }
                }
            }
        }
    }

    fn open_workspace_dir(&mut self, ctx: Option<&egui::Context>, dir: PathBuf) {
        // Close any previous workspace modal, abort in-flight tasks, and zeroize UI buffers first.
        self.replace_modal(None);
        if let Some(ctx) = ctx {
            crate::views::modals::clear_sensitive_modal_text_states(ctx);
        }
        self.abort_all_in_flight();
        if let Some(prev_vault) = self.pending_vault_op.take() {
            prev_vault.abort_handle.abort();
        }
        if let Some(prev_oauth2) = self.pending_oauth2_op.take() {
            prev_oauth2.abort_handle.abort();
        }
        self.editor_view.zeroize_and_clear_all();
        self.response_view.clear_cache();

        let res = self
            .runtime
            .block_on(self.controller.open_workspace(dir.clone()));
        match res {
            Ok(VaultStatus::LockedReadOnly) => {
                self.controller
                    .apply_saved_active_environments(&self.app_config.last_active_environments);
                self.app_config.record_recent_workspace(dir);
                self.app_config.save_default();
                self.status_message = Some(
                    "Workspace opened (vault locked — enter master key or browse read-only)."
                        .to_owned(),
                );
                self.replace_modal(Some(ActiveModal::UnlockVault {
                    master_key: String::new(),
                    reveal: false,
                    busy: false,
                    focus_input: true,
                    error: None,
                }));
            }
            Ok(VaultStatus::CorruptedVault) => {
                self.controller
                    .apply_saved_active_environments(&self.app_config.last_active_environments);
                self.app_config.record_recent_workspace(dir);
                self.app_config.save_default();
                self.status_message =
                    Some("Workspace opened in read-only mode: vault.json is corrupted.".to_owned());
            }
            Ok(VaultStatus::NoVault) => {
                self.controller
                    .apply_saved_active_environments(&self.app_config.last_active_environments);
                self.app_config.record_recent_workspace(dir);
                self.app_config.save_default();
                self.status_message = Some(
                    "Workspace opened (no vault yet — secrets will prompt to set a master key)."
                        .to_owned(),
                );
            }
            Ok(_) => {}
            Err(err) => self.report_ui_error(err),
        }
    }

    fn report_ui_error(&mut self, err: UiError) {
        match err {
            UiError::VaultNotInitialized => {
                if self.controller.count_stored_secrets() > 0 {
                    self.replace_modal(Some(ActiveModal::ConfirmResetVault {
                        secret_count: self.controller.count_stored_secrets(),
                        corrupted_vault: false,
                        error: None,
                    }));
                } else {
                    self.replace_modal(Some(ActiveModal::InitVault {
                        master_key: String::new(),
                        confirm_key: String::new(),
                        reveal: false,
                        busy: false,
                        focus_input: true,
                        error: None,
                        reason: Some(
                            "To store encrypted secrets, initialize this workspace's master key first."
                                .to_owned(),
                        ),
                    }));
                }
            }
            UiError::WorkspaceLockedReadOnly => {
                self.error_banner = Some(err.to_string());
                self.replace_modal(Some(ActiveModal::UnlockVault {
                    master_key: String::new(),
                    reveal: false,
                    busy: false,
                    focus_input: true,
                    error: Some("Unlock the vault to perform this action.".to_owned()),
                }));
            }
            other => {
                self.error_banner = Some(other.to_string());
            }
        }
    }

    fn replace_modal(&mut self, next: Option<ActiveModal>) {
        if let Some(prev_update) = self.pending_update_check.take() {
            prev_update.abort_handle.abort();
        }
        if let Some(mut old) = self.modal.take() {
            old.zeroize_secrets();
        }
        self.modal = next;
    }
}

impl eframe::App for HopperApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        self.poll_in_flight(&ctx);
        self.poll_test_run(&ctx);
        self.poll_vault_op(&ctx);
        self.poll_oauth2_op(&ctx);
        self.poll_update_check(&ctx);

        let mut actions = Vec::new();
        self.handle_keyboard_shortcuts(&ctx, &mut actions);

        // Top chrome: Menu Bar + Toolbar + Optional Error Banner.
        egui::Panel::top("hopper_menu_bar").show(ui, |ui| {
            render_menu_bar(
                ui,
                &self.controller,
                &self.app_config.recent_workspaces,
                self.app_config.dark_mode,
                &mut actions,
            );
        });

        egui::Panel::top("hopper_toolbar").show(ui, |ui| {
            render_toolbar(
                ui,
                &self.controller,
                self.app_config.dark_mode,
                &mut actions,
            );
        });

        if let Some(vault_warn) = self.controller.vault_warning() {
            egui::Panel::top("hopper_vault_warning_banner").show(ui, |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.label(
                        egui::RichText::new(vault_warn)
                            .color(Color32::from_rgb(255, 167, 38))
                            .strong(),
                    );
                    if ui.small_button("Reset Vault & Clear Secrets...").clicked() {
                        actions.push(UiAction::OpenResetVaultModal);
                    }
                });
            });
        }

        if !self.controller.load_warnings().is_empty() {
            let summary = self.controller.load_warnings().join(" | ");
            egui::Panel::top("hopper_load_warnings_banner").show(ui, |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.label(
                        egui::RichText::new(summary)
                            .color(Color32::from_rgb(255, 167, 38))
                            .strong(),
                    );
                    if ui.small_button("Dismiss").clicked() {
                        self.controller.clear_load_warnings();
                    }
                });
            });
        }

        if let Some(err_msg) = self.error_banner.clone() {
            egui::Panel::top("hopper_error_banner").show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(
                        egui::RichText::new(err_msg)
                            .color(Color32::from_rgb(239, 83, 80))
                            .strong(),
                    );
                    if ui.small_button("Dismiss").clicked() {
                        self.error_banner = None;
                    }
                });
            });
        }

        // Bottom Status Bar.
        egui::Panel::bottom("hopper_status_bar").show(ui, |ui| {
            render_status_bar(
                ui,
                &self.controller,
                self.in_flight.len() + usize::from(self.pending_test_run.is_some()),
                self.status_message.as_deref(),
            );
        });

        // Main Resizable 3-Pane Dock Area.
        let focus_search = std::mem::take(&mut self.focus_search_next_frame);
        let in_flight_since = match self.controller.selected() {
            Some(SelectedItem::Request { request_id, .. }) => self
                .in_flight
                .get(&request_id)
                .map(|f| (f.request_id, f.started_at)),
            _ => None,
        };
        let test_run_since = self.pending_test_run.as_ref().map(|p| p.started_at);
        let oauth2_busy = self.pending_oauth2_op.is_some();
        let response_generation = self.response_generation;

        egui::CentralPanel::default()
            .frame(egui::Frame::central_panel(ui.style()).inner_margin(0.0))
            .show(ui, |ui| {
                let mut viewer = HopperTabViewer {
                    controller: &mut self.controller,
                    recent_workspaces: &self.app_config.recent_workspaces,
                    editor_view: &mut self.editor_view,
                    response_view: &mut self.response_view,
                    response_generation,
                    focus_search,
                    in_flight_since,
                    test_run_since,
                    oauth2_busy,
                    actions: &mut actions,
                };
                DockArea::new(&mut self.dock_state)
                    .style(Style::from_egui(ui.style().as_ref()))
                    .show_close_buttons(false)
                    .show_leaf_close_all_buttons(false)
                    .show_inside(ui, &mut viewer);
            });

        // Apply emitted UI actions after rendering (deduplicating SendRequest within a single frame).
        let mut sent_this_frame = false;
        for action in actions {
            if matches!(action, UiAction::SendRequest(_, _)) {
                if sent_this_frame {
                    continue;
                }
                sent_this_frame = true;
            }
            self.handle_action(&ctx, action);
        }

        // Render modal overlay on top if active, or Command Palette if open.
        self.handle_modal(&ctx);
        self.handle_command_palette(&ctx);
    }
}

impl HopperApp {
    fn handle_command_palette(&mut self, ctx: &egui::Context) {
        let Some(mut palette) = self.palette.take() else {
            return;
        };
        match render_command_palette(
            ctx,
            &mut palette,
            &self.controller,
            self.app_config.dark_mode,
        ) {
            PaletteOutcome::KeepOpen => {
                self.palette = Some(palette);
            }
            PaletteOutcome::Close => {}
            PaletteOutcome::Execute(action) => {
                self.handle_action(ctx, action);
            }
        }
    }
}

struct HopperTabViewer<'a> {
    controller: &'a mut WorkspaceController,
    recent_workspaces: &'a [PathBuf],
    editor_view: &'a mut EditorViewState,
    response_view: &'a mut ResponseViewState,
    response_generation: u64,
    focus_search: bool,
    in_flight_since: Option<(RequestId, Instant)>,
    test_run_since: Option<Instant>,
    oauth2_busy: bool,
    actions: &'a mut Vec<UiAction>,
}

impl TabViewer for HopperTabViewer<'_> {
    type Tab = WorkspacePane;

    fn id(&mut self, tab: &mut Self::Tab) -> egui::Id {
        egui::Id::unique(*tab)
    }

    fn title(&mut self, tab: &mut Self::Tab) -> egui::WidgetText {
        match tab {
            WorkspacePane::Collections => "Collections".into(),
            WorkspacePane::Editor => "Workspace".into(),
            WorkspacePane::Response => "Response & Trace".into(),
        }
    }

    fn is_closeable(&self, _tab: &Self::Tab) -> bool {
        false
    }

    fn ui(&mut self, ui: &mut egui::Ui, tab: &mut Self::Tab) {
        egui::Frame::new()
            .inner_margin(egui::Margin::same(8))
            .show(ui, |ui| match tab {
                WorkspacePane::Collections => {
                    render_tree_pane(
                        ui,
                        self.controller,
                        self.recent_workspaces,
                        self.focus_search,
                        self.actions,
                    );
                }
                WorkspacePane::Editor => {
                    render_editor_pane(
                        ui,
                        self.controller,
                        self.editor_view,
                        self.in_flight_since.is_some(),
                        self.oauth2_busy,
                        self.actions,
                    );
                }
                WorkspacePane::Response => {
                    render_response_pane(
                        ui,
                        self.controller,
                        self.response_view,
                        self.response_generation,
                        self.in_flight_since,
                        self.test_run_since,
                        self.actions,
                    );
                }
            });
    }
}

fn install_icon_fonts(ctx: &egui::Context) {
    let mut fonts = egui::FontDefinitions::default();
    egui_phosphor::add_to_fonts(&mut fonts, egui_phosphor::Variant::Regular);
    ctx.set_fonts(fonts);
}

fn apply_theme_visuals(ctx: &egui::Context, dark_mode: bool) {
    let mut visuals = if dark_mode {
        let mut v = egui::Visuals::dark();
        // Boost weak/placeholder text contrast so hints in KV tables and search remain crisp.
        v.weak_text_color = Some(Color32::from_rgb(162, 170, 182));
        v
    } else {
        let mut v = egui::Visuals::light();
        v.weak_text_color = Some(Color32::from_rgb(100, 108, 120));
        v
    };
    visuals.text_cursor.stroke.width = 1.5;
    ctx.set_visuals(visuals);
}

fn export_collection_filename(name: &str) -> String {
    let slug: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect();
    let trimmed = slug.trim_matches('-');
    if trimmed.is_empty() {
        "collection.hopper.json".to_owned()
    } else {
        format!("{trimmed}.hopper.json")
    }
}

fn collect_excluded_folder_ids(
    folder: &hopper_core::Folder,
    out: &mut std::collections::HashSet<hopper_core::FolderId>,
) {
    out.insert(folder.id());
    for sub in folder.folders() {
        collect_excluded_folder_ids(sub, out);
    }
}

fn collect_move_destination_folders(
    collection_id: hopper_core::CollectionId,
    collection_name: &str,
    folders: &[hopper_core::Folder],
    prefix: &str,
    excluded: &std::collections::HashSet<hopper_core::FolderId>,
    skip_current_parent: Option<hopper_core::FolderId>,
    out: &mut Vec<crate::views::modals::MoveDestinationOption>,
) {
    for folder in folders {
        if excluded.contains(&folder.id()) {
            continue;
        }
        let path = if prefix.is_empty() {
            folder.name().to_owned()
        } else {
            format!("{prefix} / {}", folder.name())
        };
        if skip_current_parent != Some(folder.id()) {
            out.push(crate::views::modals::MoveDestinationOption {
                label: format!("{collection_name} / {path}"),
                collection_id,
                folder_id: Some(folder.id()),
            });
        }
        collect_move_destination_folders(
            collection_id,
            collection_name,
            folder.folders(),
            &path,
            excluded,
            skip_current_parent,
            out,
        );
    }
}

fn build_dock_layout(stacked: bool) -> DockState<WorkspacePane> {
    let mut dock_state = DockState::new(vec![WorkspacePane::Editor]);
    let [editor, _left] = dock_state.main_surface_mut().split_left(
        NodeIndex::root(),
        0.22,
        vec![WorkspacePane::Collections],
    );
    if stacked {
        dock_state
            .main_surface_mut()
            .split_below(editor, 0.55, vec![WorkspacePane::Response]);
    } else {
        dock_state
            .main_surface_mut()
            .split_right(editor, 0.56, vec![WorkspacePane::Response]);
    }
    dock_state
}

#[cfg(test)]
mod tests {
    use super::export_collection_filename;

    #[test]
    fn export_collection_filename_handles_ascii_and_non_ascii_names() {
        // Arrange / Act / Assert
        assert_eq!(
            export_collection_filename("Siemens Custom Services"),
            "siemens-custom-services.hopper.json"
        );
        assert_eq!(
            export_collection_filename("🚀 日本語 !!!"),
            "collection.hopper.json"
        );
        assert_eq!(export_collection_filename("---"), "collection.hopper.json");
    }
}
