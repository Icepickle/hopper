//! Modal dialog submission handlers (vault, CRUD, import/export, cURL preview, settings).

use eframe::egui;
use hopper_import::{HopperExportOptions, export_collection_secret_free, parse_curl};

use crate::config::AppConfig;
use crate::views::modals::{ActiveModal, DeleteTarget, ModalOutcome, render_modal};

use super::{HopperApp, export_collection_filename};

impl HopperApp {
    pub(super) fn handle_modal(&mut self, ctx: &egui::Context) {
        let Some(mut modal) = self.modal.take() else {
            return;
        };

        let outcome = render_modal(ctx, &mut modal, &self.controller);
        match outcome {
            ModalOutcome::KeepOpen => {
                self.modal = Some(modal);
            }
            ModalOutcome::Close => {
                if let Some(prev_update) = self.pending_update_check.take() {
                    prev_update.abort_handle.abort();
                }
                modal.zeroize_secrets();
                crate::views::modals::clear_sensitive_modal_text_states(ctx);
            }
            ModalOutcome::SubmitUnlock(key) => {
                if let ActiveModal::UnlockVault { busy, error, .. } = &mut modal {
                    *busy = true;
                    *error = None;
                }
                self.modal = Some(modal);
                self.start_background_unlock(ctx, key);
            }
            ModalOutcome::SubmitInitVault(key) => {
                if let ActiveModal::InitVault { busy, error, .. } = &mut modal {
                    *busy = true;
                    *error = None;
                }
                self.modal = Some(modal);
                self.start_background_init_vault(ctx, key);
            }
            ModalOutcome::SubmitNewCollection(_)
            | ModalOutcome::SubmitNewFolder { .. }
            | ModalOutcome::SubmitNewRequest { .. }
            | ModalOutcome::SubmitNewEnvironment { .. } => {
                self.handle_create_modal_outcome(modal, outcome);
            }
            ModalOutcome::ConfirmResetVault => {
                self.handle_confirm_reset_vault_modal(ctx, modal);
            }
            ModalOutcome::ConfirmDeleteWithMode(target, mode) => match target {
                DeleteTarget::Collection(id) => self.execute_delete_collection(id),
                DeleteTarget::Folder(col_id, folder_id) => {
                    self.execute_delete_folder(col_id, folder_id, mode)
                }
                DeleteTarget::Request(col_id, req_id) => {
                    self.execute_delete_request(col_id, req_id, mode)
                }
                DeleteTarget::NamedEnvironment(col_id, env_id) => {
                    self.delete_named_environment_and_fallback(col_id, env_id)
                }
            },
            ModalOutcome::SubmitMoveItem {
                source_collection_id,
                node,
                destination,
                mode,
            } => {
                if let Err(err) =
                    self.execute_move_item(source_collection_id, node, destination, mode)
                {
                    if let ActiveModal::MoveItem { error, .. } = &mut modal {
                        *error = Some(err);
                    }
                    self.modal = Some(modal);
                }
            }
            ModalOutcome::ConfirmCleanupBrokenTests(collection_id) => {
                if let Err(err) = self.execute_cleanup_broken_tests(collection_id) {
                    if let ActiveModal::CleanupBrokenTests { error, .. } = &mut modal {
                        *error = Some(err);
                    }
                    self.modal = Some(modal);
                }
            }
            ModalOutcome::JumpToItem(item) => {
                self.controller.select_item(item);
            }
            ModalOutcome::SaveAndCloseTab(item) => {
                if self.save_draft_for_item(item) {
                    self.controller.close_tab(item);
                }
            }
            ModalOutcome::DiscardAndCloseTab(item) => {
                self.controller.close_tab_discarding(item);
                self.editor_view.zeroize_and_clear_secrets();
                self.status_message = Some("Closed tab and discarded unsaved changes.".to_owned());
            }
            ModalOutcome::SubmitImportCurl {
                target_collection_id,
                parent_folder_id,
                command,
            } => {
                crate::views::modals::clear_sensitive_modal_text_states(ctx);
                self.handle_import_curl_submit(
                    modal,
                    target_collection_id,
                    parent_folder_id,
                    &command,
                );
            }
            ModalOutcome::SubmitImportOpenApi { overrides } => {
                self.handle_import_openapi_submit(modal, overrides);
            }
            ModalOutcome::SubmitExportCollection {
                collection_id,
                include_named_environments,
            } => self.handle_export_collection_submit(
                modal,
                collection_id,
                include_named_environments,
            ),
            ModalOutcome::CopyCurlPreview(command) => {
                ctx.copy_text(command.as_str().to_owned());
                modal.zeroize_secrets();
                self.status_message = Some("Copied cURL command to clipboard.".to_owned());
            }
            ModalOutcome::OpenCheckForUpdates
            | ModalOutcome::StartUpdateCheck
            | ModalOutcome::OpenReleaseUrl(_)
            | ModalOutcome::CopyReleaseUrl(_) => {
                self.handle_update_modal_outcome(ctx, modal, outcome);
            }
            ModalOutcome::SaveSettings { .. } => {
                self.handle_save_settings_modal(modal, outcome);
            }
        }
    }

    fn handle_create_modal_outcome(&mut self, mut modal: ActiveModal, outcome: ModalOutcome) {
        match outcome {
            ModalOutcome::SubmitNewCollection(name) => {
                match self
                    .runtime
                    .block_on(self.controller.create_collection(name))
                {
                    Ok(_) => self.status_message = Some("Collection created.".to_owned()),
                    Err(err) => {
                        if let ActiveModal::NewCollection { error, .. } = &mut modal {
                            *error = Some(err.to_string());
                        }
                        self.modal = Some(modal);
                    }
                }
            }
            ModalOutcome::SubmitNewFolder {
                collection_id,
                parent_folder_id,
                name,
            } => {
                match self.runtime.block_on(self.controller.create_folder(
                    collection_id,
                    parent_folder_id,
                    name,
                )) {
                    Ok(_) => self.status_message = Some("Folder created.".to_owned()),
                    Err(err) => {
                        if let ActiveModal::NewFolder { error, .. } = &mut modal {
                            *error = Some(err.to_string());
                        }
                        self.modal = Some(modal);
                    }
                }
            }
            ModalOutcome::SubmitNewRequest {
                collection_id,
                parent_folder_id,
                name,
                method,
                url,
            } => {
                match self.runtime.block_on(self.controller.create_request(
                    collection_id,
                    parent_folder_id,
                    name,
                    method,
                    url,
                )) {
                    Ok(_) => self.status_message = Some("Request created.".to_owned()),
                    Err(err) => {
                        if let ActiveModal::NewRequest { error, .. } = &mut modal {
                            *error = Some(err.to_string());
                        }
                        self.modal = Some(modal);
                    }
                }
            }
            ModalOutcome::SubmitNewEnvironment {
                collection_id,
                name,
            } => {
                match self.runtime.block_on(
                    self.controller
                        .create_named_environment(collection_id, name),
                ) {
                    Ok(env_id) => {
                        self.editor_view
                            .selected_named_env
                            .insert(collection_id, env_id);
                        self.status_message = Some("Named environment created.".to_owned());
                    }
                    Err(err) => {
                        if let ActiveModal::NewEnvironment { error, .. } = &mut modal {
                            *error = Some(err.to_string());
                        }
                        self.modal = Some(modal);
                    }
                }
            }
            _ => unreachable!("handle_create_modal_outcome called with non-create outcome"),
        }
    }

    fn handle_confirm_reset_vault_modal(&mut self, ctx: &egui::Context, mut modal: ActiveModal) {
        self.abort_all_in_flight();
        if let Some(prev) = self.pending_oauth2_op.take() {
            prev.abort_handle.abort();
        }
        match self
            .runtime
            .block_on(self.controller.reset_vault_and_clear_secrets())
        {
            Ok(summary) => {
                self.editor_view.zeroize_and_clear_secrets();
                self.response_view.clear_cache();
                crate::views::modals::clear_sensitive_modal_text_states(ctx);
                self.status_message = Some(format!(
                    "Vault reset: cleared {} env secret(s) and {} auth secret(s) across {} collection(s).",
                    summary.env_secrets_cleared,
                    summary.auth_secrets_cleared,
                    summary.collections_updated
                ));
            }
            Err(err) => {
                if let ActiveModal::ConfirmResetVault { error, .. } = &mut modal {
                    *error = Some(err.to_string());
                }
                self.modal = Some(modal);
            }
        }
    }

    fn handle_update_modal_outcome(
        &mut self,
        ctx: &egui::Context,
        mut modal: ActiveModal,
        outcome: ModalOutcome,
    ) {
        match outcome {
            ModalOutcome::OpenCheckForUpdates => {
                modal.zeroize_secrets();
                self.replace_modal(Some(ActiveModal::CheckForUpdates {
                    checking: true,
                    result: None,
                    status_note: None,
                }));
                self.start_update_check(ctx);
            }
            ModalOutcome::StartUpdateCheck => {
                if let ActiveModal::CheckForUpdates {
                    checking,
                    result,
                    status_note,
                } = &mut modal
                {
                    *checking = true;
                    *result = None;
                    *status_note = None;
                }
                self.modal = Some(modal);
                self.start_update_check(ctx);
            }
            ModalOutcome::OpenReleaseUrl(url) => {
                let note = match crate::update::open_release_url_in_browser(&url) {
                    Ok(()) => "Opened release page in your default browser.".to_owned(),
                    Err(err) => err,
                };
                if let ActiveModal::CheckForUpdates { status_note, .. } = &mut modal {
                    *status_note = Some(note);
                }
                self.modal = Some(modal);
            }
            ModalOutcome::CopyReleaseUrl(url) => {
                ctx.copy_text(url);
                if let ActiveModal::CheckForUpdates { status_note, .. } = &mut modal {
                    *status_note = Some("Copied release link to clipboard.".to_owned());
                }
                self.modal = Some(modal);
            }
            _ => unreachable!("handle_update_modal_outcome called with non-update outcome"),
        }
    }

    fn handle_save_settings_modal(&mut self, mut modal: ActiveModal, outcome: ModalOutcome) {
        let ModalOutcome::SaveSettings {
            reopen_last_workspace,
            remember_recent_workspaces,
            max_recent_workspaces,
            persist_search_history,
            max_search_history,
            inline_preview_limit_kib,
            trace_body_limit_kib,
            default_proxy_mode,
            default_proxy_url,
            default_no_proxy,
            clear_recent,
            clear_search,
        } = outcome
        else {
            unreachable!("handle_save_settings_modal called with non-SaveSettings outcome");
        };

        if let Err(err) = AppConfig::validate_proxy_settings(
            default_proxy_mode,
            &default_proxy_url,
            &default_no_proxy,
        ) {
            if let ActiveModal::Settings { error, .. } = &mut modal {
                *error = Some(err);
            }
            self.modal = Some(modal);
            return;
        }
        self.app_config.reopen_last_workspace = reopen_last_workspace;
        self.app_config.remember_recent_workspaces = remember_recent_workspaces;
        self.app_config.max_recent_workspaces = max_recent_workspaces;
        self.app_config.persist_search_history = persist_search_history;
        self.app_config.max_search_history = max_search_history;
        self.app_config.inline_preview_limit_kib = inline_preview_limit_kib;
        self.app_config.trace_body_limit_kib = trace_body_limit_kib;
        self.app_config.default_proxy_mode = default_proxy_mode;
        self.app_config.default_proxy_url = default_proxy_url.trim().to_owned();
        self.app_config.default_no_proxy = default_no_proxy.trim().to_owned();
        if clear_recent {
            self.app_config.clear_recent_workspaces();
        }
        if clear_search {
            self.controller.clear_search_history();
            self.app_config.clear_search_history();
        }
        self.controller
            .set_search_history_limit(self.app_config.max_search_history);
        self.app_config
            .sync_search_history(self.controller.search_history());
        self.app_config.normalize_and_trim();
        self.app_config.save_default();
        self.response_view.set_limits(
            self.app_config.inline_preview_limit_bytes(),
            self.app_config.trace_body_limit_bytes(),
        );
        self.status_message = Some("Settings saved.".to_owned());
    }

    fn handle_import_curl_submit(
        &mut self,
        mut modal: ActiveModal,
        target_collection_id: Option<hopper_core::CollectionId>,
        parent_folder_id: Option<hopper_core::FolderId>,
        command: &str,
    ) {
        match parse_curl(command) {
            Ok(parsed) => {
                match self.runtime.block_on(self.controller.import_curl_request(
                    target_collection_id,
                    parent_folder_id,
                    parsed,
                )) {
                    Ok((_, _, warnings)) => {
                        modal.zeroize_secrets();
                        self.status_message = Some(if let Some(first) = warnings.first() {
                            format!("Imported cURL request ({first})")
                        } else {
                            "Imported cURL request.".to_owned()
                        });
                    }
                    Err(err) => {
                        if let ActiveModal::ImportCurl { error, .. } = &mut modal {
                            *error = Some(err.to_string());
                        }
                        self.modal = Some(modal);
                    }
                }
            }
            Err(err) => {
                if let ActiveModal::ImportCurl { error, .. } = &mut modal {
                    *error = Some(err.to_string());
                }
                self.modal = Some(modal);
            }
        }
    }

    fn handle_import_openapi_submit(
        &mut self,
        mut modal: ActiveModal,
        overrides: hopper_import::OpenApiImportOverrides,
    ) {
        let built = {
            let ActiveModal::ImportOpenApi { preview, .. } = &modal else {
                return;
            };
            let ep_count = preview.endpoint_count;
            preview
                .as_ref()
                .clone()
                .build_collection(&overrides)
                .map(|col| (col, ep_count))
        };

        match built {
            Ok((collection, ep_count)) => {
                let col_name = collection.name().to_owned();
                match self
                    .runtime
                    .block_on(self.controller.import_collection(collection))
                {
                    Ok(_) => {
                        self.status_message = Some(format!(
                            "Imported OpenAPI collection '{col_name}' ({ep_count} endpoint(s))."
                        ));
                    }
                    Err(err) => {
                        if let ActiveModal::ImportOpenApi { error, .. } = &mut modal {
                            *error = Some(err.to_string());
                        }
                        self.modal = Some(modal);
                    }
                }
            }
            Err(err) => {
                if let ActiveModal::ImportOpenApi { error, .. } = &mut modal {
                    *error = Some(err.to_string());
                }
                self.modal = Some(modal);
            }
        }
    }

    fn handle_export_collection_submit(
        &mut self,
        mut modal: ActiveModal,
        collection_id: hopper_core::CollectionId,
        include_named_environments: bool,
    ) {
        let Some(collection) = self.controller.find_collection(collection_id).cloned() else {
            self.error_banner = Some("Collection no longer exists.".to_owned());
            return;
        };
        match export_collection_secret_free(
            &collection,
            HopperExportOptions {
                include_named_environments,
            },
        ) {
            Ok((json, summary)) => {
                let filename = export_collection_filename(collection.name());
                if let Some(path) = rfd::FileDialog::new()
                    .set_title("Export Secret-Free Hopper Collection")
                    .set_file_name(&filename)
                    .save_file()
                {
                    match std::fs::write(&path, json) {
                        Ok(()) => {
                            let stripped =
                                summary.env_secrets_stripped + summary.auth_secrets_stripped;
                            let mut notes = vec![format!("{stripped} secret(s) stripped")];
                            if summary.file_paths_stripped > 0 {
                                notes.push(format!(
                                    "{} local file path(s) cleared",
                                    summary.file_paths_stripped
                                ));
                            }
                            self.status_message = Some(format!(
                                "Exported secret-free collection to {} ({}).",
                                path.display(),
                                notes.join(", ")
                            ));
                        }
                        Err(err) => {
                            if let ActiveModal::ExportCollection { error, .. } = &mut modal {
                                *error = Some(format!("Failed to write file: {err}"));
                            }
                            self.modal = Some(modal);
                        }
                    }
                }
            }
            Err(err) => {
                if let ActiveModal::ExportCollection { error, .. } = &mut modal {
                    *error = Some(err.to_string());
                }
                self.modal = Some(modal);
            }
        }
    }
}
