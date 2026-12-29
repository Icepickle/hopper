//! Modal dialogs for vault unlock/init, creating collections/folders/requests, import/export, and help.

use eframe::egui::{self, Color32};
use hopper_core::{CollectionId, EnvironmentId, FolderId, HttpMethod, RequestId};
use hopper_import::{CurlShell, OpenApiImportOverrides, OpenApiImportPreview};
use zeroize::{Zeroize, Zeroizing};

use crate::config::AppProxyMode;
use crate::state::SelectedItem;
use crate::update::{CURRENT_VERSION, GITHUB_RELEASES_PAGE_URL, UpdateCheckStatus};
use crate::views::method_label;

/// Identifies a workspace entity awaiting permanent deletion confirmation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeleteTarget {
    Collection(CollectionId),
    Folder(CollectionId, FolderId),
    Request(CollectionId, RequestId),
    NamedEnvironment(CollectionId, EnvironmentId),
}

const UNLOCK_KEY_INPUT_ID: &str = "modal_unlock_key_input";
const INIT_KEY_INPUT_ID: &str = "modal_init_key_input";
const INIT_CONFIRM_INPUT_ID: &str = "modal_init_confirm_input";
const IMPORT_CURL_INPUT_ID: &str = "modal_import_curl_input";

/// Clears cached `egui::Memory` `TextEditState` (undo/redo buffers) for sensitive modal inputs
/// so master keys or pasted cURL credentials do not linger in egui's undo history.
pub fn clear_sensitive_modal_text_states(ctx: &egui::Context) {
    ctx.memory_mut(|mem| {
        for key in [
            UNLOCK_KEY_INPUT_ID,
            INIT_KEY_INPUT_ID,
            INIT_CONFIRM_INPUT_ID,
            IMPORT_CURL_INPUT_ID,
        ] {
            mem.data
                .remove::<egui::text_edit::TextEditState>(egui::Id::unique(key));
        }
    });
}

/// Active modal dialog displayed over the main workspace.
#[derive(Debug)]
pub enum ActiveModal {
    UnlockVault {
        master_key: String,
        reveal: bool,
        busy: bool,
        focus_input: bool,
        error: Option<String>,
    },
    InitVault {
        master_key: String,
        confirm_key: String,
        reveal: bool,
        busy: bool,
        focus_input: bool,
        error: Option<String>,
        reason: Option<String>,
    },
    NewCollection {
        name: String,
        focus_input: bool,
        error: Option<String>,
    },
    NewFolder {
        collection_id: CollectionId,
        parent_folder_id: Option<FolderId>,
        name: String,
        focus_input: bool,
        error: Option<String>,
    },
    NewRequest {
        collection_id: CollectionId,
        parent_folder_id: Option<FolderId>,
        name: String,
        method: HttpMethod,
        url: String,
        focus_input: bool,
        error: Option<String>,
    },
    NewEnvironment {
        collection_id: CollectionId,
        name: String,
        focus_input: bool,
        error: Option<String>,
    },
    ConfirmResetVault {
        secret_count: usize,
        corrupted_vault: bool,
        error: Option<String>,
    },
    ConfirmDelete {
        target: DeleteTarget,
        entity_kind: &'static str,
        label: String,
    },
    ConfirmCloseDirtyTab {
        item: SelectedItem,
        label: String,
    },
    ImportCurl {
        target_collection_id: Option<CollectionId>,
        parent_folder_id: Option<FolderId>,
        command: String,
        focus_input: bool,
        error: Option<String>,
    },
    ImportOpenApi {
        preview: Box<OpenApiImportPreview>,
        collection_name: String,
        base_url: String,
        servers: Vec<(String, String)>,
        focus_input: bool,
        error: Option<String>,
    },
    ExportCollection {
        collection_id: CollectionId,
        collection_name: String,
        include_named_environments: bool,
        error: Option<String>,
    },
    PreviewCurl {
        request_name: String,
        shell: CurlShell,
        posix: String,
        powershell: String,
        cmd: String,
        editable_command: String,
        warnings: Vec<String>,
    },
    Settings {
        reopen_last_workspace: bool,
        remember_recent_workspaces: bool,
        max_recent_workspaces: usize,
        persist_search_history: bool,
        max_search_history: usize,
        inline_preview_limit_kib: usize,
        trace_body_limit_kib: usize,
        default_proxy_mode: AppProxyMode,
        default_proxy_url: String,
        default_no_proxy: String,
        recent_count: usize,
        search_history_count: usize,
        clear_recent_requested: bool,
        clear_search_requested: bool,
        error: Option<String>,
    },
    CheckForUpdates {
        checking: bool,
        result: Option<Result<UpdateCheckStatus, String>>,
        status_note: Option<String>,
    },
    Help,
}

impl ActiveModal {
    /// Zeroizes any sensitive master-key or pasted cURL buffers before dropping the modal.
    pub fn zeroize_secrets(&mut self) {
        match self {
            Self::UnlockVault { master_key, .. } => master_key.zeroize(),
            Self::InitVault {
                master_key,
                confirm_key,
                ..
            } => {
                master_key.zeroize();
                confirm_key.zeroize();
            }
            Self::ImportCurl { command, .. } => command.zeroize(),
            Self::PreviewCurl {
                editable_command, ..
            } => editable_command.zeroize(),
            _ => {}
        }
    }
}

impl Drop for ActiveModal {
    fn drop(&mut self) {
        self.zeroize_secrets();
    }
}

/// Outcome returned from rendering a modal frame.
pub enum ModalOutcome {
    KeepOpen,
    Close,
    SubmitUnlock(Zeroizing<String>),
    SubmitInitVault(Zeroizing<String>),
    SubmitNewCollection(String),
    SubmitNewFolder {
        collection_id: CollectionId,
        parent_folder_id: Option<FolderId>,
        name: String,
    },
    SubmitNewRequest {
        collection_id: CollectionId,
        parent_folder_id: Option<FolderId>,
        name: String,
        method: HttpMethod,
        url: String,
    },
    SubmitNewEnvironment {
        collection_id: CollectionId,
        name: String,
    },
    ConfirmResetVault,
    ConfirmDelete(DeleteTarget),
    SaveAndCloseTab(SelectedItem),
    DiscardAndCloseTab(SelectedItem),
    SubmitImportCurl {
        target_collection_id: Option<CollectionId>,
        parent_folder_id: Option<FolderId>,
        command: Zeroizing<String>,
    },
    SubmitImportOpenApi {
        overrides: OpenApiImportOverrides,
    },
    SubmitExportCollection {
        collection_id: CollectionId,
        include_named_environments: bool,
    },
    CopyCurlPreview(Zeroizing<String>),
    OpenCheckForUpdates,
    StartUpdateCheck,
    OpenReleaseUrl(String),
    CopyReleaseUrl(String),
    SaveSettings {
        reopen_last_workspace: bool,
        remember_recent_workspaces: bool,
        max_recent_workspaces: usize,
        persist_search_history: bool,
        max_search_history: usize,
        inline_preview_limit_kib: usize,
        trace_body_limit_kib: usize,
        default_proxy_mode: AppProxyMode,
        default_proxy_url: String,
        default_no_proxy: String,
        clear_recent: bool,
        clear_search: bool,
    },
}

/// Renders a centered input-blocking modal dialog with a dimmed backdrop so background controls
/// cannot be clicked while the dialog is open. When `allow_esc` is `true`, pressing `Escape`
/// automatically closes the dialog if no other action was emitted.
fn show_modal_dialog(
    ctx: &egui::Context,
    id: &'static str,
    title: &str,
    min_width: f32,
    allow_esc: bool,
    content: impl FnOnce(&mut egui::Ui) -> ModalOutcome,
) -> ModalOutcome {
    let resp = egui::Modal::new(egui::Id::unique(id))
        .backdrop_color(Color32::from_black_alpha(140))
        .show(ctx, |ui| {
            ui.set_min_width(min_width);
            ui.heading(title);
            ui.separator();
            ui.add_space(6.0);
            content(ui)
        });
    if allow_esc
        && matches!(resp.inner, ModalOutcome::KeepOpen)
        && ctx.input(|i| i.key_pressed(egui::Key::Escape))
    {
        ModalOutcome::Close
    } else {
        resp.inner
    }
}

/// Renders whichever [`ActiveModal`] is open, returning a [`ModalOutcome`].
pub fn render_modal(
    ctx: &egui::Context,
    modal: &mut ActiveModal,
    collections: &[(CollectionId, String)],
) -> ModalOutcome {
    match modal {
        ActiveModal::UnlockVault {
            master_key,
            reveal,
            busy,
            focus_input,
            error,
        } => render_unlock_modal(
            ctx,
            master_key,
            reveal,
            *busy,
            focus_input,
            error.as_deref(),
        ),
        ActiveModal::InitVault {
            master_key,
            confirm_key,
            reveal,
            busy,
            focus_input,
            error,
            reason,
        } => render_init_vault_modal(
            ctx,
            master_key,
            confirm_key,
            reveal,
            *busy,
            focus_input,
            error,
            reason.as_deref(),
        ),
        ActiveModal::NewCollection {
            name,
            focus_input,
            error,
        } => render_simple_name_modal(
            ctx,
            "modal_new_collection",
            "New Collection",
            "Collection name:",
            name,
            focus_input,
            error.as_deref(),
            ModalOutcome::SubmitNewCollection,
        ),
        ActiveModal::NewFolder {
            collection_id,
            parent_folder_id,
            name,
            focus_input,
            error,
        } => {
            let cid = *collection_id;
            let pid = *parent_folder_id;
            render_simple_name_modal(
                ctx,
                "modal_new_folder",
                "New Folder",
                "Folder name:",
                name,
                focus_input,
                error.as_deref(),
                |n| ModalOutcome::SubmitNewFolder {
                    collection_id: cid,
                    parent_folder_id: pid,
                    name: n,
                },
            )
        }
        ActiveModal::NewRequest {
            collection_id,
            parent_folder_id,
            name,
            method,
            url,
            focus_input,
            error,
        } => render_new_request_modal(
            ctx,
            *collection_id,
            *parent_folder_id,
            name,
            method,
            url,
            focus_input,
            error.as_deref(),
        ),
        ActiveModal::NewEnvironment {
            collection_id,
            name,
            focus_input,
            error,
        } => {
            let cid = *collection_id;
            render_simple_name_modal(
                ctx,
                "modal_new_env",
                "New Named Environment",
                "Environment name (e.g. Dev, QA, Prod):",
                name,
                focus_input,
                error.as_deref(),
                |n| ModalOutcome::SubmitNewEnvironment {
                    collection_id: cid,
                    name: n,
                },
            )
        }
        ActiveModal::ConfirmResetVault {
            secret_count,
            corrupted_vault,
            error,
        } => {
            render_confirm_reset_vault_modal(ctx, *secret_count, *corrupted_vault, error.as_deref())
        }
        ActiveModal::ImportCurl {
            target_collection_id,
            parent_folder_id,
            command,
            focus_input,
            error,
        } => render_import_curl_modal(
            ctx,
            collections,
            target_collection_id,
            *parent_folder_id,
            command,
            focus_input,
            error.as_deref(),
        ),
        ActiveModal::ImportOpenApi {
            preview,
            collection_name,
            base_url,
            servers,
            focus_input,
            error,
        } => render_import_openapi_modal(
            ctx,
            preview,
            collection_name,
            base_url,
            servers,
            focus_input,
            error.as_deref(),
        ),
        ActiveModal::ExportCollection {
            collection_id,
            collection_name,
            include_named_environments,
            error,
        } => render_export_collection_modal(
            ctx,
            *collection_id,
            collection_name,
            include_named_environments,
            error.as_deref(),
        ),
        ActiveModal::PreviewCurl {
            request_name,
            shell,
            posix,
            powershell,
            cmd,
            editable_command,
            warnings,
        } => render_preview_curl_modal(
            ctx,
            request_name,
            shell,
            posix,
            powershell,
            cmd,
            editable_command,
            warnings,
        ),
        ActiveModal::Settings {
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
            recent_count,
            search_history_count,
            clear_recent_requested,
            clear_search_requested,
            error,
        } => render_settings_modal(
            ctx,
            SettingsModalFields {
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
                recent_count: *recent_count,
                search_history_count: *search_history_count,
                clear_recent_requested,
                clear_search_requested,
                error,
            },
        ),
        ActiveModal::ConfirmDelete {
            target,
            entity_kind,
            label,
        } => render_confirm_delete_modal(ctx, *target, entity_kind, label),
        ActiveModal::ConfirmCloseDirtyTab { item, label } => {
            render_confirm_close_dirty_tab_modal(ctx, *item, label)
        }
        ActiveModal::CheckForUpdates {
            checking,
            result,
            status_note,
        } => {
            render_check_for_updates_modal(ctx, *checking, result.as_ref(), status_note.as_deref())
        }
        ActiveModal::Help => render_help_modal(ctx),
    }
}

fn render_unlock_modal(
    ctx: &egui::Context,
    master_key: &mut String,
    reveal: &mut bool,
    busy: bool,
    focus_input: &mut bool,
    error: Option<&str>,
) -> ModalOutcome {
    show_modal_dialog(
        ctx,
        "modal_unlock_vault",
        "Unlock Workspace Vault",
        360.0,
        !busy,
        |ui| {
            let mut outcome = ModalOutcome::KeepOpen;
            ui.label("This workspace contains an encrypted vault (vault.json).");
            ui.label(
                egui::RichText::new(
                    "Enter the runtime master key to unlock secrets and edits, or browse read-only.",
                )
                .small()
                .weak(),
            );
            ui.add_space(8.0);

            ui.add_enabled_ui(!busy, |ui| {
                ui.horizontal(|ui| {
                    let resp = ui.add(
                        egui::TextEdit::singleline(master_key)
                            .id(egui::Id::unique(UNLOCK_KEY_INPUT_ID))
                            .password(!*reveal)
                            .hint_text("Master key")
                            .desired_width(270.0),
                    );
                    if *focus_input {
                        resp.request_focus();
                        *focus_input = false;
                    }
                    if resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                        outcome = ModalOutcome::SubmitUnlock(Zeroizing::new(master_key.clone()));
                    }
                    ui.checkbox(reveal, "Show");
                });
            });

            if busy {
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label("Deriving key (Argon2id)...");
                });
            }

            render_modal_error(ui, error);

            ui.add_space(10.0);
            ui.horizontal(|ui| {
                if ui.add_enabled(!busy, egui::Button::new("Unlock")).clicked() {
                    outcome = ModalOutcome::SubmitUnlock(Zeroizing::new(master_key.clone()));
                }
                if ui
                    .add_enabled(!busy, egui::Button::new("Browse Locked (Read-Only)"))
                    .clicked()
                {
                    outcome = ModalOutcome::Close;
                }
            });
            outcome
        },
    )
}

#[allow(clippy::too_many_arguments)]
fn render_init_vault_modal(
    ctx: &egui::Context,
    master_key: &mut String,
    confirm_key: &mut String,
    reveal: &mut bool,
    busy: bool,
    focus_input: &mut bool,
    error: &mut Option<String>,
    reason: Option<&str>,
) -> ModalOutcome {
    show_modal_dialog(
        ctx,
        "modal_init_vault",
        "Initialize Workspace Master Key",
        380.0,
        !busy,
        |ui| {
            let mut outcome = ModalOutcome::KeepOpen;
            if let Some(msg) = reason {
                ui.label(egui::RichText::new(msg).strong());
                ui.add_space(4.0);
            }
            ui.label(
                egui::RichText::new(
                    "The master key encrypts secrets at rest and is never written to disk.",
                )
                .small()
                .weak(),
            );
            ui.add_space(8.0);

            let mut submit_requested = false;
            ui.add_enabled_ui(!busy, |ui| {
                egui::Grid::new("init_vault_grid")
                    .num_columns(2)
                    .spacing([8.0, 6.0])
                    .show(ui, |ui| {
                        ui.label("Master key:");
                        let key_resp = ui.add(
                            egui::TextEdit::singleline(master_key)
                                .id(egui::Id::unique(INIT_KEY_INPUT_ID))
                                .password(!*reveal)
                                .desired_width(240.0),
                        );
                        if *focus_input {
                            key_resp.request_focus();
                            *focus_input = false;
                        }
                        ui.end_row();

                        ui.label("Confirm key:");
                        let resp = ui.add(
                            egui::TextEdit::singleline(confirm_key)
                                .id(egui::Id::unique(INIT_CONFIRM_INPUT_ID))
                                .password(!*reveal)
                                .desired_width(240.0),
                        );
                        if resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                            submit_requested = true;
                        }
                        ui.end_row();
                    });

                ui.checkbox(reveal, "Show master key");
            });

            if busy {
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label("Initializing vault (Argon2id)...");
                });
            }

            render_modal_error(ui, error.as_deref());

            ui.add_space(10.0);
            ui.horizontal(|ui| {
                if ui
                    .add_enabled(!busy, egui::Button::new("Initialize & Unlock"))
                    .clicked()
                {
                    submit_requested = true;
                }
                if ui.add_enabled(!busy, egui::Button::new("Cancel")).clicked() {
                    outcome = ModalOutcome::Close;
                }
            });

            if submit_requested {
                if master_key.is_empty() {
                    *error = Some("Master key cannot be empty.".to_owned());
                } else if master_key != confirm_key {
                    *error = Some("Master keys do not match.".to_owned());
                } else {
                    outcome = ModalOutcome::SubmitInitVault(Zeroizing::new(master_key.clone()));
                }
            }
            outcome
        },
    )
}

#[allow(clippy::too_many_arguments)]
fn render_simple_name_modal(
    ctx: &egui::Context,
    id: &'static str,
    title: &str,
    prompt: &str,
    name: &mut String,
    focus_input: &mut bool,
    error: Option<&str>,
    on_submit: impl FnOnce(String) -> ModalOutcome,
) -> ModalOutcome {
    let mut on_submit = Some(on_submit);
    show_modal_dialog(ctx, id, title, 320.0, true, |ui| {
        let mut outcome = ModalOutcome::KeepOpen;
        ui.label(prompt);
        let resp = ui.text_edit_singleline(name);
        if *focus_input {
            resp.request_focus();
            *focus_input = false;
        }
        let mut submit = resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
        render_modal_error(ui, error);
        ui.add_space(8.0);
        ui.horizontal(|ui| {
            if ui.button("Create").clicked() {
                submit = true;
            }
            if ui.button("Cancel").clicked() {
                outcome = ModalOutcome::Close;
            }
        });
        if submit && let Some(f) = on_submit.take() {
            outcome = f(name.clone());
        }
        outcome
    })
}

#[allow(clippy::too_many_arguments)]
fn render_new_request_modal(
    ctx: &egui::Context,
    collection_id: CollectionId,
    parent_folder_id: Option<FolderId>,
    name: &mut String,
    method: &mut HttpMethod,
    url: &mut String,
    focus_input: &mut bool,
    error: Option<&str>,
) -> ModalOutcome {
    show_modal_dialog(
        ctx,
        "modal_new_request",
        "New HTTP Request",
        400.0,
        true,
        |ui| {
            let mut outcome = ModalOutcome::KeepOpen;
            let enter_pressed = ui.input(|i| i.key_pressed(egui::Key::Enter));
            let mut submit = false;

            egui::Grid::new("new_req_grid")
                .num_columns(2)
                .spacing([8.0, 6.0])
                .show(ui, |ui| {
                    ui.label("Name:");
                    let name_resp = ui.add(egui::TextEdit::singleline(name).desired_width(280.0));
                    if *focus_input {
                        name_resp.request_focus();
                        *focus_input = false;
                    }
                    if name_resp.lost_focus() && enter_pressed {
                        submit = true;
                    }
                    ui.end_row();

                    ui.label("Method:");
                    egui::ComboBox::from_id_salt("new_req_method")
                        .selected_text(method_label(method))
                        .show_ui(ui, |ui| {
                            for candidate in [
                                HttpMethod::Get,
                                HttpMethod::Post,
                                HttpMethod::Put,
                                HttpMethod::Patch,
                                HttpMethod::Delete,
                                HttpMethod::Head,
                                HttpMethod::Options,
                            ] {
                                let label = method_label(&candidate).to_owned();
                                ui.selectable_value(method, candidate, label);
                            }
                        });
                    ui.end_row();

                    ui.label("URL:");
                    let url_resp = ui.add(
                        egui::TextEdit::singleline(url)
                            .hint_text("{{base_url}}/endpoint or https://api.example.com")
                            .desired_width(280.0),
                    );
                    if url_resp.lost_focus() && enter_pressed {
                        submit = true;
                    }
                    ui.end_row();
                });

            render_modal_error(ui, error);
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                if ui.button("Create").clicked() {
                    submit = true;
                }
                if ui.button("Cancel").clicked() {
                    outcome = ModalOutcome::Close;
                }
            });
            if submit {
                outcome = ModalOutcome::SubmitNewRequest {
                    collection_id,
                    parent_folder_id,
                    name: name.clone(),
                    method: method.clone(),
                    url: url.clone(),
                };
            }
            outcome
        },
    )
}

fn render_confirm_reset_vault_modal(
    ctx: &egui::Context,
    secret_count: usize,
    corrupted_vault: bool,
    error: Option<&str>,
) -> ModalOutcome {
    show_modal_dialog(
        ctx,
        "modal_confirm_reset_vault",
        "Reset Vault & Clear Unreadable Secrets",
        420.0,
        true,
        |ui| {
            let mut outcome = ModalOutcome::KeepOpen;
            let heading = if corrupted_vault {
                "vault.json is corrupted or unreadable."
            } else {
                "This will permanently clear stored encrypted secret values."
            };
            ui.label(
                egui::RichText::new(heading)
                    .color(Color32::from_rgb(255, 167, 38))
                    .strong(),
            );
            ui.add_space(6.0);
            ui.label(format!(
                "• Deletes vault.json (if present) and clears {secret_count} stored secret value(s) to unset while keeping secret fields marked as secret."
            ));
            ui.label("• Keeps all collections, folders, requests, plain variables, and secret variable key names intact.");
            ui.label("• Use Validate on any request afterward to see which secret variables or auth credentials need to be re-entered.");
            render_modal_error(ui, error);
            ui.add_space(10.0);
            ui.horizontal(|ui| {
                if ui
                    .button(
                        egui::RichText::new("Reset Vault & Clear Secrets")
                            .color(Color32::from_rgb(239, 83, 80))
                            .strong(),
                    )
                    .clicked()
                {
                    outcome = ModalOutcome::ConfirmResetVault;
                }
                if ui.button("Cancel").clicked() {
                    outcome = ModalOutcome::Close;
                }
            });
            outcome
        },
    )
}

fn render_import_curl_modal(
    ctx: &egui::Context,
    collections: &[(CollectionId, String)],
    target_collection_id: &mut Option<CollectionId>,
    parent_folder_id: Option<FolderId>,
    command: &mut String,
    focus_input: &mut bool,
    error: Option<&str>,
) -> ModalOutcome {
    show_modal_dialog(
        ctx,
        "modal_import_curl",
        "Import cURL Command",
        480.0,
        true,
        |ui| {
            let mut outcome = ModalOutcome::KeepOpen;
            if parent_folder_id.is_none() {
                ui.horizontal(|ui| {
                    ui.label("Target collection:");
                    let selected_name = target_collection_id
                        .and_then(|id| {
                            collections
                                .iter()
                                .find(|(cid, _)| *cid == id)
                                .map(|(_, n)| n.as_str())
                        })
                        .unwrap_or("New collection (Imported cURL)");
                    egui::ComboBox::from_id_salt("import_curl_target_col")
                        .selected_text(selected_name)
                        .width(240.0)
                        .show_ui(ui, |ui| {
                            ui.selectable_value(
                                target_collection_id,
                                None,
                                "New collection (Imported cURL)",
                            );
                            for (cid, cname) in collections {
                                ui.selectable_value(target_collection_id, Some(*cid), cname);
                            }
                        });
                });
                ui.add_space(6.0);
            }

            ui.label("Paste a POSIX curl command (e.g., from DevTools or API docs):");
            let resp = ui.add(
                egui::TextEdit::multiline(command)
                    .id(egui::Id::unique(IMPORT_CURL_INPUT_ID))
                    .code_editor()
                    .desired_rows(6)
                    .desired_width(460.0)
                    .hint_text("curl -X POST 'https://api.example.com/v1/items' -H 'Content-Type: application/json' -d '{\"name\":\"demo\"}'"),
            );
            if *focus_input {
                resp.request_focus();
                *focus_input = false;
            }
            ui.add_space(4.0);
            ui.label(
            egui::RichText::new(
                "Security: literal Bearer tokens or Basic passwords are never saved in plaintext (encrypted if vault is unlocked, otherwise left unset as a secret placeholder).",
            )
            .small()
            .weak(),
        );
            render_modal_error(ui, error);
            ui.add_space(10.0);
            ui.horizontal(|ui| {
                if ui.button("Import Request").clicked() {
                    outcome = ModalOutcome::SubmitImportCurl {
                        target_collection_id: *target_collection_id,
                        parent_folder_id,
                        command: Zeroizing::new(command.clone()),
                    };
                }
                if ui.button("Cancel").clicked() {
                    outcome = ModalOutcome::Close;
                }
            });
            outcome
        },
    )
}

fn render_import_openapi_modal(
    ctx: &egui::Context,
    preview: &OpenApiImportPreview,
    collection_name: &mut String,
    base_url: &mut String,
    servers: &mut [(String, String)],
    focus_input: &mut bool,
    error: Option<&str>,
) -> ModalOutcome {
    show_modal_dialog(
        ctx,
        "modal_import_openapi",
        "Import OpenAPI / Swagger Specification",
        500.0,
        true,
        |ui| {
            let mut outcome = ModalOutcome::KeepOpen;
            ui.horizontal_wrapped(|ui| {
                ui.label(
                    egui::RichText::new(&preview.spec_version)
                        .monospace()
                        .strong(),
                );
                ui.separator();
                ui.label(format!("{} endpoint(s)", preview.endpoint_count));
                if !preview.tag_folders.is_empty() {
                    ui.separator();
                    ui.label(format!("{} tag folder(s)", preview.tag_folders.len()));
                }
            });
            ui.add_space(8.0);

            egui::Grid::new("import_openapi_meta")
                .num_columns(2)
                .spacing([8.0, 6.0])
                .show(ui, |ui| {
                    ui.label("Collection name:");
                    let name_resp =
                        ui.add(egui::TextEdit::singleline(collection_name).desired_width(340.0));
                    if *focus_input {
                        name_resp.request_focus();
                        *focus_input = false;
                    }
                    ui.end_row();

                    if servers.len() <= 1 {
                        ui.label("Base URL ({{base_url}}):");
                        ui.add(
                            egui::TextEdit::singleline(base_url)
                                .hint_text("https://api.example.com/v1")
                                .desired_width(340.0),
                        );
                        ui.end_row();
                    }
                });

            if servers.len() > 1 {
                ui.add_space(6.0);
                ui.label(
                    egui::RichText::new(
                        "Derived Named Environments (edit names or base_url values in-place):",
                    )
                    .small()
                    .strong(),
                );
                egui::ScrollArea::vertical()
                    .id_salt("openapi_servers_scroll")
                    .max_height(140.0)
                    .show(ui, |ui| {
                        for (idx, (env_name, env_url)) in servers.iter_mut().enumerate() {
                            ui.push_id(idx, |ui| {
                                ui.horizontal(|ui| {
                                    ui.add(
                                        egui::TextEdit::singleline(env_name)
                                            .hint_text("Env name")
                                            .desired_width(120.0),
                                    );
                                    ui.add(
                                        egui::TextEdit::singleline(env_url)
                                            .hint_text("https://...")
                                            .desired_width(320.0),
                                    );
                                });
                            });
                        }
                    });
            }

            ui.add_space(6.0);
            ui.label(
                egui::RichText::new(
                    "All imported requests use {{base_url}}/path so you can switch or adjust hosts without editing individual endpoints.",
                )
                .small()
                .weak(),
            );

            if !preview.warnings.is_empty() {
                ui.add_space(6.0);
                for warn in preview.warnings.iter().take(4) {
                    ui.label(
                        egui::RichText::new(format!("• {warn}"))
                            .small()
                            .color(Color32::from_rgb(255, 167, 38)),
                    );
                }
            }

            render_modal_error(ui, error);
            ui.add_space(10.0);
            ui.horizontal(|ui| {
                if ui.button("Import Collection").clicked() {
                    let overrides = if servers.len() > 1 {
                        OpenApiImportOverrides {
                            collection_name: Some(collection_name.clone()),
                            base_url_override: None,
                            server_overrides: servers.to_vec(),
                        }
                    } else {
                        OpenApiImportOverrides {
                            collection_name: Some(collection_name.clone()),
                            base_url_override: Some(base_url.clone()),
                            server_overrides: Vec::new(),
                        }
                    };
                    outcome = ModalOutcome::SubmitImportOpenApi { overrides };
                }
                if ui.button("Cancel").clicked() {
                    outcome = ModalOutcome::Close;
                }
            });
            outcome
        },
    )
}

fn render_export_collection_modal(
    ctx: &egui::Context,
    collection_id: CollectionId,
    collection_name: &str,
    include_named_environments: &mut bool,
    error: Option<&str>,
) -> ModalOutcome {
    show_modal_dialog(
        ctx,
        "modal_export_collection",
        "Export Secret-Free Collection",
        420.0,
        true,
        |ui| {
            let mut outcome = ModalOutcome::KeepOpen;
            ui.label(format!("Collection: {collection_name}"));
            ui.add_space(6.0);
            ui.label(
                egui::RichText::new(
                    "• All encrypted secret values (environment variables and auth credentials) are stripped to unset (None).",
                )
                .small(),
            );
            ui.label(
                egui::RichText::new(
                    "• Variable key names and secret auth slots remain intact so teammates' Validate flags exactly what to fill in.",
                )
                .small(),
            );
            ui.add_space(8.0);
            ui.checkbox(
                include_named_environments,
                "Include named environments (secret values still stripped)",
            );
            render_modal_error(ui, error);
            ui.add_space(10.0);
            ui.horizontal(|ui| {
                if ui.button("Export JSON...").clicked() {
                    outcome = ModalOutcome::SubmitExportCollection {
                        collection_id,
                        include_named_environments: *include_named_environments,
                    };
                }
                if ui.button("Cancel").clicked() {
                    outcome = ModalOutcome::Close;
                }
            });
            outcome
        },
    )
}

#[allow(clippy::too_many_arguments)]
fn render_preview_curl_modal(
    ctx: &egui::Context,
    request_name: &str,
    shell: &mut CurlShell,
    posix: &str,
    powershell: &str,
    cmd: &str,
    editable_command: &mut String,
    warnings: &[String],
) -> ModalOutcome {
    let max_body_height = (ctx.content_rect().height() - 140.0).max(200.0);
    show_modal_dialog(
        ctx,
        "modal_preview_curl",
        "Preview & Copy as cURL",
        560.0,
        true,
        |ui| {
            let mut outcome = ModalOutcome::KeepOpen;
            egui::ScrollArea::vertical()
                .max_height(max_body_height)
                .show(ui, |ui| {
                    ui.label(egui::RichText::new(format!("Request: {request_name}")).strong());
                    ui.add_space(6.0);

                    ui.horizontal_wrapped(|ui| {
                        ui.label("Target shell:");
                        for candidate in
                            [CurlShell::Posix, CurlShell::PowerShell, CurlShell::Cmd]
                        {
                            if ui
                                .selectable_label(*shell == candidate, candidate.label())
                                .clicked()
                                && *shell != candidate
                            {
                                *shell = candidate;
                                *editable_command = match candidate {
                                    CurlShell::Posix => posix.to_owned(),
                                    CurlShell::PowerShell => powershell.to_owned(),
                                    CurlShell::Cmd => cmd.to_owned(),
                                };
                            }
                        }
                    });

                    if !warnings.is_empty() {
                        ui.add_space(6.0);
                        egui::Frame::new()
                            .fill(Color32::from_rgba_unmultiplied(255, 167, 38, 22))
                            .stroke(egui::Stroke::new(1.0, Color32::from_rgb(255, 167, 38)))
                            .corner_radius(4.0)
                            .inner_margin(egui::Margin::same(8))
                            .show(ui, |ui| {
                                ui.label(
                                    egui::RichText::new(format!(
                                        "Pre-copy warnings ({})",
                                        warnings.len()
                                    ))
                                    .color(Color32::from_rgb(255, 167, 38))
                                    .small()
                                    .strong(),
                                );
                                for warn in warnings {
                                    ui.label(
                                        egui::RichText::new(format!("• {warn}"))
                                            .color(Color32::from_rgb(255, 193, 7))
                                            .small(),
                                    );
                                }
                            });
                    }

                    ui.add_space(6.0);
                    ui.label(
                        egui::RichText::new(
                            "Review or tweak the command before copying (edits here do not modify the saved request):",
                        )
                        .small()
                        .weak(),
                    );
                    egui::ScrollArea::vertical()
                        .id_salt("preview_curl_editor_scroll")
                        .max_height(220.0)
                        .show(ui, |ui| {
                            ui.add(
                                egui::TextEdit::multiline(editable_command)
                                    .code_editor()
                                    .desired_rows(7)
                                    .desired_width(530.0),
                            );
                        });
                });

            let generated_for_shell = match *shell {
                CurlShell::Posix => posix,
                CurlShell::PowerShell => powershell,
                CurlShell::Cmd => cmd,
            };

            ui.add_space(10.0);
            ui.horizontal(|ui| {
                if ui.button("Copy to Clipboard").clicked() {
                    outcome =
                        ModalOutcome::CopyCurlPreview(Zeroizing::new(editable_command.clone()));
                }
                if editable_command != generated_for_shell
                    && ui
                        .button("Reset")
                        .on_hover_text("Restore the generated command for this shell")
                        .clicked()
                {
                    *editable_command = generated_for_shell.to_owned();
                }
                if ui.button("Close").clicked() {
                    outcome = ModalOutcome::Close;
                }
            });
            outcome
        },
    )
}

struct SettingsModalFields<'a> {
    reopen_last_workspace: &'a mut bool,
    remember_recent_workspaces: &'a mut bool,
    max_recent_workspaces: &'a mut usize,
    persist_search_history: &'a mut bool,
    max_search_history: &'a mut usize,
    inline_preview_limit_kib: &'a mut usize,
    trace_body_limit_kib: &'a mut usize,
    default_proxy_mode: &'a mut AppProxyMode,
    default_proxy_url: &'a mut String,
    default_no_proxy: &'a mut String,
    recent_count: usize,
    search_history_count: usize,
    clear_recent_requested: &'a mut bool,
    clear_search_requested: &'a mut bool,
    error: &'a mut Option<String>,
}

fn render_settings_modal(ctx: &egui::Context, f: SettingsModalFields<'_>) -> ModalOutcome {
    let max_body_height = (ctx.content_rect().height() - 140.0).max(200.0);
    show_modal_dialog(
        ctx,
        "modal_settings",
        "Hopper Settings",
        460.0,
        true,
        |ui| {
            let mut outcome = ModalOutcome::KeepOpen;

            egui::ScrollArea::vertical()
                .max_height(max_body_height)
                .show(ui, |ui| {
                    ui.label(egui::RichText::new("Startup & History Privacy").strong());
                    ui.add_space(4.0);
                    if !*f.remember_recent_workspaces {
                        *f.reopen_last_workspace = false;
                    }
                    ui.add_enabled(
                        *f.remember_recent_workspaces,
                        egui::Checkbox::new(
                            f.reopen_last_workspace,
                            "Reopen last workspace folder automatically on startup",
                        ),
                    )
                    .on_disabled_hover_text(
                        "Enable 'Remember recent workspaces' to allow reopening the last workspace on startup.",
                    );

                    ui.horizontal_wrapped(|ui| {
                        ui.checkbox(f.remember_recent_workspaces, "Remember recent workspaces");
                        ui.add_enabled(
                            *f.remember_recent_workspaces,
                            egui::DragValue::new(f.max_recent_workspaces)
                                .range(1..=50)
                                .prefix("Max: "),
                        );
                        let effective_recent = if *f.clear_recent_requested {
                            0
                        } else {
                            f.recent_count
                        };
                        if ui
                            .add_enabled(
                                effective_recent > 0,
                                egui::Button::new(format!("Clear Recent ({effective_recent})"))
                                    .small(),
                            )
                            .clicked()
                        {
                            *f.clear_recent_requested = true;
                        }
                    });

                    ui.horizontal_wrapped(|ui| {
                        ui.checkbox(
                            f.persist_search_history,
                            "Persist recent search queries across restarts",
                        );
                        ui.add_enabled(
                            *f.persist_search_history,
                            egui::DragValue::new(f.max_search_history)
                                .range(1..=50)
                                .prefix("Max: "),
                        );
                        let effective_search = if *f.clear_search_requested {
                            0
                        } else {
                            f.search_history_count
                        };
                        if ui
                            .add_enabled(
                                effective_search > 0,
                                egui::Button::new(format!("Clear Searches ({effective_search})"))
                                    .small(),
                            )
                            .clicked()
                        {
                            *f.clear_search_requested = true;
                        }
                    });

                    ui.add_space(8.0);
                    ui.separator();
                    ui.label(egui::RichText::new("Response & Trace Limits").strong());
                    ui.add_space(4.0);

                    egui::Grid::new("settings_limits_grid")
                        .num_columns(2)
                        .spacing([12.0, 6.0])
                        .show(ui, |ui| {
                            ui.label("Inline response preview cap:");
                            ui.add(
                                egui::DragValue::new(f.inline_preview_limit_kib)
                                    .range(16..=4096)
                                    .suffix(" KiB"),
                            );
                            ui.end_row();

                            ui.label("Exported trace body cap:");
                            ui.add(
                                egui::DragValue::new(f.trace_body_limit_kib)
                                    .range(4..=1024)
                                    .suffix(" KiB"),
                            );
                            ui.end_row();
                        });

                    ui.add_space(8.0);
                    ui.separator();
                    ui.label(egui::RichText::new("Network & Default Proxy (Non-Secret)").strong());
                    ui.add_space(4.0);

                    let prev_mode = *f.default_proxy_mode;
                    egui::Grid::new("settings_proxy_grid")
                        .num_columns(2)
                        .spacing([12.0, 6.0])
                        .show(ui, |ui| {
                            ui.label("Default proxy mode:");
                            let mode_label = match *f.default_proxy_mode {
                                AppProxyMode::Direct => "Direct (No Proxy)",
                                AppProxyMode::SystemEnv => {
                                    "System Environment (HTTP_PROXY / ALL_PROXY)"
                                }
                                AppProxyMode::Manual => "Manual (Unauthenticated)",
                            };
                            egui::ComboBox::from_id_salt("settings_proxy_mode_combo")
                                .selected_text(mode_label)
                                .show_ui(ui, |ui| {
                                    ui.selectable_value(
                                        f.default_proxy_mode,
                                        AppProxyMode::Direct,
                                        "Direct (No Proxy)",
                                    );
                                    ui.selectable_value(
                                        f.default_proxy_mode,
                                        AppProxyMode::SystemEnv,
                                        "System Environment (HTTP_PROXY / ALL_PROXY)",
                                    );
                                    ui.selectable_value(
                                        f.default_proxy_mode,
                                        AppProxyMode::Manual,
                                        "Manual (Unauthenticated)",
                                    );
                                });
                            ui.end_row();

                            if *f.default_proxy_mode == AppProxyMode::Manual {
                                ui.label("Proxy URL:");
                                ui.add(
                                    egui::TextEdit::singleline(f.default_proxy_url)
                                        .hint_text(
                                            "http://127.0.0.1:8080 or socks5://127.0.0.1:1080",
                                        )
                                        .desired_width(280.0),
                                );
                                ui.end_row();

                                ui.label("Bypass (NO_PROXY):");
                                ui.add(
                                    egui::TextEdit::singleline(f.default_no_proxy)
                                        .hint_text("localhost, 127.0.0.1, .local")
                                        .desired_width(280.0),
                                );
                                ui.end_row();
                            }
                        });
                    if *f.default_proxy_mode != prev_mode
                        && *f.default_proxy_mode != AppProxyMode::Manual
                    {
                        // Clear stale hidden Manual proxy error when switching away from Manual.
                        *f.error = None;
                    }

                    ui.label(
                        egui::RichText::new(
                            "Need proxy authentication? Configure a Collection Proxy Override so passwords stay encrypted in your workspace vault.",
                        )
                        .small()
                        .weak(),
                    );

                    ui.add_space(6.0);
                    ui.label(
                        egui::RichText::new(
                            "Settings are saved as non-secret JSON in your OS config folder. Secrets and master keys are never stored here.",
                        )
                        .small()
                        .weak(),
                    );
                });

            render_modal_error(ui, f.error.as_deref());

            ui.add_space(10.0);
            ui.horizontal(|ui| {
                if ui.button("Save Settings").clicked() {
                    outcome = ModalOutcome::SaveSettings {
                        reopen_last_workspace: *f.reopen_last_workspace,
                        remember_recent_workspaces: *f.remember_recent_workspaces,
                        max_recent_workspaces: *f.max_recent_workspaces,
                        persist_search_history: *f.persist_search_history,
                        max_search_history: *f.max_search_history,
                        inline_preview_limit_kib: *f.inline_preview_limit_kib,
                        trace_body_limit_kib: *f.trace_body_limit_kib,
                        default_proxy_mode: *f.default_proxy_mode,
                        default_proxy_url: if *f.default_proxy_mode == AppProxyMode::Manual {
                            f.default_proxy_url.clone()
                        } else {
                            String::new()
                        },
                        default_no_proxy: f.default_no_proxy.clone(),
                        clear_recent: *f.clear_recent_requested,
                        clear_search: *f.clear_search_requested,
                    };
                }
                if ui.button("Cancel").clicked() {
                    outcome = ModalOutcome::Close;
                }
            });
            outcome
        },
    )
}

fn render_confirm_delete_modal(
    ctx: &egui::Context,
    target: DeleteTarget,
    entity_kind: &str,
    label: &str,
) -> ModalOutcome {
    show_modal_dialog(
        ctx,
        "modal_confirm_delete",
        &format!("Delete {entity_kind}?"),
        380.0,
        true,
        |ui| {
            let mut outcome = ModalOutcome::KeepOpen;
            ui.label(format!(
                "Permanently delete {entity_kind} \"{label}\" from this workspace?"
            ));
            ui.add_space(4.0);
            ui.label(
                egui::RichText::new("This action immediately updates disk and cannot be undone.")
                    .color(Color32::from_rgb(255, 167, 38))
                    .small(),
            );
            ui.add_space(10.0);
            ui.horizontal(|ui| {
                if ui
                    .button(
                        egui::RichText::new(format!("Delete {entity_kind}"))
                            .color(Color32::from_rgb(239, 83, 80))
                            .strong(),
                    )
                    .clicked()
                {
                    outcome = ModalOutcome::ConfirmDelete(target);
                }
                if ui.button("Cancel").clicked() {
                    outcome = ModalOutcome::Close;
                }
            });
            outcome
        },
    )
}

fn render_confirm_close_dirty_tab_modal(
    ctx: &egui::Context,
    item: SelectedItem,
    label: &str,
) -> ModalOutcome {
    show_modal_dialog(
        ctx,
        "modal_confirm_close_dirty",
        "Unsaved Changes",
        400.0,
        true,
        |ui| {
            let mut outcome = ModalOutcome::KeepOpen;
            ui.label(format!(
                "\"{label}\" has unsaved changes. Save before closing this tab?"
            ));
            ui.add_space(10.0);
            ui.horizontal(|ui| {
                if ui.button("Save & Close").clicked() {
                    outcome = ModalOutcome::SaveAndCloseTab(item);
                }
                if ui
                    .button(
                        egui::RichText::new("Discard & Close")
                            .color(Color32::from_rgb(239, 83, 80)),
                    )
                    .clicked()
                {
                    outcome = ModalOutcome::DiscardAndCloseTab(item);
                }
                if ui.button("Cancel").clicked() {
                    outcome = ModalOutcome::Close;
                }
            });
            outcome
        },
    )
}

fn render_help_modal(ctx: &egui::Context) -> ModalOutcome {
    show_modal_dialog(
        ctx,
        "modal_help",
        "Hopper — Shortcuts & Quick Guide",
        440.0,
        true,
        |ui| {
            let mut outcome = ModalOutcome::KeepOpen;
            ui.label(egui::RichText::new("Keyboard Shortcuts").strong());
            egui::Grid::new("help_shortcuts")
                .num_columns(2)
                .spacing([16.0, 4.0])
                .show(ui, |ui| {
                    for (key, desc) in [
                        (
                            "Ctrl + P",
                            "Open Command Palette (jump, create, switch env)",
                        ),
                        ("Ctrl + O", "Open workspace folder"),
                        ("Ctrl + S", "Save current draft tab"),
                        ("Ctrl + Shift + S", "Save all modified tabs"),
                        ("Ctrl + Enter", "Send active HTTP request"),
                        ("Ctrl + K / Ctrl + F", "Focus collection tree search"),
                        ("Ctrl + L", "Lock workspace vault & clear tokens/secrets"),
                    ] {
                        ui.label(egui::RichText::new(key).monospace().strong());
                        ui.label(desc);
                        ui.end_row();
                    }
                });
            ui.separator();
            ui.label(egui::RichText::new("Templates & Cascading Environments").strong());
            ui.label("• Use {{var}} for required variables and {{?var}} for optional variables.");
            ui.label(
                "• Precedence: Collection Base -> Active Named Environment -> Folder Overrides.",
            );
            ui.label("• Request options (timeout_ms, verify_tls, follow_redirects, max_redirects) also accept {{?var}} templates.");
            ui.label("• Right-click items in the tree to create folders, requests, import cURL, or export collections.");
            ui.add_space(10.0);
            ui.horizontal(|ui| {
                if ui.button("Close").clicked() {
                    outcome = ModalOutcome::Close;
                }
                if ui
                    .button("Check for Updates...")
                    .on_hover_text("Manually check GitHub Releases (never runs automatically)")
                    .clicked()
                {
                    outcome = ModalOutcome::OpenCheckForUpdates;
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.label(
                        egui::RichText::new(format!("Hopper v{CURRENT_VERSION}"))
                            .small()
                            .weak(),
                    );
                });
            });
            outcome
        },
    )
}

fn render_check_for_updates_modal(
    ctx: &egui::Context,
    checking: bool,
    result: Option<&Result<UpdateCheckStatus, String>>,
    status_note: Option<&str>,
) -> ModalOutcome {
    show_modal_dialog(
        ctx,
        "modal_check_for_updates",
        "Check for Updates",
        460.0,
        true,
        |ui| {
            let mut outcome = ModalOutcome::KeepOpen;
            ui.label(
                egui::RichText::new(format!("Installed version: v{CURRENT_VERSION}")).strong(),
            );
            ui.label(
                egui::RichText::new(
                    "Hopper never checks for updates automatically. Checking sends a single HTTPS request to GitHub Releases.",
                )
                .small()
                .weak(),
            );
            ui.add_space(8.0);

            if checking {
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label("Checking GitHub Releases...");
                });
            } else if let Some(res) = result {
                match res {
                    Ok(UpdateCheckStatus::UpdateAvailable {
                        current_version,
                        latest_tag,
                        release_name,
                        release_url,
                    }) => {
                        ui.label(
                            egui::RichText::new(format!(
                                "Update available: {latest_tag} (you have v{current_version})"
                            ))
                            .strong()
                            .color(Color32::from_rgb(76, 175, 80)),
                        );
                        if let Some(name) = release_name
                            && name != latest_tag
                        {
                            ui.label(egui::RichText::new(name).small().weak());
                        }
                        ui.add_space(6.0);
                        ui.label(egui::RichText::new(release_url).monospace().small());
                        ui.add_space(6.0);
                        ui.horizontal_wrapped(|ui| {
                            if ui
                                .button("Open in Default Browser")
                                .on_hover_text(
                                    "Opens this GitHub release page in your operating system's default browser",
                                )
                                .clicked()
                            {
                                outcome = ModalOutcome::OpenReleaseUrl(release_url.clone());
                            }
                            if ui
                                .button("Copy Link")
                                .on_hover_text(
                                    "Copy the release URL so you can open it in any browser you prefer",
                                )
                                .clicked()
                            {
                                outcome = ModalOutcome::CopyReleaseUrl(release_url.clone());
                            }
                        });
                        ui.add_space(2.0);
                        ui.label(
                            egui::RichText::new(
                                "Note: \"Open in Default Browser\" launches your OS default browser. Use \"Copy Link\" to open it in a browser of your choice.",
                            )
                            .small()
                            .weak(),
                        );
                    }
                    Ok(UpdateCheckStatus::UpToDate {
                        current_version,
                        latest_tag,
                        release_url,
                    }) => {
                        ui.label(
                            egui::RichText::new(format!(
                                "You're up to date (v{current_version}; latest release: {latest_tag})."
                            ))
                            .color(Color32::from_rgb(76, 175, 80)),
                        );
                        ui.add_space(6.0);
                        ui.horizontal_wrapped(|ui| {
                            if ui
                                .button("Open Releases (Default Browser)")
                                .on_hover_text("Opens GitHub Releases in your OS default browser")
                                .clicked()
                            {
                                outcome = ModalOutcome::OpenReleaseUrl(release_url.clone());
                            }
                            if ui
                                .button("Copy Link")
                                .on_hover_text("Copy the GitHub Releases URL to your clipboard")
                                .clicked()
                            {
                                outcome = ModalOutcome::CopyReleaseUrl(release_url.clone());
                            }
                        });
                    }
                    Ok(UpdateCheckStatus::NoReleasesYet {
                        current_version,
                        releases_url,
                    }) => {
                        ui.label(format!(
                            "No published GitHub release was found yet (running v{current_version})."
                        ));
                        ui.add_space(6.0);
                        ui.horizontal_wrapped(|ui| {
                            if ui
                                .button("Open Releases (Default Browser)")
                                .on_hover_text("Opens GitHub Releases in your OS default browser")
                                .clicked()
                            {
                                outcome = ModalOutcome::OpenReleaseUrl(releases_url.clone());
                            }
                            if ui
                                .button("Copy Link")
                                .on_hover_text("Copy the GitHub Releases URL to your clipboard")
                                .clicked()
                            {
                                outcome = ModalOutcome::CopyReleaseUrl(releases_url.clone());
                            }
                        });
                    }
                    Err(err) => {
                        render_modal_error(ui, Some(err));
                        ui.add_space(6.0);
                        ui.horizontal_wrapped(|ui| {
                            if ui
                                .button("Copy Releases Link")
                                .on_hover_text("Copy the GitHub Releases URL to check manually")
                                .clicked()
                            {
                                outcome = ModalOutcome::CopyReleaseUrl(
                                    GITHUB_RELEASES_PAGE_URL.to_owned(),
                                );
                            }
                        });
                    }
                }
            } else {
                ui.label("Click \"Check Now\" to check GitHub Releases for a newer version.");
            }

            if let Some(note) = status_note {
                ui.add_space(4.0);
                ui.label(egui::RichText::new(note).small().weak());
            }

            ui.add_space(10.0);
            ui.horizontal(|ui| {
                if !checking {
                    let label = if result.is_some() {
                        "Check Again"
                    } else {
                        "Check Now"
                    };
                    if ui.button(label).clicked() {
                        outcome = ModalOutcome::StartUpdateCheck;
                    }
                }
                if ui.button("Close").clicked() {
                    outcome = ModalOutcome::Close;
                }
            });
            outcome
        },
    )
}

fn render_modal_error(ui: &mut egui::Ui, error: Option<&str>) {
    if let Some(err) = error {
        ui.add_space(4.0);
        ui.label(egui::RichText::new(err).color(Color32::from_rgb(239, 83, 80)));
    }
}
