//! Modal dialogs for vault unlock/init, CRUD, import/export, settings, help, and tree mutations.

mod crud;
mod import_export;
mod settings;
mod tree_ops;
mod vault;

use eframe::egui::{self, Color32};
use hopper_core::{
    BrokenTestRef, CleanupSummary, CollectionId, EnvironmentId, FolderId, HttpMethod,
    MoveDestination, MutationImpact, RequestId, TreeNodeRef,
};
use hopper_import::{CurlShell, OpenApiImportOverrides, OpenApiImportPreview};
use zeroize::{Zeroize, Zeroizing};

use crate::config::AppProxyMode;
use crate::state::{SelectedItem, TreeMutationMode, WorkspaceController};
use crate::update::UpdateCheckStatus;

pub use tree_ops::MoveDestinationOption;

/// Identifies a workspace entity awaiting permanent deletion confirmation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeleteTarget {
    Collection(CollectionId),
    Folder(CollectionId, FolderId),
    Request(CollectionId, RequestId),
    NamedEnvironment(CollectionId, EnvironmentId),
}

pub(super) const UNLOCK_KEY_INPUT_ID: &str = "modal_unlock_key_input";
pub(super) const INIT_KEY_INPUT_ID: &str = "modal_init_key_input";
pub(super) const INIT_CONFIRM_INPUT_ID: &str = "modal_init_confirm_input";
pub(super) const IMPORT_CURL_INPUT_ID: &str = "modal_import_curl_input";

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
        impact: Option<MutationImpact>,
    },
    MoveItem {
        source_collection_id: CollectionId,
        node: TreeNodeRef,
        item_label: String,
        destinations: Vec<MoveDestinationOption>,
        selected_dest: usize,
        cached_dest_idx: Option<usize>,
        impact: Option<Result<MutationImpact, String>>,
        has_dirty_drafts: bool,
        error: Option<String>,
    },
    CleanupBrokenTests {
        collection_id: CollectionId,
        collection_name: String,
        broken_refs: Vec<BrokenTestRef>,
        preview: CleanupSummary,
        error: Option<String>,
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
    ConfirmDeleteWithMode(DeleteTarget, TreeMutationMode),
    SubmitMoveItem {
        source_collection_id: CollectionId,
        node: TreeNodeRef,
        destination: MoveDestination,
        mode: TreeMutationMode,
    },
    ConfirmCleanupBrokenTests(CollectionId),
    JumpToItem(SelectedItem),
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
pub(super) fn show_modal_dialog(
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

pub(super) fn render_modal_error(ui: &mut egui::Ui, error: Option<&str>) {
    if let Some(err) = error {
        ui.add_space(4.0);
        ui.label(egui::RichText::new(err).color(Color32::from_rgb(239, 83, 80)));
    }
}

/// Renders whichever [`ActiveModal`] is open, returning a [`ModalOutcome`].
pub fn render_modal(
    ctx: &egui::Context,
    modal: &mut ActiveModal,
    controller: &WorkspaceController,
) -> ModalOutcome {
    let collections: Vec<(CollectionId, String)> = controller
        .collections()
        .iter()
        .map(|c| (c.id(), c.name().to_owned()))
        .collect();

    match modal {
        ActiveModal::UnlockVault {
            master_key,
            reveal,
            busy,
            focus_input,
            error,
        } => vault::render_unlock_modal(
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
        } => vault::render_init_vault_modal(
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
        } => crud::render_simple_name_modal(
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
            crud::render_simple_name_modal(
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
        } => crud::render_new_request_modal(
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
            crud::render_simple_name_modal(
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
        } => vault::render_confirm_reset_vault_modal(
            ctx,
            *secret_count,
            *corrupted_vault,
            error.as_deref(),
        ),
        ActiveModal::ImportCurl {
            target_collection_id,
            parent_folder_id,
            command,
            focus_input,
            error,
        } => import_export::render_import_curl_modal(
            ctx,
            &collections,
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
        } => import_export::render_import_openapi_modal(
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
        } => import_export::render_export_collection_modal(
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
        } => import_export::render_preview_curl_modal(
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
        } => settings::render_settings_modal(
            ctx,
            settings::SettingsModalFields {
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
            impact,
        } => crud::render_confirm_delete_modal(ctx, *target, entity_kind, label, impact.as_ref()),
        ActiveModal::MoveItem {
            source_collection_id,
            node,
            item_label,
            destinations,
            selected_dest,
            cached_dest_idx,
            impact,
            has_dirty_drafts,
            error,
        } => tree_ops::render_move_item_modal(
            ctx,
            controller,
            *source_collection_id,
            *node,
            item_label,
            destinations,
            selected_dest,
            cached_dest_idx,
            impact,
            *has_dirty_drafts,
            error.as_deref(),
        ),
        ActiveModal::CleanupBrokenTests {
            collection_id,
            collection_name,
            broken_refs,
            preview,
            error,
        } => tree_ops::render_cleanup_broken_tests_modal(
            ctx,
            *collection_id,
            collection_name,
            broken_refs,
            preview,
            error.as_deref(),
        ),
        ActiveModal::ConfirmCloseDirtyTab { item, label } => {
            crud::render_confirm_close_dirty_tab_modal(ctx, *item, label)
        }
        ActiveModal::CheckForUpdates {
            checking,
            result,
            status_note,
        } => settings::render_check_for_updates_modal(
            ctx,
            *checking,
            result.as_ref(),
            status_note.as_deref(),
        ),
        ActiveModal::Help => settings::render_help_modal(ctx),
    }
}
