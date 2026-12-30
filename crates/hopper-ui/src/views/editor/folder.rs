//! Folder editor view (name, inline environment overrides, cascading auth, request options).

use eframe::egui;
use hopper_core::{CollectionId, FolderId};

use crate::state::{EnvScope, SecretFieldKey, SelectedItem, WorkspaceController};
use crate::views::UiAction;

use super::auth::{OAuth2TokenUiInfo, render_auth_editor};
use super::env_table::{render_env_entries_table, snapshot_revealed_secrets};
use super::script::render_test_script_editor;
use super::{EditorAccess, EditorViewState, render_options_editor};

pub(super) fn render_folder_editor(
    ui: &mut egui::Ui,
    controller: &mut WorkspaceController,
    view_state: &mut EditorViewState,
    collection_id: CollectionId,
    folder_id: FolderId,
    oauth2_busy: bool,
    actions: &mut Vec<UiAction>,
) {
    let access = EditorAccess {
        writable: controller.vault_status().is_writable(),
        secrets_unlocked: controller.vault_status().secrets_unlocked(),
    };
    let writable = access.writable;
    let selected_item = SelectedItem::Folder {
        collection_id,
        folder_id,
    };
    let is_dirty = controller.is_item_dirty(selected_item);
    let dsl_diagnostics = controller.draft_script_diagnostics(selected_item);
    let auth_secret_key = SecretFieldKey::FolderAuth(collection_id, folder_id);
    let revealed_auth = controller.revealed_secret_text(&auth_secret_key);
    let oauth2_info = OAuth2TokenUiInfo {
        cached: controller.cached_oauth2_token_info(&auth_secret_key),
        busy: oauth2_busy,
    };
    let revealed_map = snapshot_revealed_secrets(controller);

    let Some(folder_name) = controller
        .find_collection(collection_id)
        .and_then(|c| c.find_folder(folder_id))
        .map(|f| f.name().to_owned())
    else {
        ui.label("Folder not found.");
        return;
    };

    ui.horizontal(|ui| {
        ui.heading(format!("Folder: {folder_name}"));
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if is_dirty && ui.button("Discard").clicked() {
                actions.push(UiAction::DiscardCurrent);
            }
            if ui
                .add_enabled(writable && is_dirty, egui::Button::new("Save"))
                .on_hover_text("Save folder & override edits (Ctrl+S)")
                .clicked()
            {
                actions.push(UiAction::SaveCurrent);
            }
        });
    });

    ui.add_space(6.0);

    let Some(draft) = controller.folder_draft_mut(folder_id) else {
        ui.label("Folder draft unavailable.");
        return;
    };

    ui.add_enabled_ui(writable, |ui| {
        ui.horizontal(|ui| {
            ui.label("Folder name:");
            ui.add(egui::TextEdit::singleline(&mut draft.name).desired_width(280.0));
        });
    });

    ui.add_space(6.0);

    egui::CollapsingHeader::new(format!(
        "Folder Environment Overrides ({})",
        draft.environment_overrides.len()
    ))
    .id_salt(("folder_env", folder_id))
    .default_open(true)
    .show(ui, |ui| {
        render_env_entries_table(
            ui,
            format!("folder_env_{folder_id}"),
            EnvScope::FolderOverride {
                collection_id,
                folder_id,
            },
            &mut draft.environment_overrides,
            &revealed_map,
            view_state,
            access,
            actions,
        );
    });

    egui::CollapsingHeader::new("Folder Authentication")
        .id_salt(("folder_auth", folder_id))
        .default_open(false)
        .show(ui, |ui| {
            render_auth_editor(
                ui,
                ("folder_auth_ed", folder_id),
                &mut draft.auth,
                true,
                access,
                &auth_secret_key,
                revealed_auth.as_ref(),
                &mut view_state.auth_secret_inputs,
                &mut view_state.oidc_issuer_inputs,
                &oauth2_info,
                actions,
            );
        });

    egui::CollapsingHeader::new("Folder Request Options")
        .id_salt(("folder_opts", folder_id))
        .default_open(false)
        .show(ui, |ui| {
            render_options_editor(
                ui,
                ("folder_opts_grid", folder_id),
                &mut draft.options,
                writable,
            );
        });

    let has_script = !draft.test_script.trim().is_empty();
    let dsl_title = if dsl_diagnostics.is_empty() {
        "Folder Test Script (DSL)".to_owned()
    } else {
        format!(
            "Folder Test Script (DSL — {} issue(s))",
            dsl_diagnostics.len()
        )
    };
    egui::CollapsingHeader::new(dsl_title)
        .id_salt(("folder_test_dsl", folder_id))
        .default_open(has_script || !dsl_diagnostics.is_empty())
        .show(ui, |ui| {
            render_test_script_editor(
                ui,
                ("folder_test_dsl_edit", folder_id),
                selected_item,
                &mut draft.test_script,
                &dsl_diagnostics,
                writable,
                actions,
            );
        });
}
