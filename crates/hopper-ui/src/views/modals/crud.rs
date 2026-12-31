//! Create, delete (with impact resolution), and dirty-tab close confirmation modals.

use eframe::egui::{self, Color32};
use hopper_core::{CollectionId, FolderId, HttpMethod, MutationImpact};

use crate::state::{SelectedItem, TreeMutationMode};
use crate::views::method_label;

use super::tree_ops::render_mutation_impact_panel;
use super::{DeleteTarget, ModalOutcome, render_modal_error, show_modal_dialog};

#[allow(clippy::too_many_arguments)]
pub(super) fn render_simple_name_modal(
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
pub(super) fn render_new_request_modal(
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

pub(super) fn render_confirm_delete_modal(
    ctx: &egui::Context,
    target: DeleteTarget,
    entity_kind: &str,
    label: &str,
    impact: Option<&MutationImpact>,
) -> ModalOutcome {
    let has_broken_tests = impact.is_some_and(MutationImpact::has_broken_tests);
    let min_width = if has_broken_tests { 480.0 } else { 380.0 };
    let source_col_id = match target {
        DeleteTarget::Collection(cid)
        | DeleteTarget::Folder(cid, _)
        | DeleteTarget::Request(cid, _)
        | DeleteTarget::NamedEnvironment(cid, _) => cid,
    };

    show_modal_dialog(
        ctx,
        "modal_confirm_delete",
        &format!("Delete {entity_kind}?"),
        min_width,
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

            if let Some(impact) = impact
                && !impact.is_empty()
            {
                ui.add_space(8.0);
                if let Some(jump_item) =
                    render_mutation_impact_panel(ui, source_col_id, impact, "delete_impact_scroll")
                {
                    outcome = ModalOutcome::JumpToItem(jump_item);
                }
            }

            ui.add_space(10.0);
            ui.horizontal_wrapped(|ui| {
                if has_broken_tests {
                    if ui.button("Cancel").clicked() {
                        outcome = ModalOutcome::Close;
                    }
                    if ui
                        .button(
                            egui::RichText::new("Force Delete (Mark Broken)")
                                .color(Color32::from_rgb(255, 167, 38))
                                .strong(),
                        )
                        .on_hover_text(
                            "Delete now and leave affected parent tests marked Inconclusive until edited or pruned",
                        )
                        .clicked()
                    {
                        outcome =
                            ModalOutcome::ConfirmDeleteWithMode(target, TreeMutationMode::Force);
                    }
                    if ui
                        .button(
                            egui::RichText::new("Delete & Prune Broken Tests")
                                .color(Color32::from_rgb(239, 83, 80))
                                .strong(),
                        )
                        .on_hover_text(
                            "Delete now and remove the broken parent test cases/entrypoints atomically",
                        )
                        .clicked()
                    {
                        outcome = ModalOutcome::ConfirmDeleteWithMode(
                            target,
                            TreeMutationMode::PruneBroken,
                        );
                    }
                } else {
                    if ui
                        .button(
                            egui::RichText::new(format!("Delete {entity_kind}"))
                                .color(Color32::from_rgb(239, 83, 80))
                                .strong(),
                        )
                        .clicked()
                    {
                        outcome =
                            ModalOutcome::ConfirmDeleteWithMode(target, TreeMutationMode::Strict);
                    }
                    if ui.button("Cancel").clicked() {
                        outcome = ModalOutcome::Close;
                    }
                }
            });
            outcome
        },
    )
}

pub(super) fn render_confirm_close_dirty_tab_modal(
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
