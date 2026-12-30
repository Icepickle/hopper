//! Move-item destination picker, live MutationImpact preview, and broken-test cleanup modals.

use eframe::egui::{self, Color32};
use hopper_core::{
    BrokenTestRef, CleanupSummary, CollectionId, FolderId, MoveDestination, MutationImpact,
    TreeNodeRef, TreeScope,
};

use crate::state::{SelectedItem, TreeMutationMode, WorkspaceController};

use super::{ModalOutcome, render_modal_error, show_modal_dialog};

/// A selectable target container inside [`super::ActiveModal::MoveItem`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MoveDestinationOption {
    pub label: String,
    pub collection_id: CollectionId,
    pub folder_id: Option<FolderId>,
}

/// Shared impact panel rendered by both Move and Delete confirmation modals.
/// Returns `Some(SelectedItem)` if the user clicked a Jump button next to a referencing test.
pub(super) fn render_mutation_impact_panel(
    ui: &mut egui::Ui,
    source_collection_id: CollectionId,
    impact: &MutationImpact,
    scroll_id: &'static str,
) -> Option<SelectedItem> {
    let mut jump_to = None;
    let warn_color = Color32::from_rgb(255, 167, 38);
    let err_color = Color32::from_rgb(239, 83, 80);

    egui::ScrollArea::vertical()
        .id_salt(scroll_id)
        .max_height(240.0)
        .show(ui, |ui| {
            if !impact.broken_test_refs.is_empty() {
                egui::Frame::new()
                    .fill(Color32::from_rgba_unmultiplied(239, 83, 80, 20))
                    .stroke(egui::Stroke::new(1.0, err_color))
                    .corner_radius(4.0)
                    .inner_margin(egui::Margin::same(8))
                    .show(ui, |ui| {
                        ui.label(
                            egui::RichText::new(format!(
                                "Affected parent tests ({} reference(s) will break):",
                                impact.broken_test_refs.len()
                            ))
                            .color(err_color)
                            .small()
                            .strong(),
                        );
                        ui.add_space(4.0);
                        for (idx, br) in impact.broken_test_refs.iter().enumerate() {
                            ui.push_id(("broken_ref_row", idx), |ui| {
                                ui.horizontal_wrapped(|ui| {
                                    let target_item = match br.owner_scope {
                                        TreeScope::Collection => {
                                            SelectedItem::Collection(source_collection_id)
                                        }
                                        TreeScope::Folder(fid) => SelectedItem::Folder {
                                            collection_id: source_collection_id,
                                            folder_id: fid,
                                        },
                                        TreeScope::Request(rid) => SelectedItem::Request {
                                            collection_id: source_collection_id,
                                            request_id: rid,
                                        },
                                    };
                                    let desc = match &br.case_name {
                                        Some(case_name) => {
                                            format!("• {} :: {case_name}", br.owner_label)
                                        }
                                        None => format!("• {} (top-level when)", br.owner_label),
                                    };
                                    ui.label(egui::RichText::new(desc).small().strong());
                                    if ui
                                        .small_button("Open")
                                        .on_hover_text("Jump to this tab to edit the test first")
                                        .clicked()
                                    {
                                        jump_to = Some(target_item);
                                    }
                                });
                            });
                        }
                        if !impact.prune_preview.is_empty() {
                            ui.add_space(4.0);
                            ui.label(
                                egui::RichText::new(format!(
                                    "'Prune Broken Tests' will remove {} case(s) and {} entrypoint(s):",
                                    impact.prune_preview.removed_cases.len(),
                                    impact.prune_preview.removed_entrypoints.len()
                                ))
                                .small()
                                .weak()
                                .strong(),
                            );
                            for (owner, case_name) in &impact.prune_preview.removed_cases {
                                ui.label(
                                    egui::RichText::new(format!("  - Case: {owner} :: {case_name}"))
                                        .monospace()
                                        .small()
                                        .weak(),
                                );
                            }
                            for ep in &impact.prune_preview.removed_entrypoints {
                                ui.label(
                                    egui::RichText::new(format!("  - Entrypoint: {ep}"))
                                        .monospace()
                                        .small()
                                        .weak(),
                                );
                            }
                        }
                    });
                ui.add_space(6.0);
            }

            if !impact.env_gaps.is_empty() || !impact.inheritance_changes.is_empty() {
                egui::Frame::new()
                    .fill(Color32::from_rgba_unmultiplied(255, 167, 38, 18))
                    .stroke(egui::Stroke::new(1.0, warn_color))
                    .corner_radius(4.0)
                    .inner_margin(egui::Margin::same(8))
                    .show(ui, |ui| {
                        ui.label(
                            egui::RichText::new(
                                "Environment & Inheritance Warnings (non-blocking)",
                            )
                            .color(warn_color)
                            .small()
                            .strong(),
                        );
                        ui.add_space(4.0);
                        for gap in &impact.env_gaps {
                            if !gap.lost_required.is_empty() {
                                ui.label(
                                    egui::RichText::new(format!(
                                        "• {} loses required vars: {}",
                                        gap.item_label,
                                        gap.lost_required
                                            .iter()
                                            .map(|v| format!("{{{{{v}}}}}"))
                                            .collect::<Vec<_>>()
                                            .join(", ")
                                    ))
                                    .small(),
                                );
                            }
                            if !gap.lost_optional.is_empty() {
                                ui.label(
                                    egui::RichText::new(format!(
                                        "• {} loses optional vars: {}",
                                        gap.item_label,
                                        gap.lost_optional
                                            .iter()
                                            .map(|v| format!("{{{{?{v}}}}}"))
                                            .collect::<Vec<_>>()
                                            .join(", ")
                                    ))
                                    .small()
                                    .weak(),
                                );
                            }
                        }
                        for change in &impact.inheritance_changes {
                            let mut parts = Vec::new();
                            if change.auth_changed {
                                parts.push("Auth");
                            }
                            if change.options_changed {
                                parts.push("Request Options");
                            }
                            if change.proxy_changed {
                                parts.push("Proxy");
                            }
                            if change.cookie_jar_changed {
                                parts.push("Cookie Jar");
                            }
                            ui.label(
                                egui::RichText::new(format!(
                                    "• {} inherited settings change: {}",
                                    change.item_label,
                                    parts.join(", ")
                                ))
                                .small(),
                            );
                        }
                    });
            }
        });

    jump_to
}

#[allow(clippy::too_many_arguments)]
pub(super) fn render_move_item_modal(
    ctx: &egui::Context,
    controller: &WorkspaceController,
    source_collection_id: CollectionId,
    node: TreeNodeRef,
    item_label: &str,
    destinations: &[MoveDestinationOption],
    selected_dest: &mut usize,
    cached_dest_idx: &mut Option<usize>,
    impact: &mut Option<Result<MutationImpact, String>>,
    has_dirty_drafts: bool,
    error: Option<&str>,
) -> ModalOutcome {
    if !destinations.is_empty() {
        *selected_dest = (*selected_dest).min(destinations.len() - 1);
        if *cached_dest_idx != Some(*selected_dest) {
            let opt = &destinations[*selected_dest];
            let dest = MoveDestination {
                collection_id: opt.collection_id,
                folder_id: opt.folder_id,
                index: None,
            };
            *impact = Some(
                controller
                    .analyze_move_item(source_collection_id, node, dest)
                    .map_err(|e| e.to_string()),
            );
            *cached_dest_idx = Some(*selected_dest);
        }
    }

    show_modal_dialog(
        ctx,
        "modal_move_item",
        &format!("Move {item_label}"),
        500.0,
        true,
        |ui| {
            let mut outcome = ModalOutcome::KeepOpen;
            if destinations.is_empty() {
                ui.label("No other destination folders or collections are available.");
                ui.add_space(10.0);
                if ui.button("Close").clicked() {
                    outcome = ModalOutcome::Close;
                }
                return outcome;
            }

            if has_dirty_drafts {
                ui.label(
                    egui::RichText::new(
                        "Save or discard unsaved changes in this item (or its children) before moving it.",
                    )
                    .color(Color32::from_rgb(255, 167, 38))
                    .strong(),
                );
                ui.add_space(6.0);
            }

            ui.horizontal(|ui| {
                ui.label("Destination:");
                let current_label = destinations[*selected_dest].label.as_str();
                egui::ComboBox::from_id_salt("move_item_dest_combo")
                    .selected_text(current_label)
                    .width(370.0)
                    .show_ui(ui, |ui| {
                        for (idx, opt) in destinations.iter().enumerate() {
                            ui.selectable_value(selected_dest, idx, &opt.label);
                        }
                    });
            });

            let mut has_broken_tests = false;
            let mut impact_error: Option<&str> = None;
            if let Some(res) = impact.as_ref() {
                match res {
                    Ok(imp) => {
                        has_broken_tests = imp.has_broken_tests();
                        if !imp.is_empty() {
                            ui.add_space(8.0);
                            if let Some(jump_item) = render_mutation_impact_panel(
                                ui,
                                source_collection_id,
                                imp,
                                "move_impact_scroll",
                            ) {
                                outcome = ModalOutcome::JumpToItem(jump_item);
                            }
                        } else {
                            ui.add_space(6.0);
                            ui.label(
                                egui::RichText::new(
                                    "No broken test references or lost environment variables detected.",
                                )
                                .color(Color32::from_rgb(76, 175, 80))
                                .small(),
                            );
                        }
                    }
                    Err(err) => {
                        impact_error = Some(err.as_str());
                    }
                }
            }

            render_modal_error(ui, error.or(impact_error));

            let can_submit = !has_dirty_drafts && impact_error.is_none();
            let chosen = &destinations[*selected_dest];
            let destination = MoveDestination {
                collection_id: chosen.collection_id,
                folder_id: chosen.folder_id,
                index: None,
            };

            ui.add_space(10.0);
            ui.horizontal_wrapped(|ui| {
                if has_broken_tests {
                    if ui.button("Cancel").clicked() {
                        outcome = ModalOutcome::Close;
                    }
                    if ui
                        .add_enabled(
                            can_submit,
                            egui::Button::new(
                                egui::RichText::new("Force Move (Mark Broken)")
                                    .color(Color32::from_rgb(255, 167, 38))
                                    .strong(),
                            ),
                        )
                        .clicked()
                    {
                        outcome = ModalOutcome::SubmitMoveItem {
                            source_collection_id,
                            node,
                            destination,
                            mode: TreeMutationMode::Force,
                        };
                    }
                    if ui
                        .add_enabled(
                            can_submit,
                            egui::Button::new(
                                egui::RichText::new("Move & Prune Broken Tests")
                                    .color(Color32::from_rgb(239, 83, 80))
                                    .strong(),
                            ),
                        )
                        .clicked()
                    {
                        outcome = ModalOutcome::SubmitMoveItem {
                            source_collection_id,
                            node,
                            destination,
                            mode: TreeMutationMode::PruneBroken,
                        };
                    }
                } else {
                    if ui
                        .add_enabled(can_submit, egui::Button::new("Move"))
                        .clicked()
                    {
                        outcome = ModalOutcome::SubmitMoveItem {
                            source_collection_id,
                            node,
                            destination,
                            mode: TreeMutationMode::Strict,
                        };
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

pub(super) fn render_cleanup_broken_tests_modal(
    ctx: &egui::Context,
    collection_id: CollectionId,
    collection_name: &str,
    broken_refs: &[BrokenTestRef],
    preview: &CleanupSummary,
    error: Option<&str>,
) -> ModalOutcome {
    show_modal_dialog(
        ctx,
        "modal_cleanup_broken_tests",
        "Clean Up Broken Test References",
        480.0,
        true,
        |ui| {
            let mut outcome = ModalOutcome::KeepOpen;
            ui.label(format!(
                "Collection \"{collection_name}\" has {} broken test reference(s).",
                broken_refs.len()
            ));
            ui.add_space(6.0);
            ui.label(
                egui::RichText::new(
                    "Pruning removes broken whole test cases (and transitive callers) plus orphaned top-level 'when' entrypoints. Healthy cases and unrelated tests are untouched.",
                )
                .small()
                .weak(),
            );
            ui.add_space(8.0);

            egui::ScrollArea::vertical()
                .id_salt("cleanup_preview_scroll")
                .max_height(200.0)
                .show(ui, |ui| {
                    if !preview.removed_cases.is_empty() {
                        ui.label(
                            egui::RichText::new(format!(
                                "Test cases to remove ({}):",
                                preview.removed_cases.len()
                            ))
                            .small()
                            .strong(),
                        );
                        for (owner, name) in &preview.removed_cases {
                            ui.label(
                                egui::RichText::new(format!("• {owner} :: {name}"))
                                    .monospace()
                                    .small(),
                            );
                        }
                        ui.add_space(4.0);
                    }
                    if !preview.removed_entrypoints.is_empty() {
                        ui.label(
                            egui::RichText::new(format!(
                                "Orphaned entrypoints to remove ({}):",
                                preview.removed_entrypoints.len()
                            ))
                            .small()
                            .strong(),
                        );
                        for ep in &preview.removed_entrypoints {
                            ui.label(egui::RichText::new(format!("• {ep}")).monospace().small());
                        }
                    }
                });

            render_modal_error(ui, error);
            ui.add_space(10.0);
            ui.horizontal(|ui| {
                if ui
                    .button(
                        egui::RichText::new(format!(
                            "Prune {} Broken Item(s)",
                            preview.total_removed()
                        ))
                        .color(Color32::from_rgb(239, 83, 80))
                        .strong(),
                    )
                    .clicked()
                {
                    outcome = ModalOutcome::ConfirmCleanupBrokenTests(collection_id);
                }
                if ui.button("Cancel").clicked() {
                    outcome = ModalOutcome::Close;
                }
            });
            outcome
        },
    )
}
