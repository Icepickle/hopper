//! Left pane: searchable collection/folder/request tree view with Phosphor flat icons.

use std::path::PathBuf;

use eframe::egui::{self, Color32};
use egui_phosphor::regular as icons;
use hopper_core::CollectionId;

use crate::state::{FilteredFolder, SelectedItem, WorkspaceController};
use crate::views::{UiAction, icon_label, method_color, method_label};

/// Renders the searchable collections tree pane.
pub fn render_tree_pane(
    ui: &mut egui::Ui,
    controller: &mut WorkspaceController,
    recent_workspaces: &[PathBuf],
    focus_search: bool,
    actions: &mut Vec<UiAction>,
) {
    let writable = controller.vault_status().is_writable();

    // Search bar with auto-clear button and recent search dropdown.
    ui.horizontal(|ui| {
        let mut query = controller.search_query().to_owned();
        let response = ui.add(
            egui::TextEdit::singleline(&mut query)
                .hint_text(format!(
                    "{} Search title, description, URL...",
                    icons::MAGNIFYING_GLASS
                ))
                .desired_width(ui.available_width() - 56.0),
        );
        if focus_search {
            response.request_focus();
        }
        if response.changed() {
            controller.set_search_query(query);
        }
        if response.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
            controller.record_search_history();
            actions.push(UiAction::SearchHistoryUpdated);
        }

        if !controller.search_query().is_empty()
            && ui
                .small_button(icons::X)
                .on_hover_text("Clear search")
                .clicked()
        {
            controller.record_search_history();
            controller.clear_search();
            actions.push(UiAction::SearchHistoryUpdated);
        }

        if !controller.search_history().is_empty() {
            ui.menu_button(icons::CLOCK_COUNTER_CLOCKWISE, |ui| {
                ui.label(egui::RichText::new("Recent Searches").small().strong());
                ui.separator();
                let history = controller.search_history().to_vec();
                for item in history {
                    if ui.button(&item).clicked() {
                        controller.set_search_query(item);
                        ui.close();
                    }
                }
                ui.separator();
                if ui
                    .button(icon_label(icons::TRASH, "Clear Search History"))
                    .clicked()
                {
                    actions.push(UiAction::ClearSearchHistory);
                    ui.close();
                }
            });
        }
    });

    ui.separator();

    if controller.workspace_dir().is_none() {
        ui.vertical_centered(|ui| {
            ui.add_space(24.0);
            ui.label(egui::RichText::new("No workspace open").weak());
            ui.add_space(8.0);
            if ui
                .button(icon_label(icons::FOLDER_OPEN, "Open Workspace Folder..."))
                .clicked()
            {
                actions.push(UiAction::OpenWorkspaceDialog);
            }
        });
        if !recent_workspaces.is_empty() {
            ui.add_space(16.0);
            ui.separator();
            ui.label(
                egui::RichText::new("Recent Workspaces")
                    .small()
                    .strong()
                    .weak(),
            );
            ui.add_space(4.0);
            for dir in recent_workspaces {
                let name = dir
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("workspace");
                let parent_hint = dir
                    .parent()
                    .map(|p| p.display().to_string())
                    .filter(|s| !s.is_empty());

                ui.horizontal(|ui| {
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui
                            .small_button(icons::X)
                            .on_hover_text("Remove from recent workspaces")
                            .clicked()
                        {
                            actions.push(UiAction::RemoveRecentWorkspace(dir.clone()));
                        }

                        ui.with_layout(egui::Layout::top_down(egui::Align::Min), |ui| {
                            let resp = ui
                                .selectable_label(
                                    false,
                                    egui::RichText::new(icon_label(icons::FOLDER_OPEN, name))
                                        .strong(),
                                )
                                .on_hover_text(dir.display().to_string());
                            if resp.clicked() {
                                actions.push(UiAction::OpenRecentWorkspace(dir.clone()));
                            }
                            if let Some(parent) = parent_hint {
                                ui.add(
                                    egui::Label::new(egui::RichText::new(parent).small().weak())
                                        .truncate(),
                                );
                            }
                        });
                    });
                });
                ui.add_space(2.0);
            }
        }
        return;
    }

    let filtered = controller.filtered_tree();
    if filtered.is_empty() {
        ui.vertical_centered(|ui| {
            ui.add_space(24.0);
            if controller.search_query().trim().is_empty() {
                ui.label(egui::RichText::new("No collections yet").weak());
                ui.add_space(8.0);
                if ui
                    .add_enabled(
                        writable,
                        egui::Button::new(icon_label(icons::PLUS, "Create Collection")),
                    )
                    .clicked()
                {
                    actions.push(UiAction::OpenNewCollectionModal);
                }
            } else {
                ui.label(egui::RichText::new("No matching items found").weak());
            }
        });
        return;
    }

    let force_open = !controller.search_query().trim().is_empty();

    egui::ScrollArea::vertical()
        .id_salt("collections_tree_scroll")
        .show(ui, |ui| {
            for col in &filtered {
                let col_item = SelectedItem::Collection(col.id);
                let is_selected = controller.selected() == Some(col_item);
                let dirty_mark = if controller.is_item_dirty(col_item) {
                    " *"
                } else {
                    ""
                };

                let (own_broken, subtree_broken) =
                    controller.collection_broken_test_counts(col.id);
                let col_salt = ("col", col.id);
                let is_open = force_open
                    || egui::collapsing_header::CollapsingState::load(
                        ui.ctx(),
                        ui.make_persistent_id(col_salt),
                    )
                    .is_none_or(|s| s.is_open());
                let badge = broken_test_badge(own_broken, subtree_broken, is_open, "collection");
                let mut label_text = egui::RichText::new(format!(
                    "{} {}{dirty_mark}{}",
                    icons::STACK,
                    col.name,
                    badge.suffix
                ))
                .strong();
                if let Some(color) = badge.color {
                    label_text = label_text.color(color);
                }

                let header = egui::CollapsingHeader::new(label_text)
                    .id_salt(col_salt)
                    .default_open(true)
                    .open(force_open.then_some(true));

                let header_resp = header.show(ui, |ui| {
                    for folder in &col.folders {
                        render_folder_node(
                            ui, controller, col.id, folder, writable, force_open, actions,
                        );
                    }
                    for req in &col.requests {
                        render_request_row(ui, controller, col.id, req, writable, actions);
                    }
                });

                if let Some(tip) = badge.tooltip {
                    header_resp.header_response.clone().on_hover_text(tip);
                }

                if header_resp.header_response.clicked() {
                    actions.push(UiAction::SelectItem(col_item));
                }
                if is_selected {
                    ui.painter().rect_stroke(
                        header_resp.header_response.rect,
                        3.0,
                        egui::Stroke::new(1.0, Color32::from_rgb(66, 165, 245)),
                        egui::StrokeKind::Inside,
                    );
                }

                header_resp.header_response.context_menu(|ui| {
                    let has_tests = controller.item_has_tests(col_item);
                    if ui
                        .add_enabled(
                            has_tests,
                            egui::Button::new(icon_label(icons::PLAY, "Run Tests")),
                        )
                        .on_disabled_hover_text(
                            "Add at least one assertion or top-level 'when' entrypoint in this collection to run tests",
                        )
                        .clicked()
                    {
                        actions.push(UiAction::RunTests(col_item));
                        ui.close();
                    }
                    if ui
                        .button(icon_label(icons::SLIDERS, "Collection Settings / Envs"))
                        .clicked()
                    {
                        actions.push(UiAction::SelectItem(col_item));
                        ui.close();
                    }
                    ui.separator();
                    if ui
                        .add_enabled(
                            writable,
                            egui::Button::new(icon_label(icons::PLUS, "New Request")),
                        )
                        .clicked()
                    {
                        actions.push(UiAction::OpenNewRequestModal {
                            collection_id: col.id,
                            parent_folder_id: None,
                        });
                        ui.close();
                    }
                    if ui
                        .add_enabled(
                            writable,
                            egui::Button::new(icon_label(icons::FOLDER_PLUS, "New Folder")),
                        )
                        .clicked()
                    {
                        actions.push(UiAction::OpenNewFolderModal {
                            collection_id: col.id,
                            parent_folder_id: None,
                        });
                        ui.close();
                    }
                    if ui
                        .add_enabled(
                            writable,
                            egui::Button::new(icon_label(icons::TERMINAL, "Import cURL...")),
                        )
                        .clicked()
                    {
                        actions.push(UiAction::OpenImportCurlModal {
                            collection_id: Some(col.id),
                            parent_folder_id: None,
                        });
                        ui.close();
                    }
                    ui.separator();
                    if ui
                        .button(icon_label(icons::EXPORT, "Export Secret-Free JSON..."))
                        .clicked()
                    {
                        actions.push(UiAction::OpenExportCollectionModal(col.id));
                        ui.close();
                    }
                    ui.separator();
                    if ui
                        .add_enabled(
                            writable,
                            egui::Button::new(icon_label(icons::TRASH, "Delete Collection")),
                        )
                        .clicked()
                    {
                        actions.push(UiAction::DeleteCollection(col.id));
                        ui.close();
                    }
                });
            }
        });
}

fn render_folder_node(
    ui: &mut egui::Ui,
    controller: &WorkspaceController,
    collection_id: CollectionId,
    folder: &FilteredFolder,
    writable: bool,
    force_open: bool,
    actions: &mut Vec<UiAction>,
) {
    let item = SelectedItem::Folder {
        collection_id,
        folder_id: folder.id,
    };
    let is_selected = controller.selected() == Some(item);
    let dirty_mark = if controller.is_item_dirty(item) {
        " *"
    } else {
        ""
    };

    let (own_broken, subtree_broken) =
        controller.folder_broken_test_counts(collection_id, folder.id);
    let folder_salt = ("folder", folder.id);
    let is_open = force_open
        || egui::collapsing_header::CollapsingState::load(
            ui.ctx(),
            ui.make_persistent_id(folder_salt),
        )
        .is_none_or(|s| s.is_open());
    let badge = broken_test_badge(own_broken, subtree_broken, is_open, "folder");
    let mut label_text = egui::RichText::new(format!(
        "{} {}{dirty_mark}{}",
        icons::FOLDER,
        folder.name,
        badge.suffix
    ));
    if let Some(color) = badge.color {
        label_text = label_text.color(color);
    }

    let header = egui::CollapsingHeader::new(label_text)
        .id_salt(folder_salt)
        .default_open(true)
        .open(force_open.then_some(true));

    let resp = header.show(ui, |ui| {
        for child in &folder.folders {
            render_folder_node(
                ui,
                controller,
                collection_id,
                child,
                writable,
                force_open,
                actions,
            );
        }
        for req in &folder.requests {
            render_request_row(ui, controller, collection_id, req, writable, actions);
        }
    });

    if let Some(tip) = badge.tooltip {
        resp.header_response.clone().on_hover_text(tip);
    }

    if resp.header_response.clicked() {
        actions.push(UiAction::SelectItem(item));
    }
    if is_selected {
        ui.painter().rect_stroke(
            resp.header_response.rect,
            3.0,
            egui::Stroke::new(1.0, Color32::from_rgb(66, 165, 245)),
            egui::StrokeKind::Inside,
        );
    }

    resp.header_response.context_menu(|ui| {
        let has_tests = controller.item_has_tests(item);
        if ui
            .add_enabled(
                has_tests,
                egui::Button::new(icon_label(icons::PLAY, "Run Tests")),
            )
            .on_disabled_hover_text(
                "Add at least one assertion or top-level 'when' entrypoint inside this folder to run tests",
            )
            .clicked()
        {
            actions.push(UiAction::RunTests(item));
            ui.close();
        }
        if ui
            .button(icon_label(icons::SLIDERS, "Folder Overrides & Auth"))
            .clicked()
        {
            actions.push(UiAction::SelectItem(item));
            ui.close();
        }
        ui.separator();
        if ui
            .add_enabled(
                writable,
                egui::Button::new(icon_label(icons::PLUS, "New Request")),
            )
            .clicked()
        {
            actions.push(UiAction::OpenNewRequestModal {
                collection_id,
                parent_folder_id: Some(folder.id),
            });
            ui.close();
        }
        if ui
            .add_enabled(
                writable,
                egui::Button::new(icon_label(icons::FOLDER_PLUS, "New Subfolder")),
            )
            .clicked()
        {
            actions.push(UiAction::OpenNewFolderModal {
                collection_id,
                parent_folder_id: Some(folder.id),
            });
            ui.close();
        }
        if ui
            .add_enabled(
                writable,
                egui::Button::new(icon_label(icons::TERMINAL, "Import cURL...")),
            )
            .clicked()
        {
            actions.push(UiAction::OpenImportCurlModal {
                collection_id: Some(collection_id),
                parent_folder_id: Some(folder.id),
            });
            ui.close();
        }
        ui.separator();
        if ui
            .add_enabled(
                writable,
                egui::Button::new(icon_label(icons::ARROWS_OUT_CARDINAL, "Move to...")),
            )
            .clicked()
        {
            actions.push(UiAction::OpenMoveItemModal(
                collection_id,
                hopper_core::TreeNodeRef::Folder(folder.id),
            ));
            ui.close();
        }
        if ui
            .add_enabled(
                writable,
                egui::Button::new(icon_label(icons::COPY_SIMPLE, "Duplicate Folder")),
            )
            .clicked()
        {
            actions.push(UiAction::DuplicateFolder(collection_id, folder.id));
            ui.close();
        }
        if ui
            .add_enabled(
                writable,
                egui::Button::new(icon_label(icons::TRASH, "Delete Folder")),
            )
            .clicked()
        {
            actions.push(UiAction::DeleteFolder(collection_id, folder.id));
            ui.close();
        }
    });
}

fn render_request_row(
    ui: &mut egui::Ui,
    controller: &WorkspaceController,
    collection_id: CollectionId,
    req: &crate::state::FilteredRequest,
    writable: bool,
    actions: &mut Vec<UiAction>,
) {
    let item = SelectedItem::Request {
        collection_id,
        request_id: req.id,
    };
    let is_selected = controller.selected() == Some(item);
    let dirty_mark = if controller.is_item_dirty(item) {
        " *"
    } else {
        ""
    };

    let row = ui.horizontal(|ui| {
        ui.label(
            egui::RichText::new(format!("{:>4}", method_label(&req.method)))
                .color(method_color(&req.method))
                .monospace()
                .small()
                .strong(),
        );
        let label_resp = ui.selectable_label(is_selected, format!("{}{dirty_mark}", req.name));
        if label_resp.clicked() {
            actions.push(UiAction::SelectItem(item));
        }
        label_resp
    });

    row.inner.context_menu(|ui| {
        let has_tests = controller.item_has_tests(item);
        if ui
            .add_enabled(
                has_tests,
                egui::Button::new(icon_label(icons::PLAY, "Run Tests")),
            )
            .on_disabled_hover_text(
                "Add at least one assertion or top-level 'when' entrypoint on this request to run tests",
            )
            .clicked()
        {
            actions.push(UiAction::RunTests(item));
            ui.close();
        }
        if ui
            .button(icon_label(icons::GLOBE, "Open Request"))
            .clicked()
        {
            actions.push(UiAction::SelectItem(item));
            ui.close();
        }
        if ui
            .add_enabled(
                writable,
                egui::Button::new(icon_label(icons::ARROWS_OUT_CARDINAL, "Move to...")),
            )
            .clicked()
        {
            actions.push(UiAction::OpenMoveItemModal(
                collection_id,
                hopper_core::TreeNodeRef::Request(req.id),
            ));
            ui.close();
        }
        if ui
            .add_enabled(
                writable,
                egui::Button::new(icon_label(icons::COPY_SIMPLE, "Duplicate Request")),
            )
            .clicked()
        {
            actions.push(UiAction::DuplicateRequest(collection_id, req.id));
            ui.close();
        }
        if ui
            .button(icon_label(icons::TERMINAL, "Preview / Copy as cURL..."))
            .clicked()
        {
            actions.push(UiAction::OpenCurlPreviewModal(collection_id, req.id));
            ui.close();
        }
        ui.separator();
        if ui
            .add_enabled(
                writable,
                egui::Button::new(icon_label(icons::TRASH, "Delete Request")),
            )
            .clicked()
        {
            actions.push(UiAction::DeleteRequest(collection_id, req.id));
            ui.close();
        }
    });
}

struct TreeBrokenBadge {
    suffix: String,
    color: Option<Color32>,
    tooltip: Option<String>,
}

fn broken_test_badge(
    own_broken: usize,
    subtree_broken: usize,
    is_open: bool,
    entity_kind: &str,
) -> TreeBrokenBadge {
    if own_broken > 0 {
        TreeBrokenBadge {
            suffix: format!(" {}", icons::WARNING),
            color: Some(Color32::from_rgb(255, 167, 38)),
            tooltip: Some(format!(
                "{own_broken} broken test reference(s) in this {entity_kind} — edit Test Script or run 'Clean Up Broken Test References' (Ctrl+P)"
            )),
        }
    } else if !is_open && subtree_broken > 0 {
        TreeBrokenBadge {
            suffix: format!(" {}", icons::WARNING),
            color: Some(Color32::from_rgb(214, 158, 70)),
            tooltip: Some(format!(
                "Contains {subtree_broken} broken test reference(s) inside — expand to locate"
            )),
        }
    } else {
        TreeBrokenBadge {
            suffix: String::new(),
            color: None,
            tooltip: None,
        }
    }
}
