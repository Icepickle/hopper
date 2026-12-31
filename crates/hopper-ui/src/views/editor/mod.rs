//! Center pane: multi-tab workspace editor for requests, collections, and folders
//! using keyboard-friendly grouped collapsible sections.

mod assertions;
mod auth;
mod collection;
mod env_table;
mod folder;
mod request;
mod script;

use std::collections::HashMap;

use eframe::egui;
use hopper_core::{CollectionId, EnvironmentId, KeyValueEntry, RequestId, ValidationIssue};
use zeroize::Zeroize;

use crate::state::{
    EnvScope, InspectedVariable, OptionsDraft, SecretFieldKey, SelectedItem, UrlPreview,
    WorkspaceController,
};
use crate::views::{UiAction, method_color, method_label};

use collection::render_collection_editor;
use folder::render_folder_editor;
use request::render_request_editor;

/// Grouped immutable access flags passed to editor sub-views.
#[derive(Debug, Clone, Copy)]
pub(super) struct EditorAccess {
    pub writable: bool,
    pub secrets_unlocked: bool,
}

/// Grouped in-flight async activity flags passed to editor sub-views.
#[derive(Debug, Clone, Copy)]
pub(super) struct EditorActivity {
    pub in_flight: bool,
    pub oauth2_busy: bool,
}

/// Memoized URL preview & inline variable inspection for the currently rendered request editor.
#[derive(Debug)]
pub(super) struct RequestInspectionCache {
    pub(super) collection_id: CollectionId,
    pub(super) request_id: RequestId,
    pub(super) fingerprint: u64,
    pub(super) url_preview: Option<UrlPreview>,
    pub(super) inspected_vars: Vec<InspectedVariable>,
}

/// UI-only transient view state for the center editor pane.
#[derive(Debug, Default)]
pub struct EditorViewState {
    pub selected_named_env: HashMap<CollectionId, EnvironmentId>,
    pub auth_secret_inputs: HashMap<SecretFieldKey, String>,
    pub env_secret_inputs: HashMap<(EnvScope, usize), String>,
    pub oidc_issuer_inputs: HashMap<SecretFieldKey, String>,
    pub focus_kv_row: Option<(String, usize)>,
    pub(super) request_inspection_cache: Option<RequestInspectionCache>,
}

impl Drop for EditorViewState {
    fn drop(&mut self) {
        self.zeroize_and_clear_secrets();
    }
}

impl EditorViewState {
    /// Zeroizes and clears transient secret inputs belonging to a single environment scope.
    pub fn zeroize_env_scope_secrets(&mut self, scope: EnvScope) {
        for ((entry_scope, _), buf) in &mut self.env_secret_inputs {
            if *entry_scope == scope {
                buf.zeroize();
            }
        }
        self.env_secret_inputs
            .retain(|(entry_scope, _), _| *entry_scope != scope);
    }

    /// Zeroizes and clears transient secret inputs, OIDC issuer buffers, and memoized inspection
    /// caches after moving a request or folder across parents or collections (ADR-0007 §5).
    pub fn reset_transient_move_state(&mut self) {
        self.zeroize_and_clear_secrets();
        self.oidc_issuer_inputs.clear();
        self.request_inspection_cache = None;
    }

    /// Zeroizes and clears all transient secret text buffers (called on vault lock, save, discard).
    pub fn zeroize_and_clear_secrets(&mut self) {
        for buf in self.auth_secret_inputs.values_mut() {
            buf.zeroize();
        }
        self.auth_secret_inputs.clear();

        for buf in self.env_secret_inputs.values_mut() {
            buf.zeroize();
        }
        self.env_secret_inputs.clear();
        self.request_inspection_cache = None;
    }

    /// Zeroizes secret buffers and clears all transient editor UI state (called on workspace switch).
    pub fn zeroize_and_clear_all(&mut self) {
        self.zeroize_and_clear_secrets();
        self.selected_named_env.clear();
        self.oidc_issuer_inputs.clear();
        self.focus_kv_row = None;
        self.request_inspection_cache = None;
    }
}

/// Renders the center editor pane (open item tabs + active item grouped sections).
pub fn render_editor_pane(
    ui: &mut egui::Ui,
    controller: &mut WorkspaceController,
    view_state: &mut EditorViewState,
    in_flight: bool,
    oauth2_busy: bool,
    actions: &mut Vec<UiAction>,
) {
    render_open_tabs_strip(ui, controller, actions);
    ui.separator();

    let Some(selected) = controller.selected() else {
        ui.vertical_centered(|ui| {
            ui.add_space(36.0);
            ui.heading("Hopper");
            ui.add_space(6.0);
            ui.label(
                egui::RichText::new(
                    "Select a collection, folder, or request from the left tree, or open a workspace folder.",
                )
                .weak(),
            );
        });
        return;
    };

    egui::ScrollArea::vertical()
        .id_salt(("editor_scroll", selected))
        .show(ui, |ui| match selected {
            SelectedItem::Request {
                collection_id,
                request_id,
            } => render_request_editor(
                ui,
                controller,
                view_state,
                collection_id,
                request_id,
                EditorActivity {
                    in_flight,
                    oauth2_busy,
                },
                actions,
            ),
            SelectedItem::Collection(collection_id) => render_collection_editor(
                ui,
                controller,
                view_state,
                collection_id,
                oauth2_busy,
                actions,
            ),
            SelectedItem::Folder {
                collection_id,
                folder_id,
            } => render_folder_editor(
                ui,
                controller,
                view_state,
                collection_id,
                folder_id,
                oauth2_busy,
                actions,
            ),
        });
}

fn render_open_tabs_strip(
    ui: &mut egui::Ui,
    controller: &WorkspaceController,
    actions: &mut Vec<UiAction>,
) {
    let tabs = controller.open_tabs().to_vec();
    if tabs.is_empty() {
        return;
    }

    egui::ScrollArea::horizontal()
        .id_salt("open_item_tabs")
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                for tab in tabs {
                    let is_active = controller.selected() == Some(tab);
                    let dirty = controller.is_item_dirty(tab);
                    let title = tab_title(controller, tab);
                    let label = if dirty { format!("{title} *") } else { title };

                    egui::Frame::new()
                        .fill(if is_active {
                            ui.visuals().selection.bg_fill
                        } else {
                            ui.visuals().faint_bg_color
                        })
                        .corner_radius(4.0)
                        .inner_margin(egui::Margin::symmetric(6, 3))
                        .show(ui, |ui| {
                            ui.horizontal(|ui| {
                                if let SelectedItem::Request {
                                    collection_id,
                                    request_id,
                                } = tab
                                    && let Some(req) = controller
                                        .find_collection(collection_id)
                                        .and_then(|c| c.find_request(request_id))
                                {
                                    let badge_bg = if is_active {
                                        egui::Color32::from_rgba_unmultiplied(15, 20, 28, 190)
                                    } else {
                                        egui::Color32::TRANSPARENT
                                    };
                                    egui::Frame::new()
                                        .fill(badge_bg)
                                        .corner_radius(3.0)
                                        .inner_margin(egui::Margin::symmetric(4, 1))
                                        .show(ui, |ui| {
                                            ui.label(
                                                egui::RichText::new(method_label(req.method()))
                                                    .color(method_color(req.method()))
                                                    .monospace()
                                                    .small()
                                                    .strong(),
                                            );
                                        });
                                }
                                if ui.selectable_label(is_active, label).clicked() {
                                    actions.push(UiAction::SelectItem(tab));
                                }
                                if ui.small_button("×").on_hover_text("Close tab").clicked() {
                                    actions.push(UiAction::CloseTab(tab));
                                }
                            });
                        });
                }
            });
        });
}

fn tab_title(controller: &WorkspaceController, item: SelectedItem) -> String {
    match item {
        SelectedItem::Collection(id) => controller
            .find_collection(id)
            .map(|c| format!("Collection: {}", c.name()))
            .unwrap_or_else(|| "Collection".to_owned()),
        SelectedItem::Folder {
            collection_id,
            folder_id,
        } => controller
            .find_collection(collection_id)
            .and_then(|c| c.find_folder(folder_id))
            .map(|f| format!("Folder: {}", f.name()))
            .unwrap_or_else(|| "Folder".to_owned()),
        SelectedItem::Request {
            collection_id,
            request_id,
        } => controller
            .find_collection(collection_id)
            .and_then(|c| c.find_request(request_id))
            .map(|r| r.name().to_owned())
            .unwrap_or_else(|| "Request".to_owned()),
    }
}

pub(super) fn render_kv_table(
    ui: &mut egui::Ui,
    table_id: String,
    rows: &mut Vec<KeyValueEntry>,
    writable: bool,
    key_hint: &str,
    val_hint: &str,
    focus_kv_row: &mut Option<(String, usize)>,
) {
    let mut remove_idx: Option<usize> = None;
    let avail = ui.available_width();
    // Reserve ~76px for the On checkbox, Delete button, and inter-item spacing.
    let inputs_avail = (avail - 76.0).max(200.0);
    let key_width = (inputs_avail * 0.38).clamp(110.0, 280.0);
    let val_width = (inputs_avail - key_width).max(120.0);
    let row_height = ui.spacing().interact_size.y;

    ui.add_enabled_ui(writable, |ui| {
        if !rows.is_empty() {
            // Header row aligned left with input columns (avoids egui::Grid squeezing middle TextEdits).
            ui.horizontal(|ui| {
                for (w, label) in [(24.0, "On"), (key_width, "Name"), (val_width, "Value")] {
                    ui.allocate_ui_with_layout(
                        egui::vec2(w, 16.0),
                        egui::Layout::left_to_right(egui::Align::Center),
                        |ui| {
                            ui.set_min_width(w);
                            ui.label(egui::RichText::new(label).small().weak());
                        },
                    );
                }
            });
            ui.add_space(2.0);

            for (idx, row) in rows.iter_mut().enumerate() {
                ui.push_id((table_id.as_str(), idx), |ui| {
                    ui.horizontal(|ui| {
                        ui.add_sized(
                            [24.0, row_height],
                            egui::Checkbox::without_text(&mut row.enabled),
                        );
                        let key_resp = ui.add_sized(
                            [key_width, row_height],
                            egui::TextEdit::singleline(&mut row.name).hint_text(key_hint),
                        );
                        if focus_kv_row
                            .as_ref()
                            .is_some_and(|(id, row_idx)| id == &table_id && *row_idx == idx)
                        {
                            key_resp.request_focus();
                            *focus_kv_row = None;
                        }
                        ui.add_sized(
                            [val_width, row_height],
                            egui::TextEdit::singleline(&mut row.value).hint_text(val_hint),
                        );
                        if ui.small_button("×").on_hover_text("Remove row").clicked() {
                            remove_idx = Some(idx);
                        }
                    });
                });
            }
        }

        if let Some(idx) = remove_idx {
            rows.remove(idx);
        }

        ui.add_space(4.0);
        if ui.small_button("+ Add Row").clicked() {
            let new_idx = rows.len();
            rows.push(KeyValueEntry::new("", ""));
            *focus_kv_row = Some((table_id, new_idx));
        }
    });
}

pub(super) fn render_options_editor(
    ui: &mut egui::Ui,
    id_salt: impl egui::AsIdSalt,
    opts: &mut OptionsDraft,
    writable: bool,
) {
    ui.label(
        egui::RichText::new(
            "Leave blank to inherit from parent/defaults. Accepts literals (e.g. 5000, false) or templates (e.g. {{?verify_tls}}).",
        )
        .small()
        .weak(),
    );
    ui.add_space(4.0);
    ui.add_enabled_ui(writable, |ui| {
        egui::Grid::new(id_salt)
            .num_columns(2)
            .spacing([10.0, 6.0])
            .show(ui, |ui| {
                ui.label("Timeout (ms):");
                ui.add(
                    egui::TextEdit::singleline(&mut opts.timeout_ms)
                        .hint_text("30000 or {{?timeout_ms}}")
                        .desired_width(200.0),
                );
                ui.end_row();

                ui.label("Follow Redirects:");
                ui.add(
                    egui::TextEdit::singleline(&mut opts.follow_redirects)
                        .hint_text("false or {{?follow_redirects}}")
                        .desired_width(200.0),
                );
                ui.end_row();

                ui.label("Max Redirects:");
                ui.add(
                    egui::TextEdit::singleline(&mut opts.max_redirects)
                        .hint_text("3 or {{?max_redirects}}")
                        .desired_width(200.0),
                );
                ui.end_row();

                ui.label("Verify TLS:");
                ui.add(
                    egui::TextEdit::singleline(&mut opts.verify_tls)
                        .hint_text("true or {{?verify_tls}}")
                        .desired_width(200.0),
                );
                ui.end_row();
            });
    });
}

pub(super) fn format_validation_issue(issue: &ValidationIssue) -> String {
    match issue {
        ValidationIssue::MissingVariable { field, key } => {
            format!("Missing variable '{{{{{key}}}}}' in {field}")
        }
        ValidationIssue::CyclicVariableReference { field, chain } => {
            format!(
                "Cyclic variable reference in {field}: {}",
                chain.join(" -> ")
            )
        }
        ValidationIssue::MalformedTemplate { field, detail } => {
            format!("Malformed template in {field}: {detail}")
        }
        ValidationIssue::MissingSecretCredential { field } => {
            format!("Missing secret credential for '{field}' (set a secret value and Save)")
        }
        ValidationIssue::InvalidMethod { method, reason } => {
            format!("Invalid HTTP method '{method}': {reason}")
        }
        ValidationIssue::InvalidUrl { url, reason } => {
            format!("Invalid URL '{url}': {reason}")
        }
        ValidationIssue::InvalidHeader { name, reason } => {
            format!("Invalid header '{name}': {reason}")
        }
        ValidationIssue::InvalidBodyFormat {
            content_type,
            reason,
        } => {
            format!("Invalid body ({content_type}): {reason}")
        }
        ValidationIssue::InvalidOption {
            option,
            value,
            reason,
        } => {
            format!("Invalid option '{option}' = '{value}': {reason}")
        }
    }
}
