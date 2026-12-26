//! Shared inline-editable environment variable table matching the Query Params / Headers table,
//! with secret masking, reveal/hide toggles, inline replacement, and unified explicit Save.

use std::collections::HashMap;

use eframe::egui::{self, Color32};
use hopper_core::SecretText;
use zeroize::Zeroize;

use crate::state::{EnvEntryDraft, EnvScope, EnvValueDraft, SecretFieldKey, WorkspaceController};
use crate::views::{UiAction, pill_badge};

use super::{EditorAccess, EditorViewState};

#[allow(clippy::too_many_arguments)]
pub(super) fn render_env_entries_table(
    ui: &mut egui::Ui,
    table_id: String,
    scope: EnvScope,
    rows: &mut Vec<EnvEntryDraft>,
    revealed_map: &HashMap<SecretFieldKey, SecretText>,
    view_state: &mut EditorViewState,
    access: EditorAccess,
    actions: &mut Vec<UiAction>,
) {
    let writable = access.writable;
    let secrets_unlocked = access.secrets_unlocked;
    let mut remove_idx: Option<usize> = None;
    let avail = ui.available_width();
    // Reserve space for: On (24) + Secret (58) + Delete (24) + spacing (~32).
    let inputs_avail = (avail - 140.0).max(200.0);
    let key_width = (inputs_avail * 0.34).clamp(110.0, 240.0);
    let val_width = (inputs_avail - key_width).max(140.0);
    let row_height = ui.spacing().interact_size.y;

    if !rows.is_empty() {
        ui.horizontal(|ui| {
            header_cell(ui, 24.0, "On");
            header_cell(ui, key_width, "Key");
            header_cell(ui, 56.0, "Secret");
            header_cell(ui, val_width, "Value");
        });
        ui.add_space(2.0);

        for (idx, row) in rows.iter_mut().enumerate() {
            let secret_buf_key = (scope, idx);
            // Look up existing secrets under their persisted key so renaming a secret row
            // inline does not break Reveal before saving.
            let field_key = SecretFieldKey::EnvVar {
                scope,
                key: row.lookup_key().to_owned(),
            };

            ui.push_id((table_id.as_str(), idx), |ui| {
                ui.horizontal(|ui| {
                    // Enabled checkbox
                    ui.add_enabled(writable, egui::Checkbox::without_text(&mut row.enabled));

                    // Key input
                    ui.add_enabled_ui(writable, |ui| {
                        let key_resp = ui.add_sized(
                            [key_width, row_height],
                            egui::TextEdit::singleline(&mut row.key).hint_text("variable_key"),
                        );
                        if view_state
                            .focus_kv_row
                            .as_ref()
                            .is_some_and(|(id, row_idx)| id == &table_id && *row_idx == idx)
                        {
                            key_resp.request_focus();
                            view_state.focus_kv_row = None;
                        }
                    });

                    // Secret toggle (left-aligned inside the 56px slot to match the "Secret" header)
                    let mut is_secret = row.value.is_secret();
                    ui.allocate_ui_with_layout(
                        egui::vec2(56.0, row_height),
                        egui::Layout::left_to_right(egui::Align::Center),
                        |ui| {
                            ui.set_min_width(56.0);
                            ui.set_max_width(56.0);
                            let resp = ui.add_enabled(
                                writable,
                                egui::Checkbox::without_text(&mut is_secret),
                            );
                            if resp.changed() {
                                if is_secret {
                                    let raw = match &row.value {
                                        EnvValueDraft::Plain(s) => s.clone(),
                                        _ => String::new(),
                                    };
                                    view_state
                                        .env_secret_inputs
                                        .insert(secret_buf_key, raw.clone());
                                    row.value = EnvValueDraft::NewSecret(SecretText::new(raw));
                                } else {
                                    if let Some(mut old) =
                                        view_state.env_secret_inputs.remove(&secret_buf_key)
                                    {
                                        old.zeroize();
                                    }
                                    row.value = EnvValueDraft::Plain(String::new());
                                }
                            }
                        },
                    );

                    // Value cell (fixed width strictly enforced so long revealed secrets never push Edit / × off-column)
                    ui.allocate_ui_with_layout(
                        egui::vec2(val_width, row_height),
                        egui::Layout::left_to_right(egui::Align::Center),
                        |ui| {
                            ui.set_min_width(val_width);
                            ui.set_max_width(val_width);
                            match &mut row.value {
                                EnvValueDraft::Plain(plain) => {
                                    ui.add_enabled_ui(writable, |ui| {
                                        ui.add_sized(
                                            [val_width, row_height],
                                            egui::TextEdit::singleline(plain)
                                                .hint_text("value (blank = unset)"),
                                        );
                                    });
                                }
                                EnvValueDraft::ExistingSecret(enc) => {
                                    pill_badge(ui, "SECRET", Color32::from_rgb(171, 71, 188));
                                    let is_unset = enc.is_none();
                                    let revealed = if is_unset {
                                        None
                                    } else {
                                        revealed_map.get(&field_key)
                                    };
                                    let mut start_edit = false;
                                    ui.with_layout(
                                        egui::Layout::right_to_left(egui::Align::Center),
                                        |ui| {
                                            if ui
                                                .add_enabled(
                                                    writable,
                                                    egui::Button::new(if is_unset {
                                                        "Set"
                                                    } else {
                                                        "Edit"
                                                    })
                                                    .small(),
                                                )
                                                .on_hover_text("Replace this secret value")
                                                .clicked()
                                            {
                                                start_edit = true;
                                            }
                                            if !is_unset {
                                                if revealed.is_some() {
                                                    if ui.small_button("Hide").clicked() {
                                                        actions.push(UiAction::HideSecret(
                                                            field_key.clone(),
                                                        ));
                                                    }
                                                } else if ui
                                                    .add_enabled(
                                                        secrets_unlocked,
                                                        egui::Button::new("Reveal").small(),
                                                    )
                                                    .on_disabled_hover_text(
                                                        "Unlock the vault to reveal secrets",
                                                    )
                                                    .clicked()
                                                {
                                                    actions.push(UiAction::RevealSecret(
                                                        field_key.clone(),
                                                    ));
                                                }
                                            }

                                            let rem = ui.available_width().max(24.0);
                                            ui.allocate_ui_with_layout(
                                                egui::vec2(rem, row_height),
                                                egui::Layout::left_to_right(egui::Align::Center),
                                                |ui| {
                                                    ui.set_min_width(rem);
                                                    ui.set_max_width(rem);
                                                    if is_unset {
                                                        ui.add(
                                                            egui::Label::new(
                                                                egui::RichText::new("<unset>")
                                                                    .small()
                                                                    .weak(),
                                                            )
                                                            .truncate(),
                                                        );
                                                    } else if let Some(secret) = revealed {
                                                        let mut plain_slice: &str = secret.expose();
                                                        ui.add_sized(
                                                            [rem, row_height],
                                                            egui::TextEdit::singleline(
                                                                &mut plain_slice,
                                                            )
                                                            .font(egui::TextStyle::Monospace),
                                                        );
                                                    } else {
                                                        ui.add(
                                                            egui::Label::new(
                                                                egui::RichText::new("••••••••••")
                                                                    .monospace()
                                                                    .weak(),
                                                            )
                                                            .truncate(),
                                                        );
                                                    }
                                                },
                                            );
                                        },
                                    );
                                    if start_edit {
                                        view_state
                                            .env_secret_inputs
                                            .insert(secret_buf_key, String::new());
                                        row.value = EnvValueDraft::NewSecret(SecretText::new(""));
                                    }
                                }
                                EnvValueDraft::NewSecret(secret) => {
                                    let buf = view_state
                                        .env_secret_inputs
                                        .entry(secret_buf_key)
                                        .or_insert_with(|| secret.expose().to_owned());
                                    ui.add_enabled_ui(writable, |ui| {
                                        if ui
                                            .add_sized(
                                                [val_width, row_height],
                                                egui::TextEdit::singleline(buf)
                                                    .password(true)
                                                    .hint_text("secret value (encrypted on Save)"),
                                            )
                                            .changed()
                                        {
                                            *secret = SecretText::new(buf.as_str());
                                        }
                                    });
                                }
                            }
                        },
                    );

                    if ui
                        .add_enabled(writable, egui::Button::new("×").small())
                        .on_hover_text("Remove variable")
                        .clicked()
                    {
                        remove_idx = Some(idx);
                    }
                });
            });
        }
    } else {
        ui.label(
            egui::RichText::new("No variables configured yet.")
                .small()
                .weak(),
        );
    }

    if let Some(idx) = remove_idx {
        rows.remove(idx);
        view_state.zeroize_env_scope_secrets(scope);
    }

    ui.add_space(4.0);
    if ui
        .add_enabled(writable, egui::Button::new("+ Add Variable").small())
        .clicked()
    {
        let new_idx = rows.len();
        rows.push(EnvEntryDraft::new_plain("", ""));
        view_state.focus_kv_row = Some((table_id, new_idx));
    }
}

fn header_cell(ui: &mut egui::Ui, width: f32, text: &str) {
    ui.allocate_ui_with_layout(
        egui::vec2(width, 16.0),
        egui::Layout::left_to_right(egui::Align::Center),
        |ui| {
            ui.set_min_width(width);
            ui.label(egui::RichText::new(text).small().weak());
        },
    );
}

/// Snapshot helper returning zeroizing [`SecretText`] handles for currently revealed secrets
/// without holding an immutable borrow on [`WorkspaceController`] while mutating a draft.
pub(super) fn snapshot_revealed_secrets(
    controller: &WorkspaceController,
) -> std::collections::HashMap<SecretFieldKey, SecretText> {
    if controller.revealed_secret_count() == 0 {
        return std::collections::HashMap::new();
    }
    let mut map = std::collections::HashMap::with_capacity(controller.revealed_secret_count());
    for (k, v) in controller.revealed_secrets_iter() {
        map.insert(k.clone(), v.clone());
    }
    map
}
