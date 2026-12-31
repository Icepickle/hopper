//! Vault unlock, initialization, and recovery modals.

use eframe::egui::{self, Color32};
use zeroize::Zeroizing;

use super::{
    INIT_CONFIRM_INPUT_ID, INIT_KEY_INPUT_ID, ModalOutcome, UNLOCK_KEY_INPUT_ID,
    render_modal_error, show_modal_dialog,
};

pub(super) fn render_unlock_modal(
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
pub(super) fn render_init_vault_modal(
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

pub(super) fn render_confirm_reset_vault_modal(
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
