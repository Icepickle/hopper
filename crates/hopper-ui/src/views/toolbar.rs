//! Top menu bar, main workspace toolbar, and bottom status bar with Phosphor flat icons.

use std::path::PathBuf;

use eframe::egui::{self, Color32};
use egui_phosphor::regular as icons;

use crate::state::{ExecutionOutcome, VaultStatus, WorkspaceController};
use crate::views::{
    UiAction, dropdown_label, format_duration, icon_label, pill_badge, status_color,
};

/// Renders the top menu bar (`File`, `Workspace`, `View`, `Help`).
pub fn render_menu_bar(
    ui: &mut egui::Ui,
    controller: &WorkspaceController,
    recent_workspaces: &[PathBuf],
    dark_mode: bool,
    actions: &mut Vec<UiAction>,
) {
    let writable = controller.vault_status().is_writable();
    let has_dirty = controller.dirty_count() > 0;

    egui::MenuBar::new().ui(ui, |ui| {
        ui.menu_button("File", |ui| {
            if ui
                .button(icon_label(
                    icons::FOLDER_OPEN,
                    "Open Workspace Folder...  (Ctrl+O)",
                ))
                .clicked()
            {
                actions.push(UiAction::OpenWorkspaceDialog);
                ui.close();
            }
            ui.menu_button(icon_label(icons::CLOCK_COUNTER_CLOCKWISE, "Recent Workspaces"), |ui| {
                if recent_workspaces.is_empty() {
                    ui.label(egui::RichText::new("No recent workspaces").small().weak());
                } else {
                    for dir in recent_workspaces {
                        if ui.button(dir.display().to_string()).clicked() {
                            actions.push(UiAction::OpenRecentWorkspace(dir.clone()));
                            ui.close();
                        }
                    }
                }
            });
            if ui
                .add_enabled(
                    writable,
                    egui::Button::new(icon_label(icons::PLUS, "New Collection...")),
                )
                .clicked()
            {
                actions.push(UiAction::OpenNewCollectionModal);
                ui.close();
            }
            ui.menu_button(icon_label(icons::DOWNLOAD_SIMPLE, "Import"), |ui| {
                if ui
                    .add_enabled(
                        writable,
                        egui::Button::new(icon_label(icons::GLOBE, "OpenAPI / Swagger File...")),
                    )
                    .clicked()
                {
                    actions.push(UiAction::OpenImportOpenApiDialog);
                    ui.close();
                }
                if ui
                    .add_enabled(
                        writable,
                        egui::Button::new(icon_label(icons::TERMINAL, "cURL Command...")),
                    )
                    .clicked()
                {
                    actions.push(UiAction::OpenImportCurlModal {
                        collection_id: controller.selected().map(|s| s.collection_id()),
                        parent_folder_id: None,
                    });
                    ui.close();
                }
                if ui
                    .add_enabled(
                        writable,
                        egui::Button::new(icon_label(
                            icons::FILE_CODE,
                            "Hopper Collection JSON...",
                        )),
                    )
                    .clicked()
                {
                    actions.push(UiAction::OpenImportHopperJsonDialog);
                    ui.close();
                }
            });
            if let Some(col_id) = controller.selected().map(|s| s.collection_id())
                && ui
                    .button(icon_label(
                        icons::EXPORT,
                        "Export Secret-Free Collection...",
                    ))
                    .clicked()
            {
                actions.push(UiAction::OpenExportCollectionModal(col_id));
                ui.close();
            }
            ui.separator();
            if ui
                .add_enabled(
                    writable && has_dirty,
                    egui::Button::new(icon_label(icons::FLOPPY_DISK, "Save Current  (Ctrl+S)")),
                )
                .clicked()
            {
                actions.push(UiAction::SaveCurrent);
                ui.close();
            }
            if ui
                .add_enabled(
                    writable && has_dirty,
                    egui::Button::new(icon_label(icons::FLOPPY_DISK, "Save All  (Ctrl+Shift+S)")),
                )
                .clicked()
            {
                actions.push(UiAction::SaveAll);
                ui.close();
            }
            ui.separator();
            if ui
                .button(icon_label(icons::GEAR_SIX, "Settings..."))
                .clicked()
            {
                actions.push(UiAction::OpenSettingsModal);
                ui.close();
            }
            if ui.button("Quit").clicked() {
                ui.ctx().send_viewport_cmd(egui::ViewportCommand::Close);
                ui.close();
            }
        });

        ui.menu_button("Workspace", |ui| {
            match controller.vault_status() {
                VaultStatus::NoVault => {
                    let has_orphans = controller.count_stored_secrets() > 0;
                    if ui
                        .add_enabled(
                            !has_orphans,
                            egui::Button::new(icon_label(
                                icons::KEY,
                                "Initialize Master Key Vault...",
                            )),
                        )
                        .on_disabled_hover_text(
                            "Reset unreadable secrets from the missing vault before initializing a new vault",
                        )
                        .clicked()
                    {
                        actions.push(UiAction::OpenInitVaultModal);
                        ui.close();
                    }
                    if has_orphans
                        && ui
                            .button(icon_label(icons::WARNING, "Reset Unreadable Secrets..."))
                            .clicked()
                    {
                        actions.push(UiAction::OpenResetVaultModal);
                        ui.close();
                    }
                }
                VaultStatus::CorruptedVault => {
                    if ui
                        .button(icon_label(
                            icons::WARNING,
                            "Reset Corrupted Vault & Clear Secrets...",
                        ))
                        .clicked()
                    {
                        actions.push(UiAction::OpenResetVaultModal);
                        ui.close();
                    }
                }
                VaultStatus::LockedReadOnly => {
                    if ui
                        .button(icon_label(icons::LOCK_OPEN, "Unlock Vault..."))
                        .clicked()
                    {
                        actions.push(UiAction::OpenUnlockModal);
                        ui.close();
                    }
                    if ui
                        .button(icon_label(icons::WARNING, "Reset Vault & Clear Secrets..."))
                        .clicked()
                    {
                        actions.push(UiAction::OpenResetVaultModal);
                        ui.close();
                    }
                }
                VaultStatus::Unlocked => {
                    if ui
                        .button(icon_label(icons::LOCK, "Lock Vault  (Ctrl+L)"))
                        .clicked()
                    {
                        actions.push(UiAction::LockVault);
                        ui.close();
                    }
                    if ui
                        .button(icon_label(icons::WARNING, "Reset Vault & Clear Secrets..."))
                        .clicked()
                    {
                        actions.push(UiAction::OpenResetVaultModal);
                        ui.close();
                    }
                }
                VaultStatus::Closed => {
                    ui.label("No workspace open");
                }
            }
            ui.separator();
            if ui
                .add_enabled(
                    controller.selected().is_some(),
                    egui::Button::new(icon_label(icons::SLIDERS, "Open Collection Environments")),
                )
                .clicked()
            {
                actions.push(UiAction::JumpToEnvironments);
                ui.close();
            }
        });

        ui.menu_button("View", |ui| {
            if ui
                .button(icon_label(icons::COMMAND, "Command Palette...  (Ctrl+P)"))
                .clicked()
            {
                actions.push(UiAction::OpenCommandPalette);
                ui.close();
            }
            ui.separator();
            let theme_label = if dark_mode {
                icon_label(icons::SUN, "Switch to Light Mode")
            } else {
                icon_label(icons::MOON, "Switch to Dark Mode")
            };
            if ui.button(theme_label).clicked() {
                actions.push(UiAction::ToggleTheme);
                ui.close();
            }
            if ui.button("Toggle Side-by-Side / Stacked Split").clicked() {
                actions.push(UiAction::ToggleSplitOrientation);
                ui.close();
            }
            if ui.button("Reset Pane Layout").clicked() {
                actions.push(UiAction::ResetLayout);
                ui.close();
            }
        });

        ui.menu_button("Help", |ui| {
            if ui
                .button(icon_label(icons::QUESTION, "Keyboard Shortcuts & Guide"))
                .clicked()
            {
                actions.push(UiAction::OpenHelpModal);
                ui.close();
            }
            ui.separator();
            if ui
                .button(icon_label(icons::ARROWS_CLOCKWISE, "Check for Updates..."))
                .on_hover_text("Manually check GitHub Releases (Hopper never checks automatically)")
                .clicked()
            {
                actions.push(UiAction::OpenCheckForUpdatesModal);
                ui.close();
            }
        });
    });
}

/// Renders the workspace action toolbar below the menu bar.
pub fn render_toolbar(
    ui: &mut egui::Ui,
    controller: &WorkspaceController,
    dark_mode: bool,
    actions: &mut Vec<UiAction>,
) {
    let writable = controller.vault_status().is_writable();
    let dirty_count = controller.dirty_count();

    ui.horizontal_wrapped(|ui| {
        if ui
            .button(icon_label(icons::FOLDER_OPEN, "Open Folder"))
            .on_hover_text("Open a folder containing Hopper collections & vault.json (Ctrl+O)")
            .clicked()
        {
            actions.push(UiAction::OpenWorkspaceDialog);
        }

        if ui
            .add_enabled(
                writable,
                egui::Button::new(icon_label(icons::PLUS, "Collection")),
            )
            .on_hover_text("Create a new collection in the current workspace")
            .clicked()
        {
            actions.push(UiAction::OpenNewCollectionModal);
        }

        ui.add_enabled_ui(writable, |ui| {
            ui.menu_button(dropdown_label(icons::DOWNLOAD_SIMPLE, "Import"), |ui| {
                if ui
                    .button(icon_label(icons::GLOBE, "OpenAPI / Swagger File..."))
                    .clicked()
                {
                    actions.push(UiAction::OpenImportOpenApiDialog);
                    ui.close();
                }
                if ui
                    .button(icon_label(icons::TERMINAL, "cURL Command..."))
                    .clicked()
                {
                    actions.push(UiAction::OpenImportCurlModal {
                        collection_id: controller.selected().map(|s| s.collection_id()),
                        parent_folder_id: None,
                    });
                    ui.close();
                }
                if ui
                    .button(icon_label(icons::FILE_CODE, "Hopper Collection JSON..."))
                    .clicked()
                {
                    actions.push(UiAction::OpenImportHopperJsonDialog);
                    ui.close();
                }
            });
        });

        let save_label = if dirty_count > 0 {
            icon_label(icons::FLOPPY_DISK, &format!("Save ({dirty_count})"))
        } else {
            icon_label(icons::FLOPPY_DISK, "Save")
        };
        if ui
            .add_enabled(writable && dirty_count > 0, egui::Button::new(save_label))
            .on_hover_text("Save all modified tabs (Ctrl+Shift+S)")
            .clicked()
        {
            actions.push(UiAction::SaveAll);
        }

        ui.separator();

        if ui
            .add_enabled(
                controller.selected().is_some(),
                egui::Button::new(icon_label(icons::SLIDERS, "Environments")),
            )
            .on_hover_text("Open the active collection's base & named environments")
            .clicked()
        {
            actions.push(UiAction::JumpToEnvironments);
        }

        // Active named environment dropdown for the selected collection.
        if let Some(selected) = controller.selected() {
            let col_id = selected.collection_id();
            if let Some(col) = controller.find_collection(col_id) {
                let active_env_id = controller.active_environment(col_id);
                let current_name = active_env_id
                    .and_then(|eid| col.find_environment(eid))
                    .map(|e| e.name())
                    .unwrap_or("Base Only");

                ui.label("Env:");
                egui::ComboBox::from_id_salt("toolbar_active_env")
                    .selected_text(current_name)
                    .width(130.0)
                    .show_ui(ui, |ui| {
                        if ui
                            .selectable_label(active_env_id.is_none(), "Base Only")
                            .clicked()
                        {
                            actions.push(UiAction::SetActiveEnvironment(col_id, None));
                        }
                        for env in col.environments() {
                            if ui
                                .selectable_label(active_env_id == Some(env.id()), env.name())
                                .clicked()
                            {
                                actions
                                    .push(UiAction::SetActiveEnvironment(col_id, Some(env.id())));
                            }
                        }
                    });
            }
        }

        ui.separator();

        match controller.vault_status() {
            VaultStatus::Closed => {}
            VaultStatus::NoVault => {
                if controller.count_stored_secrets() > 0 {
                    if ui
                        .button(icon_label(icons::WARNING, "Reset Secrets"))
                        .on_hover_text(
                            "Collections contain unreadable secrets from a missing vault.json; reset unreadable secrets before initializing a new vault",
                        )
                        .clicked()
                    {
                        actions.push(UiAction::OpenResetVaultModal);
                    }
                } else if ui
                    .button(icon_label(icons::KEY, "Init Vault"))
                    .on_hover_text("Create a workspace master key to store encrypted secrets")
                    .clicked()
                {
                    actions.push(UiAction::OpenInitVaultModal);
                }
            }
            VaultStatus::CorruptedVault => {
                if ui
                    .button(icon_label(icons::WARNING, "Reset Vault"))
                    .on_hover_text("vault.json is corrupted; clear unreadable secrets to recover")
                    .clicked()
                {
                    actions.push(UiAction::OpenResetVaultModal);
                }
            }
            VaultStatus::LockedReadOnly => {
                if ui
                    .button(icon_label(icons::LOCK_OPEN, "Unlock Vault"))
                    .on_hover_text("Enter runtime master key to enable edits and secrets")
                    .clicked()
                {
                    actions.push(UiAction::OpenUnlockModal);
                }
            }
            VaultStatus::Unlocked => {
                if ui
                    .button(icon_label(icons::LOCK, "Lock Vault"))
                    .on_hover_text("Clear master key from memory and mask all secrets (Ctrl+L)")
                    .clicked()
                {
                    actions.push(UiAction::LockVault);
                }
            }
        }

        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if ui
                .button(icons::QUESTION)
                .on_hover_text("Help & Shortcuts")
                .clicked()
            {
                actions.push(UiAction::OpenHelpModal);
            }
            let theme_btn = if dark_mode {
                icon_label(icons::SUN, "Light")
            } else {
                icon_label(icons::MOON, "Dark")
            };
            if ui
                .button(theme_btn)
                .on_hover_text("Toggle light / dark theme")
                .clicked()
            {
                actions.push(UiAction::ToggleTheme);
            }
            if ui
                .button(icons::GEAR_SIX)
                .on_hover_text("Settings (Startup, History Privacy, Limits)")
                .clicked()
            {
                actions.push(UiAction::OpenSettingsModal);
            }
            if ui
                .button(icons::COMMAND)
                .on_hover_text("Command Palette (Ctrl+P)")
                .clicked()
            {
                actions.push(UiAction::OpenCommandPalette);
            }
        });
    });
}

/// Renders the bottom status bar displaying workspace path, vault state, dirty count, and timing.
pub fn render_status_bar(
    ui: &mut egui::Ui,
    controller: &WorkspaceController,
    in_flight_count: usize,
    status_message: Option<&str>,
) {
    ui.horizontal(|ui| {
        let (badge_text, badge_color) = match controller.vault_status() {
            VaultStatus::Closed => ("NO WORKSPACE", Color32::GRAY),
            VaultStatus::NoVault => ("NO VAULT", Color32::from_rgb(66, 165, 245)),
            VaultStatus::CorruptedVault => ("CORRUPTED VAULT", Color32::from_rgb(239, 83, 80)),
            VaultStatus::LockedReadOnly => ("LOCKED (READ-ONLY)", Color32::from_rgb(255, 167, 38)),
            VaultStatus::Unlocked => ("VAULT UNLOCKED", Color32::from_rgb(76, 175, 80)),
        };
        pill_badge(ui, badge_text, badge_color);

        if let Some(dir) = controller.workspace_dir() {
            ui.separator();
            ui.label(
                egui::RichText::new(dir.display().to_string())
                    .small()
                    .weak(),
            );
        }

        let dirty = controller.dirty_count();
        if dirty > 0 {
            ui.separator();
            ui.label(
                egui::RichText::new(format!("{dirty} unsaved"))
                    .small()
                    .color(Color32::from_rgb(255, 167, 38)),
            );
        }

        if let Some(msg) = status_message {
            ui.separator();
            ui.label(egui::RichText::new(msg).small());
        }

        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if in_flight_count > 0 {
                ui.spinner();
                let label = if in_flight_count == 1 {
                    "Sending request...".to_owned()
                } else {
                    format!("Sending {in_flight_count} requests...")
                };
                ui.label(egui::RichText::new(label).small());
            } else if let Some(crate::state::SelectedItem::Request { request_id, .. }) =
                controller.selected()
                && let Some(ExecutionOutcome::Success { response: resp, .. }) =
                    controller.last_response(request_id)
            {
                ui.label(
                    egui::RichText::new(format_duration(resp.elapsed()))
                        .small()
                        .weak(),
                );
                pill_badge(ui, &resp.status.to_string(), status_color(resp.status));
            }
        });
    });
}
