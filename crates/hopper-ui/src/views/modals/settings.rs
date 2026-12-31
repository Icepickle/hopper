//! Settings, keyboard shortcuts / help, and opt-in GitHub Releases update-check modals.

use eframe::egui::{self, Color32};

use crate::config::AppProxyMode;
use crate::update::{CURRENT_VERSION, GITHUB_RELEASES_PAGE_URL, UpdateCheckStatus};

use super::{ModalOutcome, render_modal_error, show_modal_dialog};

pub(super) struct SettingsModalFields<'a> {
    pub reopen_last_workspace: &'a mut bool,
    pub remember_recent_workspaces: &'a mut bool,
    pub max_recent_workspaces: &'a mut usize,
    pub persist_search_history: &'a mut bool,
    pub max_search_history: &'a mut usize,
    pub inline_preview_limit_kib: &'a mut usize,
    pub trace_body_limit_kib: &'a mut usize,
    pub default_proxy_mode: &'a mut AppProxyMode,
    pub default_proxy_url: &'a mut String,
    pub default_no_proxy: &'a mut String,
    pub recent_count: usize,
    pub search_history_count: usize,
    pub clear_recent_requested: &'a mut bool,
    pub clear_search_requested: &'a mut bool,
    pub error: &'a mut Option<String>,
}

pub(super) fn render_settings_modal(
    ctx: &egui::Context,
    f: SettingsModalFields<'_>,
) -> ModalOutcome {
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

pub(super) fn render_help_modal(ctx: &egui::Context) -> ModalOutcome {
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
                            "Open Command Palette (jump, create, move, run tests)",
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
            ui.label("• Right-click items in the tree to move, duplicate, create, import cURL, or run tests.");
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

pub(super) fn render_check_for_updates_modal(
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
                        render_release_link_buttons(
                            ui,
                            release_url,
                            "Open in Default Browser",
                            "Copy Link",
                            &mut outcome,
                        );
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
                        render_release_link_buttons(
                            ui,
                            release_url,
                            "Open Releases (Default Browser)",
                            "Copy Link",
                            &mut outcome,
                        );
                    }
                    Ok(UpdateCheckStatus::NoReleasesYet {
                        current_version,
                        releases_url,
                    }) => {
                        ui.label(format!(
                            "No published GitHub release was found yet (running v{current_version})."
                        ));
                        ui.add_space(6.0);
                        render_release_link_buttons(
                            ui,
                            releases_url,
                            "Open Releases (Default Browser)",
                            "Copy Link",
                            &mut outcome,
                        );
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

fn render_release_link_buttons(
    ui: &mut egui::Ui,
    url: &str,
    open_label: &str,
    copy_label: &str,
    outcome: &mut ModalOutcome,
) {
    ui.horizontal_wrapped(|ui| {
        if ui
            .button(open_label)
            .on_hover_text("Opens this GitHub Releases page in your OS default browser")
            .clicked()
        {
            *outcome = ModalOutcome::OpenReleaseUrl(url.to_owned());
        }
        if ui
            .button(copy_label)
            .on_hover_text("Copy the release URL so you can open it in any browser you prefer")
            .clicked()
        {
            *outcome = ModalOutcome::CopyReleaseUrl(url.to_owned());
        }
    });
}
