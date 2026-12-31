//! Import cURL, OpenAPI/Swagger, secret-free collection export, and multi-shell cURL preview modals.

use eframe::egui::{self, Color32};
use hopper_core::{CollectionId, FolderId};
use hopper_import::{CurlShell, OpenApiImportOverrides, OpenApiImportPreview};
use zeroize::Zeroizing;

use super::{IMPORT_CURL_INPUT_ID, ModalOutcome, render_modal_error, show_modal_dialog};

pub(super) fn render_import_curl_modal(
    ctx: &egui::Context,
    collections: &[(CollectionId, String)],
    target_collection_id: &mut Option<CollectionId>,
    parent_folder_id: Option<FolderId>,
    command: &mut String,
    focus_input: &mut bool,
    error: Option<&str>,
) -> ModalOutcome {
    show_modal_dialog(
        ctx,
        "modal_import_curl",
        "Import cURL Command",
        480.0,
        true,
        |ui| {
            let mut outcome = ModalOutcome::KeepOpen;
            if parent_folder_id.is_none() {
                ui.horizontal(|ui| {
                    ui.label("Target collection:");
                    let selected_name = target_collection_id
                        .and_then(|id| {
                            collections
                                .iter()
                                .find(|(cid, _)| *cid == id)
                                .map(|(_, n)| n.as_str())
                        })
                        .unwrap_or("New collection (Imported cURL)");
                    egui::ComboBox::from_id_salt("import_curl_target_col")
                        .selected_text(selected_name)
                        .width(240.0)
                        .show_ui(ui, |ui| {
                            ui.selectable_value(
                                target_collection_id,
                                None,
                                "New collection (Imported cURL)",
                            );
                            for (cid, cname) in collections {
                                ui.selectable_value(target_collection_id, Some(*cid), cname);
                            }
                        });
                });
                ui.add_space(6.0);
            }

            ui.label("Paste a POSIX curl command (e.g., from DevTools or API docs):");
            let resp = ui.add(
                egui::TextEdit::multiline(command)
                    .id(egui::Id::unique(IMPORT_CURL_INPUT_ID))
                    .code_editor()
                    .desired_rows(6)
                    .desired_width(460.0)
                    .hint_text("curl -X POST 'https://api.example.com/v1/items' -H 'Content-Type: application/json' -d '{\"name\":\"demo\"}'"),
            );
            if *focus_input {
                resp.request_focus();
                *focus_input = false;
            }
            ui.add_space(4.0);
            ui.label(
                egui::RichText::new(
                    "Security: literal Bearer tokens or Basic passwords are never saved in plaintext (encrypted if vault is unlocked, otherwise left unset as a secret placeholder).",
                )
                .small()
                .weak(),
            );
            render_modal_error(ui, error);
            ui.add_space(10.0);
            ui.horizontal(|ui| {
                if ui.button("Import Request").clicked() {
                    outcome = ModalOutcome::SubmitImportCurl {
                        target_collection_id: *target_collection_id,
                        parent_folder_id,
                        command: Zeroizing::new(command.clone()),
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

pub(super) fn render_import_openapi_modal(
    ctx: &egui::Context,
    preview: &OpenApiImportPreview,
    collection_name: &mut String,
    base_url: &mut String,
    servers: &mut [(String, String)],
    focus_input: &mut bool,
    error: Option<&str>,
) -> ModalOutcome {
    show_modal_dialog(
        ctx,
        "modal_import_openapi",
        "Import OpenAPI / Swagger Specification",
        500.0,
        true,
        |ui| {
            let mut outcome = ModalOutcome::KeepOpen;
            ui.horizontal_wrapped(|ui| {
                ui.label(
                    egui::RichText::new(&preview.spec_version)
                        .monospace()
                        .strong(),
                );
                ui.separator();
                ui.label(format!("{} endpoint(s)", preview.endpoint_count));
                if !preview.tag_folders.is_empty() {
                    ui.separator();
                    ui.label(format!("{} tag folder(s)", preview.tag_folders.len()));
                }
            });
            ui.add_space(8.0);

            egui::Grid::new("import_openapi_meta")
                .num_columns(2)
                .spacing([8.0, 6.0])
                .show(ui, |ui| {
                    ui.label("Collection name:");
                    let name_resp =
                        ui.add(egui::TextEdit::singleline(collection_name).desired_width(340.0));
                    if *focus_input {
                        name_resp.request_focus();
                        *focus_input = false;
                    }
                    ui.end_row();

                    if servers.len() <= 1 {
                        ui.label("Base URL ({{base_url}}):");
                        ui.add(
                            egui::TextEdit::singleline(base_url)
                                .hint_text("https://api.example.com/v1")
                                .desired_width(340.0),
                        );
                        ui.end_row();
                    }
                });

            if servers.len() > 1 {
                ui.add_space(6.0);
                ui.label(
                    egui::RichText::new(
                        "Derived Named Environments (edit names or base_url values in-place):",
                    )
                    .small()
                    .strong(),
                );
                egui::ScrollArea::vertical()
                    .id_salt("openapi_servers_scroll")
                    .max_height(140.0)
                    .show(ui, |ui| {
                        for (idx, (env_name, env_url)) in servers.iter_mut().enumerate() {
                            ui.push_id(idx, |ui| {
                                ui.horizontal(|ui| {
                                    ui.add(
                                        egui::TextEdit::singleline(env_name)
                                            .hint_text("Env name")
                                            .desired_width(120.0),
                                    );
                                    ui.add(
                                        egui::TextEdit::singleline(env_url)
                                            .hint_text("https://...")
                                            .desired_width(320.0),
                                    );
                                });
                            });
                        }
                    });
            }

            ui.add_space(6.0);
            ui.label(
                egui::RichText::new(
                    "All imported requests use {{base_url}}/path so you can switch or adjust hosts without editing individual endpoints.",
                )
                .small()
                .weak(),
            );

            if !preview.warnings.is_empty() {
                ui.add_space(6.0);
                for warn in preview.warnings.iter().take(4) {
                    ui.label(
                        egui::RichText::new(format!("• {warn}"))
                            .small()
                            .color(Color32::from_rgb(255, 167, 38)),
                    );
                }
            }

            render_modal_error(ui, error);
            ui.add_space(10.0);
            ui.horizontal(|ui| {
                if ui.button("Import Collection").clicked() {
                    let overrides = if servers.len() > 1 {
                        OpenApiImportOverrides {
                            collection_name: Some(collection_name.clone()),
                            base_url_override: None,
                            server_overrides: servers.to_vec(),
                        }
                    } else {
                        OpenApiImportOverrides {
                            collection_name: Some(collection_name.clone()),
                            base_url_override: Some(base_url.clone()),
                            server_overrides: Vec::new(),
                        }
                    };
                    outcome = ModalOutcome::SubmitImportOpenApi { overrides };
                }
                if ui.button("Cancel").clicked() {
                    outcome = ModalOutcome::Close;
                }
            });
            outcome
        },
    )
}

pub(super) fn render_export_collection_modal(
    ctx: &egui::Context,
    collection_id: CollectionId,
    collection_name: &str,
    include_named_environments: &mut bool,
    error: Option<&str>,
) -> ModalOutcome {
    show_modal_dialog(
        ctx,
        "modal_export_collection",
        "Export Secret-Free Collection",
        420.0,
        true,
        |ui| {
            let mut outcome = ModalOutcome::KeepOpen;
            ui.label(format!("Collection: {collection_name}"));
            ui.add_space(6.0);
            ui.label(
                egui::RichText::new(
                    "• All encrypted secret values (environment variables and auth credentials) are stripped to unset (None).",
                )
                .small(),
            );
            ui.label(
                egui::RichText::new(
                    "• Variable key names and secret auth slots remain intact so teammates' Validate flags exactly what to fill in.",
                )
                .small(),
            );
            ui.add_space(8.0);
            ui.checkbox(
                include_named_environments,
                "Include named environments (secret values still stripped)",
            );
            render_modal_error(ui, error);
            ui.add_space(10.0);
            ui.horizontal(|ui| {
                if ui.button("Export JSON...").clicked() {
                    outcome = ModalOutcome::SubmitExportCollection {
                        collection_id,
                        include_named_environments: *include_named_environments,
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

#[allow(clippy::too_many_arguments)]
pub(super) fn render_preview_curl_modal(
    ctx: &egui::Context,
    request_name: &str,
    shell: &mut CurlShell,
    posix: &str,
    powershell: &str,
    cmd: &str,
    editable_command: &mut String,
    warnings: &[String],
) -> ModalOutcome {
    let max_body_height = (ctx.content_rect().height() - 140.0).max(200.0);
    show_modal_dialog(
        ctx,
        "modal_preview_curl",
        "Preview & Copy as cURL",
        560.0,
        true,
        |ui| {
            let mut outcome = ModalOutcome::KeepOpen;
            egui::ScrollArea::vertical()
                .max_height(max_body_height)
                .show(ui, |ui| {
                    ui.label(egui::RichText::new(format!("Request: {request_name}")).strong());
                    ui.add_space(6.0);

                    ui.horizontal_wrapped(|ui| {
                        ui.label("Target shell:");
                        for candidate in
                            [CurlShell::Posix, CurlShell::PowerShell, CurlShell::Cmd]
                        {
                            if ui
                                .selectable_label(*shell == candidate, candidate.label())
                                .clicked()
                                && *shell != candidate
                            {
                                *shell = candidate;
                                *editable_command = match candidate {
                                    CurlShell::Posix => posix.to_owned(),
                                    CurlShell::PowerShell => powershell.to_owned(),
                                    CurlShell::Cmd => cmd.to_owned(),
                                };
                            }
                        }
                    });

                    if !warnings.is_empty() {
                        ui.add_space(6.0);
                        egui::Frame::new()
                            .fill(Color32::from_rgba_unmultiplied(255, 167, 38, 22))
                            .stroke(egui::Stroke::new(1.0, Color32::from_rgb(255, 167, 38)))
                            .corner_radius(4.0)
                            .inner_margin(egui::Margin::same(8))
                            .show(ui, |ui| {
                                ui.label(
                                    egui::RichText::new(format!(
                                        "Pre-copy warnings ({})",
                                        warnings.len()
                                    ))
                                    .color(Color32::from_rgb(255, 167, 38))
                                    .small()
                                    .strong(),
                                );
                                for warn in warnings {
                                    ui.label(
                                        egui::RichText::new(format!("• {warn}"))
                                            .color(Color32::from_rgb(255, 193, 7))
                                            .small(),
                                    );
                                }
                            });
                    }

                    ui.add_space(6.0);
                    ui.label(
                        egui::RichText::new(
                            "Review or tweak the command before copying (edits here do not modify the saved request):",
                        )
                        .small()
                        .weak(),
                    );
                    egui::ScrollArea::vertical()
                        .id_salt("preview_curl_editor_scroll")
                        .max_height(220.0)
                        .show(ui, |ui| {
                            ui.add(
                                egui::TextEdit::multiline(editable_command)
                                    .code_editor()
                                    .desired_rows(7)
                                    .desired_width(530.0),
                            );
                        });
                });

            let generated_for_shell = match *shell {
                CurlShell::Posix => posix,
                CurlShell::PowerShell => powershell,
                CurlShell::Cmd => cmd,
            };

            ui.add_space(10.0);
            ui.horizontal(|ui| {
                if ui.button("Copy to Clipboard").clicked() {
                    outcome =
                        ModalOutcome::CopyCurlPreview(Zeroizing::new(editable_command.clone()));
                }
                if editable_command != generated_for_shell
                    && ui
                        .button("Reset")
                        .on_hover_text("Restore the generated command for this shell")
                        .clicked()
                {
                    *editable_command = generated_for_shell.to_owned();
                }
                if ui.button("Close").clicked() {
                    outcome = ModalOutcome::Close;
                }
            });
            outcome
        },
    )
}
