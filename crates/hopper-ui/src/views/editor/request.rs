//! Request editor view (URL bar, validation banner, details, KV tables, body, auth, options).

use eframe::egui::{self, Color32};
use egui_phosphor::regular as icons;
use hopper_core::{CollectionId, HttpMethod, RequestId, ValidationIssue};

use crate::state::{
    BodyKind, SecretFieldKey, SelectedItem, UrlPreview, VariableSourceLayer, WorkspaceController,
};
use crate::views::syntax::{SyntaxLanguage, highlight_code};
use crate::views::{UiAction, icon_label, method_color, method_label};

use super::assertions::render_assertions_editor;
use super::auth::{OAuth2TokenUiInfo, render_auth_editor};
use super::script::render_test_script_editor;
use super::{
    EditorAccess, EditorActivity, EditorViewState, RequestInspectionCache, format_validation_issue,
    render_kv_table, render_options_editor,
};

pub(super) fn render_request_editor(
    ui: &mut egui::Ui,
    controller: &mut WorkspaceController,
    view_state: &mut EditorViewState,
    collection_id: CollectionId,
    request_id: RequestId,
    activity: EditorActivity,
    actions: &mut Vec<UiAction>,
) {
    let in_flight = activity.in_flight;
    let oauth2_busy = activity.oauth2_busy;
    let selected_item = SelectedItem::Request {
        collection_id,
        request_id,
    };
    let dsl_diagnostics = controller.draft_script_diagnostics(selected_item);
    let access = EditorAccess {
        writable: controller.vault_status().is_writable(),
        secrets_unlocked: controller.vault_status().secrets_unlocked(),
    };
    let writable = access.writable;
    let is_dirty = controller.is_item_dirty(SelectedItem::Request {
        collection_id,
        request_id,
    });
    let auth_secret_key = SecretFieldKey::RequestAuth(collection_id, request_id);
    let revealed_auth = controller.revealed_secret_text(&auth_secret_key);
    let oauth2_info = OAuth2TokenUiInfo {
        cached: controller.cached_oauth2_token_info(&auth_secret_key),
        busy: oauth2_busy,
    };
    let fingerprint = controller.request_inspection_fingerprint(collection_id, request_id);
    let cache_hit = matches!(
        (&view_state.request_inspection_cache, fingerprint),
        (Some(c), Some(fp))
            if c.collection_id == collection_id
                && c.request_id == request_id
                && c.fingerprint == fp
    );
    if !cache_hit {
        let url_preview = controller.preview_request_url(collection_id, request_id);
        let inspected_vars = controller.inspect_request_variables(collection_id, request_id);
        view_state.request_inspection_cache = fingerprint.map(|fp| RequestInspectionCache {
            collection_id,
            request_id,
            fingerprint: fp,
            url_preview,
            inspected_vars,
        });
    }
    let validation_issues: Vec<ValidationIssue> = controller
        .last_validation(request_id)
        .map(|slice| slice.to_vec())
        .unwrap_or_default();

    let Some(draft) = controller.request_draft_mut(request_id) else {
        ui.label("Request not found.");
        return;
    };

    // Primary Request Bar: responsive horizontal_wrapped layout so controls never clip on narrow panes.
    ui.horizontal_wrapped(|ui| {
        ui.add_enabled_ui(writable, |ui| {
            let current_method = method_label(&draft.method).to_owned();
            egui::ComboBox::from_id_salt(("req_method", request_id))
                .selected_text(
                    egui::RichText::new(&current_method)
                        .color(method_color(&draft.method))
                        .strong(),
                )
                .width(86.0)
                .show_ui(ui, |ui| {
                    for candidate in [
                        HttpMethod::Get,
                        HttpMethod::Post,
                        HttpMethod::Put,
                        HttpMethod::Patch,
                        HttpMethod::Delete,
                        HttpMethod::Head,
                        HttpMethod::Options,
                        HttpMethod::Custom(draft.custom_method.clone()),
                    ] {
                        let label = match &candidate {
                            HttpMethod::Custom(_) => "CUSTOM",
                            other => method_label(other),
                        };
                        let selected = std::mem::discriminant(&draft.method)
                            == std::mem::discriminant(&candidate);
                        if ui.selectable_label(selected, label).clicked() {
                            draft.method = candidate;
                        }
                    }
                });

            if matches!(draft.method, HttpMethod::Custom(_)) {
                let resp = ui.add(
                    egui::TextEdit::singleline(&mut draft.custom_method)
                        .hint_text("METHOD")
                        .desired_width(84.0),
                );
                if resp.changed() {
                    draft.method = HttpMethod::Custom(draft.custom_method.clone());
                }
            }

            let custom_extra = if matches!(draft.method, HttpMethod::Custom(_)) {
                92.0
            } else {
                0.0
            };
            // Reserve space for method dropdown + Send + Validate + Save + optional Discard + Copy cURL.
            let reserved = (if is_dirty { 475.0 } else { 400.0 }) + custom_extra;
            let url_width = (ui.available_width() - reserved).max(140.0);
            let url_resp = ui.add(
                egui::TextEdit::singleline(&mut draft.url)
                    .hint_text("{{base_url}}/endpoint or https://api.example.com")
                    .desired_width(url_width),
            );
            // Only send on bare Enter here; Ctrl+Enter is handled by the global shortcut.
            if url_resp.lost_focus()
                && ui.input(|i| i.key_pressed(egui::Key::Enter) && !i.modifiers.command)
            {
                actions.push(UiAction::SendRequest(collection_id, request_id));
            }
        });

        if in_flight {
            if ui.button(icon_label(icons::X, "Cancel")).clicked() {
                actions.push(UiAction::CancelInFlight(request_id));
            }
        } else if ui
            .button(egui::RichText::new(icon_label(icons::PAPER_PLANE_RIGHT, "Send")).strong())
            .on_hover_text("Validate and execute request (Ctrl+Enter)")
            .clicked()
        {
            actions.push(UiAction::SendRequest(collection_id, request_id));
        }

        if ui
            .button(icon_label(icons::CHECK_CIRCLE, "Validate"))
            .on_hover_text("Run pre-flight template, URL, header, body, and options checks")
            .clicked()
        {
            actions.push(UiAction::ValidateRequest(collection_id, request_id));
        }

        if ui
            .add_enabled(
                writable && is_dirty,
                egui::Button::new(icon_label(icons::FLOPPY_DISK, "Save")),
            )
            .on_hover_text("Save changes to disk (Ctrl+S)")
            .clicked()
        {
            actions.push(UiAction::SaveCurrent);
        }

        if is_dirty
            && ui
                .button("Discard")
                .on_hover_text("Revert unsaved changes")
                .clicked()
        {
            actions.push(UiAction::DiscardCurrent);
        }

        if ui
            .button(icon_label(icons::TERMINAL, "cURL..."))
            .on_hover_text("Preview, tweak shell format (bash/PowerShell/cmd), check warnings, and copy as cURL")
            .clicked()
        {
            actions.push(UiAction::OpenCurlPreviewModal(collection_id, request_id));
        }
    });

    // Live secret-redacted resolved URL preview (updates as you type or switch Env).
    if let Some(cached) = &view_state.request_inspection_cache
        && cached.collection_id == collection_id
        && cached.request_id == request_id
    {
        if let Some(preview) = &cached.url_preview {
            match preview {
                UrlPreview::Resolved { url, warning } => {
                    ui.horizontal_wrapped(|ui| {
                        ui.label(egui::RichText::new("->").small().weak());
                        ui.label(egui::RichText::new(url).monospace().small().weak());
                        if ui
                            .small_button(icon_label(icons::COPY, "Copy"))
                            .on_hover_text("Copy resolved URL preview (secrets remain masked)")
                            .clicked()
                        {
                            actions.push(UiAction::CopyToClipboard {
                                text: url.clone(),
                                confirmation: "Copied URL preview to clipboard.".to_owned(),
                            });
                        }
                    });
                    if let Some(warn) = warning {
                        ui.label(
                            egui::RichText::new(format!("Warning: {warn}"))
                                .small()
                                .color(Color32::from_rgb(255, 167, 38)),
                        );
                    }
                }
                UrlPreview::Unresolved { issues } => {
                    if let Some(first) = issues.first() {
                        ui.label(
                            egui::RichText::new(format!("-> {}", format_validation_issue(first)))
                                .small()
                                .color(Color32::from_rgb(255, 167, 38)),
                        );
                    }
                }
            }
        }

        // Inline {{var}} inspector pills showing resolved value & winning cascading source layer.
        if !cached.inspected_vars.is_empty() {
            ui.horizontal_wrapped(|ui| {
                ui.label(egui::RichText::new("Vars:").small().weak());
                for var in &cached.inspected_vars {
                    let token = if var.optional {
                        format!("{{{{?{}}}}}", var.key)
                    } else {
                        format!("{{{{{}}}}}", var.key)
                    };
                    let (color, status_text) = match (&var.source, &var.display_value) {
                        (VariableSourceLayer::Missing, _) if var.optional => (
                            Color32::from_rgb(120, 144, 156),
                            "Optional (not set — expands to empty)".to_owned(),
                        ),
                        (VariableSourceLayer::Missing, _) => (
                            Color32::from_rgb(239, 83, 80),
                            "Missing — define in Base, Named Env, or Folder".to_owned(),
                        ),
                        (_, None) if var.is_secret => (
                            Color32::from_rgb(255, 167, 38),
                            format!("<unset secret>  ({})", var.source.label()),
                        ),
                        (_, None) => (
                            Color32::from_rgb(120, 144, 156),
                            format!("<empty>  ({})", var.source.label()),
                        ),
                        (_, Some(val)) if var.is_secret => (
                            Color32::from_rgb(171, 71, 188),
                            format!("{val}  •  Source: {}", var.source.label()),
                        ),
                        (_, Some(val)) => (
                            Color32::from_rgb(76, 175, 80),
                            format!("{val}  •  Source: {}", var.source.label()),
                        ),
                    };

                    let pill_resp = ui
                        .add(
                            egui::Button::new(
                                egui::RichText::new(&token).monospace().small().color(color),
                            )
                            .frame(true)
                            .corner_radius(4.0),
                        )
                        .on_hover_text(format!(
                            "{token}\n{status_text}\nClick to open Environments"
                        ));
                    if pill_resp.clicked() {
                        actions.push(UiAction::JumpToEnvironments);
                    }
                }
            });
        }
    }

    // Pre-flight validation banner (when issues exist).
    if !validation_issues.is_empty() {
        ui.add_space(6.0);
        egui::Frame::new()
            .fill(Color32::from_rgba_unmultiplied(239, 83, 80, 28))
            .stroke(egui::Stroke::new(1.0, Color32::from_rgb(239, 83, 80)))
            .corner_radius(4.0)
            .inner_margin(egui::Margin::same(8))
            .show(ui, |ui| {
                ui.label(
                    egui::RichText::new(format!(
                        "Pre-flight validation found {} issue(s):",
                        validation_issues.len()
                    ))
                    .color(Color32::from_rgb(239, 83, 80))
                    .strong(),
                );
                for issue in &validation_issues {
                    ui.label(format!("• {}", format_validation_issue(issue)));
                }
            });
    }

    ui.add_space(8.0);

    // Section 1: Details (Name & Description)
    egui::CollapsingHeader::new("Details")
        .id_salt(("req_details", request_id))
        .default_open(false)
        .show(ui, |ui| {
            ui.add_enabled_ui(writable, |ui| {
                egui::Grid::new(("req_details_grid", request_id))
                    .num_columns(2)
                    .spacing([8.0, 6.0])
                    .show(ui, |ui| {
                        ui.label("Name:");
                        ui.add(egui::TextEdit::singleline(&mut draft.name).desired_width(320.0));
                        ui.end_row();

                        ui.label("Description:");
                        ui.add(
                            egui::TextEdit::multiline(&mut draft.description)
                                .desired_rows(2)
                                .desired_width(320.0)
                                .hint_text("Optional documentation note..."),
                        );
                        ui.end_row();
                    });
            });
        });

    // Section 2: Query Parameters
    egui::CollapsingHeader::new(format!("Query Parameters ({})", draft.query_params.len()))
        .id_salt(("req_query", request_id))
        .default_open(!draft.query_params.is_empty())
        .show(ui, |ui| {
            render_kv_table(
                ui,
                format!("query_kv_{request_id}"),
                &mut draft.query_params,
                writable,
                "Key (e.g. page)",
                "Value or {{var}}",
                &mut view_state.focus_kv_row,
            );
        });

    // Section 3: Headers
    egui::CollapsingHeader::new(format!("Headers ({})", draft.headers.len()))
        .id_salt(("req_headers", request_id))
        .default_open(true)
        .show(ui, |ui| {
            render_kv_table(
                ui,
                format!("header_kv_{request_id}"),
                &mut draft.headers,
                writable,
                "Header-Name",
                "Value or {{var}}",
                &mut view_state.focus_kv_row,
            );
        });

    // Section 4: Body
    egui::CollapsingHeader::new("Body")
        .id_salt(("req_body", request_id))
        .default_open(draft.body_kind != BodyKind::None)
        .show(ui, |ui| {
            ui.add_enabled_ui(writable, |ui| {
                ui.horizontal_wrapped(|ui| {
                    for (kind, label) in [
                        (BodyKind::None, "None"),
                        (BodyKind::Json, "JSON"),
                        (BodyKind::Xml, "XML"),
                        (BodyKind::Text, "Raw Text"),
                        (BodyKind::FormUrlEncoded, "URL-Encoded"),
                        (BodyKind::MultipartForm, "Multipart / File"),
                    ] {
                        if ui
                            .selectable_label(draft.body_kind == kind, label)
                            .clicked()
                        {
                            draft.body_kind = kind;
                            match kind {
                                BodyKind::Json if draft.body_content_type.is_empty() => {
                                    draft.body_content_type = "application/json".to_owned();
                                }
                                BodyKind::Xml
                                    if draft.body_content_type.is_empty()
                                        || draft.body_content_type == "application/json" =>
                                {
                                    draft.body_content_type = "application/xml".to_owned();
                                }
                                BodyKind::Json if draft.body_content_type == "application/xml" => {
                                    draft.body_content_type = "application/json".to_owned();
                                }
                                _ => {}
                            }
                        }
                    }
                });

                if matches!(
                    draft.body_kind,
                    BodyKind::Json | BodyKind::Xml | BodyKind::Text
                ) {
                    ui.horizontal_wrapped(|ui| {
                        ui.label("Content-Type:");
                        ui.add(
                            egui::TextEdit::singleline(&mut draft.body_content_type)
                                .hint_text("application/json")
                                .desired_width(180.0),
                        );

                        if draft.body_kind == BodyKind::Json
                            && ui.small_button("Format JSON").clicked()
                        {
                            match serde_json::from_str::<serde_json::Value>(&draft.body_content) {
                                Ok(parsed) => {
                                    if let Ok(pretty) = serde_json::to_string_pretty(&parsed) {
                                        draft.body_content = pretty;
                                    }
                                }
                                Err(err) => {
                                    actions.push(UiAction::ReportError(format!(
                                        "Cannot format JSON: {err}"
                                    )));
                                }
                            }
                        }

                        if draft.body_kind == BodyKind::Xml
                            && ui.small_button("Format XML").clicked()
                        {
                            match hopper_core::format_xml_pretty(&draft.body_content) {
                                Ok(pretty) => {
                                    draft.body_content = pretty;
                                }
                                Err(err) => {
                                    actions.push(UiAction::ReportError(format!(
                                        "Cannot format XML: {err}"
                                    )));
                                }
                            }
                        }
                    });
                }

                match draft.body_kind {
                    BodyKind::None => {}
                    BodyKind::Json | BodyKind::Xml | BodyKind::Text => {
                        ui.add_space(4.0);
                        let lang = match draft.body_kind {
                            BodyKind::Json => SyntaxLanguage::Json,
                            BodyKind::Xml => SyntaxLanguage::Xml,
                            _ => SyntaxLanguage::Plain,
                        };
                        let dark_mode = ui.visuals().dark_mode;
                        let mut layouter =
                            |ui: &egui::Ui, buf: &dyn egui::TextBuffer, wrap_width: f32| {
                                let job = highlight_code(buf.as_str(), lang, dark_mode, wrap_width);
                                ui.fonts_mut(|f| f.layout_job(job))
                            };
                        ui.add(
                            egui::TextEdit::multiline(&mut draft.body_content)
                                .code_editor()
                                .layouter(&mut layouter)
                                .desired_rows(8)
                                .desired_width(ui.available_width()),
                        );
                    }
                    BodyKind::FormUrlEncoded => {
                        ui.add_space(4.0);
                        render_kv_table(
                            ui,
                            format!("form_kv_{request_id}"),
                            &mut draft.body_form_fields,
                            writable,
                            "field_name",
                            "value or {{var}}",
                            &mut view_state.focus_kv_row,
                        );
                    }
                    BodyKind::MultipartForm => {
                        ui.add_space(4.0);
                        render_multipart_table(
                            ui,
                            request_id,
                            &mut draft.body_multipart_fields,
                            writable,
                            actions,
                        );
                    }
                }
            });
        });

    // Section 5: Authentication
    egui::CollapsingHeader::new("Authentication")
        .id_salt(("req_auth", request_id))
        .default_open(false)
        .show(ui, |ui| {
            render_auth_editor(
                ui,
                ("req_auth_ed", request_id),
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

    // Section 6: Request Options (Cascading + Template-enabled)
    egui::CollapsingHeader::new("Request Options (Cascading)")
        .id_salt(("req_opts", request_id))
        .default_open(false)
        .show(ui, |ui| {
            render_options_editor(
                ui,
                ("req_opts_grid", request_id),
                &mut draft.options,
                writable,
            );
        });

    // Section 7: Inline Declarative Assertions
    egui::CollapsingHeader::new(format!("Assertions ({})", draft.assertions.len()))
        .id_salt(("req_assertions", request_id))
        .default_open(!draft.assertions.is_empty())
        .show(ui, |ui| {
            render_assertions_editor(ui, request_id, &mut draft.assertions, writable);
        });

    // Section 8: Reusable Test Cases & Top-Level Entrypoints (Hopper Test DSL)
    let has_script = !draft.test_script.trim().is_empty();
    let dsl_title = if dsl_diagnostics.is_empty() {
        "Test Cases (DSL)".to_owned()
    } else {
        format!("Test Cases (DSL — {} issue(s))", dsl_diagnostics.len())
    };
    egui::CollapsingHeader::new(dsl_title)
        .id_salt(("req_test_dsl", request_id))
        .default_open(has_script || !dsl_diagnostics.is_empty())
        .show(ui, |ui| {
            render_test_script_editor(
                ui,
                ("req_test_dsl_edit", request_id),
                selected_item,
                &mut draft.test_script,
                &dsl_diagnostics,
                writable,
                actions,
            );
        });
}

fn render_multipart_table(
    ui: &mut egui::Ui,
    request_id: RequestId,
    fields: &mut Vec<hopper_core::MultipartField>,
    writable: bool,
    actions: &mut Vec<UiAction>,
) {
    let mut remove_idx = None;
    let avail = ui.available_width();
    let name_width = (avail * 0.24).clamp(100.0, 220.0);
    let val_width = (avail - name_width - 170.0).max(120.0);

    egui::Grid::new(("multipart_grid", request_id))
        .num_columns(5)
        .spacing([6.0, 4.0])
        .show(ui, |ui| {
            ui.label(egui::RichText::new("On").small().weak());
            ui.label(egui::RichText::new("Name").small().weak());
            ui.label(egui::RichText::new("Type").small().weak());
            ui.label(egui::RichText::new("Value / File Path").small().weak());
            ui.label("");
            ui.end_row();

            for (idx, field) in fields.iter_mut().enumerate() {
                ui.add_enabled(writable, egui::Checkbox::new(&mut field.enabled, ""));
                ui.add_enabled(
                    writable,
                    egui::TextEdit::singleline(&mut field.name)
                        .hint_text("field")
                        .desired_width(name_width),
                );

                let is_file = matches!(field.value, hopper_core::MultipartFieldValue::File { .. });
                let mut kind_file = is_file;
                ui.add_enabled_ui(writable, |ui| {
                    egui::ComboBox::from_id_salt(("mp_kind", request_id, idx))
                        .selected_text(if kind_file { "File" } else { "Text" })
                        .width(58.0)
                        .show_ui(ui, |ui| {
                            ui.selectable_value(&mut kind_file, false, "Text");
                            ui.selectable_value(&mut kind_file, true, "File");
                        });
                });
                if kind_file != is_file {
                    field.value = if kind_file {
                        hopper_core::MultipartFieldValue::File {
                            path: String::new(),
                            content_type: None,
                        }
                    } else {
                        hopper_core::MultipartFieldValue::Text {
                            value: String::new(),
                        }
                    };
                }

                match &mut field.value {
                    hopper_core::MultipartFieldValue::Text { value } => {
                        ui.add_enabled(
                            writable,
                            egui::TextEdit::singleline(value)
                                .hint_text("Value or {{var}}")
                                .desired_width(val_width),
                        );
                    }
                    hopper_core::MultipartFieldValue::File { path, .. } => {
                        ui.horizontal(|ui| {
                            ui.add_enabled(
                                writable,
                                egui::TextEdit::singleline(path)
                                    .hint_text("/path/to/file or {{file_path}}")
                                    .desired_width((val_width - 74.0).max(80.0)),
                            );
                            if ui
                                .add_enabled(
                                    writable,
                                    egui::Button::new(icon_label(icons::FOLDER_OPEN, "File"))
                                        .small(),
                                )
                                .on_hover_text("Browse local file to upload")
                                .clicked()
                            {
                                actions.push(UiAction::PickMultipartFile {
                                    request_id,
                                    row_index: idx,
                                });
                            }
                        });
                    }
                }

                if ui
                    .add_enabled(writable, egui::Button::new(icons::X).small())
                    .on_hover_text("Remove field")
                    .clicked()
                {
                    remove_idx = Some(idx);
                }
                ui.end_row();
            }
        });

    if let Some(idx) = remove_idx {
        fields.remove(idx);
    }

    ui.add_space(4.0);
    ui.horizontal(|ui| {
        if ui
            .add_enabled(
                writable,
                egui::Button::new(icon_label(icons::PLUS, "Add Text Field")).small(),
            )
            .clicked()
        {
            fields.push(hopper_core::MultipartField::text("", ""));
        }
        if ui
            .add_enabled(
                writable,
                egui::Button::new(icon_label(icons::FOLDER_OPEN, "Add File Field")).small(),
            )
            .clicked()
        {
            fields.push(hopper_core::MultipartField::file("file", "", None));
        }
    });
}
