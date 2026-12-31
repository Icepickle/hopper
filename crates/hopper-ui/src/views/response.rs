//! Right pane: HTTP response viewer (formatted/raw body, headers) and wire-level trace/timings.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use eframe::egui::{self, Color32};
use egui_phosphor::regular as icons;
use hopper_core::{AssertionResult, HttpResponse, MAX_TRACE_BODY_BYTES, RequestId, TestRunReport};

pub use hopper_core::{
    MAX_INLINE_PREVIEW_BYTES, ResponsePreview as CachedResponsePreview, build_response_preview,
    build_response_preview_with_limit,
};

use crate::state::{
    ExecutionOutcome, RequestAttemptSummary, SelectedItem, TraceExportFormat, WorkspaceController,
    format_outcome_trace_with_limit,
};
use crate::views::syntax::{SyntaxLanguage, detect_language, highlight_code};
use crate::views::{
    UiAction, dropdown_label, format_bytes, format_duration, icon_label, method_color,
    method_label, pill_badge, status_color,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ResponseGalleyKey {
    request_id: RequestId,
    generation: u64,
    pretty_json: bool,
    dark_mode: bool,
    wrap_width_bits: u32,
    pixels_per_point_bits: u32,
}

/// UI-only view toggles and per-response preview/galley cache for the response pane.
pub struct ResponseViewState {
    pub pretty_json: bool,
    pub inline_preview_limit_bytes: usize,
    pub trace_body_limit_bytes: usize,
    cache: HashMap<RequestId, (u64, Arc<CachedResponsePreview>)>,
    galley_cache: Option<(ResponseGalleyKey, Arc<egui::Galley>)>,
}

impl std::fmt::Debug for ResponseViewState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResponseViewState")
            .field("pretty_json", &self.pretty_json)
            .field(
                "inline_preview_limit_bytes",
                &self.inline_preview_limit_bytes,
            )
            .field("trace_body_limit_bytes", &self.trace_body_limit_bytes)
            .field("cached_previews", &self.cache.len())
            .finish()
    }
}

impl Default for ResponseViewState {
    fn default() -> Self {
        Self {
            pretty_json: true,
            inline_preview_limit_bytes: MAX_INLINE_PREVIEW_BYTES,
            trace_body_limit_bytes: MAX_TRACE_BODY_BYTES,
            cache: HashMap::new(),
            galley_cache: None,
        }
    }
}

impl ResponseViewState {
    /// Updates configured inline preview and trace body caps, invalidating cached previews if changed.
    pub fn set_limits(&mut self, inline_preview_limit_bytes: usize, trace_body_limit_bytes: usize) {
        if self.inline_preview_limit_bytes != inline_preview_limit_bytes {
            self.inline_preview_limit_bytes = inline_preview_limit_bytes;
            self.cache.clear();
            self.galley_cache = None;
        }
        self.trace_body_limit_bytes = trace_body_limit_bytes;
    }

    /// Clears all cached response previews and highlighted galleys (e.g., on workspace switch).
    pub fn clear_cache(&mut self) {
        self.cache.clear();
        self.galley_cache = None;
    }

    /// Invalidates any cached preview and galley for a single request.
    pub fn invalidate(&mut self, request_id: RequestId) {
        self.cache.remove(&request_id);
        if self
            .galley_cache
            .as_ref()
            .is_some_and(|(k, _)| k.request_id == request_id)
        {
            self.galley_cache = None;
        }
    }

    fn preview_for(
        &mut self,
        request_id: RequestId,
        generation: u64,
        resp: &HttpResponse,
    ) -> Arc<CachedResponsePreview> {
        let needs_rebuild = self
            .cache
            .get(&request_id)
            .is_none_or(|(cached_gen, _)| *cached_gen != generation);
        if needs_rebuild {
            let preview = Arc::new(build_response_preview_with_limit(
                resp,
                self.inline_preview_limit_bytes,
            ));
            self.cache.insert(request_id, (generation, preview));
            if self
                .galley_cache
                .as_ref()
                .is_some_and(|(k, _)| k.request_id == request_id)
            {
                self.galley_cache = None;
            }
        }
        Arc::clone(&self.cache[&request_id].1)
    }
}

/// Renders the right response & wire trace pane for the currently selected item (plus any active
/// or completed batch Test Run Report).
pub fn render_response_pane(
    ui: &mut egui::Ui,
    controller: &WorkspaceController,
    view_state: &mut ResponseViewState,
    response_generation: u64,
    in_flight_since: Option<(RequestId, Instant)>,
    test_run_since: Option<Instant>,
    actions: &mut Vec<UiAction>,
) {
    if let Some(started_at) = test_run_since {
        ui.horizontal_wrapped(|ui| {
            ui.spinner();
            ui.label(
                egui::RichText::new(format!(
                    "Running tests... ({})",
                    format_duration(started_at.elapsed())
                ))
                .strong(),
            );
        });
        ui.separator();
    } else if let Some((scope_title, report)) = controller.last_test_report() {
        let is_request_selected =
            matches!(controller.selected(), Some(SelectedItem::Request { .. }));
        render_test_run_report_section(ui, scope_title, report, !is_request_selected, actions);
        if is_request_selected {
            ui.separator();
        } else {
            return;
        }
    }

    let Some(SelectedItem::Request { request_id, .. }) = controller.selected() else {
        ui.vertical_centered(|ui| {
            ui.add_space(36.0);
            ui.label(
                egui::RichText::new(
                    "Select an HTTP request and press Send (Ctrl+Enter) to view response & wire trace, or right-click an item with assertions and choose Run Tests.",
                )
                .weak(),
            );
        });
        return;
    };

    if let Some((active_req, started_at)) = in_flight_since
        && active_req == request_id
    {
        ui.vertical_centered(|ui| {
            ui.add_space(36.0);
            ui.spinner();
            ui.add_space(8.0);
            ui.label(format!(
                "Executing request... ({})",
                format_duration(started_at.elapsed())
            ));
            ui.add_space(8.0);
            if ui.button("Cancel Request").clicked() {
                actions.push(UiAction::CancelInFlight(request_id));
            }
        });
        return;
    }

    let Some(outcome) = controller.last_response(request_id) else {
        ui.vertical_centered(|ui| {
            ui.add_space(36.0);
            ui.label(egui::RichText::new("No response yet.").weak());
            ui.label(
                egui::RichText::new("Press Send (Ctrl+Enter) to execute this request.")
                    .small()
                    .weak(),
            );
        });
        return;
    };

    match outcome {
        ExecutionOutcome::Success { response, attempt } => {
            render_http_response(
                ui,
                request_id,
                outcome,
                response,
                attempt,
                controller.last_assertions(request_id),
                view_state,
                response_generation,
                actions,
            );
        }
        ExecutionOutcome::ValidationFailed(issues) => {
            ui.label(
                egui::RichText::new(format!(
                    "Request blocked by {} pre-flight validation issue(s).",
                    issues.len()
                ))
                .color(Color32::from_rgb(239, 83, 80))
                .strong(),
            );
            ui.label(
                egui::RichText::new("Fix the highlighted issues in the center editor and retry.")
                    .small()
                    .weak(),
            );
        }
        ExecutionOutcome::HttpFailed { error, attempt } => {
            ui.horizontal_wrapped(|ui| {
                let badge = match error {
                    hopper_core::HttpError::Timeout => "TIMEOUT",
                    hopper_core::HttpError::TooManyRedirects { .. } => "TOO MANY REDIRECTS",
                    _ => "TRANSPORT ERROR",
                };
                pill_badge(ui, badge, Color32::from_rgb(239, 83, 80));
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    render_trace_export_menu(
                        ui,
                        request_id,
                        outcome,
                        view_state.trace_body_limit_bytes,
                        actions,
                    );
                });
            });
            ui.add_space(8.0);
            ui.label(error.to_string());
            ui.add_space(10.0);
            ui.separator();
            egui::ScrollArea::vertical()
                .id_salt(("failed_attempt_scroll", request_id))
                .show(ui, |ui| {
                    egui::CollapsingHeader::new("Request Attempt Trace (Debug)")
                        .id_salt(("failed_attempt_trace", request_id))
                        .default_open(true)
                        .show(ui, |ui| {
                            render_attempt_summary(
                                ui,
                                ("failed_attempt_grid", request_id),
                                attempt,
                                actions,
                            );
                        });
                });
        }
        ExecutionOutcome::Error(msg) => {
            pill_badge(ui, "ERROR", Color32::from_rgb(239, 83, 80));
            ui.add_space(8.0);
            ui.label(msg.as_str());
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn render_http_response(
    ui: &mut egui::Ui,
    request_id: RequestId,
    outcome: &ExecutionOutcome,
    resp: &HttpResponse,
    attempt: &RequestAttemptSummary,
    assertions: &[AssertionResult],
    view_state: &mut ResponseViewState,
    response_generation: u64,
    actions: &mut Vec<UiAction>,
) {
    let preview = view_state.preview_for(request_id, response_generation, resp);

    // Summary bar: status, protocol, total time, body size, and copy/save/trace actions.
    // On narrow panes, stack actions onto a second row so they never overlap timing/size labels.
    let min_single_row_width = if resp.decoded_content_encoding.is_some() {
        660.0
    } else {
        560.0
    };
    let single_row = ui.available_width() >= min_single_row_width;

    let render_actions = |ui: &mut egui::Ui, actions: &mut Vec<UiAction>| {
        if !preview.is_binary
            && ui
                .small_button(icon_label(icons::COPY, "Copy Body"))
                .clicked()
        {
            let text = if view_state.pretty_json {
                preview
                    .pretty_preview
                    .as_deref()
                    .unwrap_or(&preview.raw_preview)
            } else {
                &preview.raw_preview
            };
            actions.push(UiAction::CopyToClipboard {
                text: text.to_owned(),
                confirmation: "Copied response body to clipboard.".to_owned(),
            });
        }
        if ui
            .small_button(icon_label(icons::FLOPPY_DISK, "Save Body..."))
            .clicked()
        {
            actions.push(UiAction::SaveResponseToFile(request_id));
        }
        render_trace_export_menu(
            ui,
            request_id,
            outcome,
            view_state.trace_body_limit_bytes,
            actions,
        );
    };

    ui.horizontal_wrapped(|ui| {
        pill_badge(
            ui,
            &format!("HTTP {}", resp.status),
            status_color(resp.status),
        );
        if let Some(proto) = &resp.protocol {
            pill_badge(ui, proto, Color32::from_rgb(120, 144, 156));
        }
        ui.label(egui::RichText::new(format_duration(resp.elapsed())).strong());
        ui.label(egui::RichText::new(format_bytes(resp.body.len())).weak());
        if let Some(enc) = &resp.decoded_content_encoding {
            let label = match resp.wire_body_len {
                Some(wire) => format!(
                    "decoded {enc} ({} -> {})",
                    format_bytes(wire),
                    format_bytes(resp.body.len())
                ),
                None => format!("decoded {enc}"),
            };
            pill_badge(ui, &label, Color32::from_rgb(0, 150, 136));
        }
        if !assertions.is_empty() {
            let passed = assertions.iter().filter(|a| a.passed).count();
            let total = assertions.len();
            let color = if passed == total {
                Color32::from_rgb(76, 175, 80)
            } else {
                Color32::from_rgb(239, 83, 80)
            };
            pill_badge(ui, &format!("Tests {passed}/{total}"), color);
        }

        if single_row {
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                render_trace_export_menu(
                    ui,
                    request_id,
                    outcome,
                    view_state.trace_body_limit_bytes,
                    actions,
                );
                if ui
                    .small_button(icon_label(icons::FLOPPY_DISK, "Save Body..."))
                    .clicked()
                {
                    actions.push(UiAction::SaveResponseToFile(request_id));
                }
                if !preview.is_binary
                    && ui
                        .small_button(icon_label(icons::COPY, "Copy Body"))
                        .clicked()
                {
                    let text = if view_state.pretty_json {
                        preview
                            .pretty_preview
                            .as_deref()
                            .unwrap_or(&preview.raw_preview)
                    } else {
                        &preview.raw_preview
                    };
                    actions.push(UiAction::CopyToClipboard {
                        text: text.to_owned(),
                        confirmation: "Copied response body to clipboard.".to_owned(),
                    });
                }
            });
        }
    });

    if !single_row {
        ui.horizontal_wrapped(|ui| {
            render_actions(ui, actions);
        });
    }

    ui.separator();

    egui::ScrollArea::vertical()
        .id_salt(("response_scroll", request_id))
        .show(ui, |ui| {
            // Section 0 (when configured): Inline Assertions Results
            if !assertions.is_empty() {
                let passed = assertions.iter().filter(|a| a.passed).count();
                let total = assertions.len();
                egui::CollapsingHeader::new(format!("Assertions ({passed}/{total} passed)"))
                    .id_salt(("resp_assertions", request_id))
                    .default_open(true)
                    .show(ui, |ui| {
                        render_assertion_results_list(ui, assertions);
                    });
            }

            // Section 1: Response Body (Formatted / Raw)
            egui::CollapsingHeader::new(format!("Response Body ({})", format_bytes(resp.body.len())))
                .id_salt(("resp_body", request_id))
                .default_open(true)
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.selectable_value(&mut view_state.pretty_json, true, "Formatted");
                        ui.selectable_value(&mut view_state.pretty_json, false, "Raw");
                        if let Some(note) = &preview.decoding_note {
                            ui.separator();
                            ui.label(egui::RichText::new(note).small().weak());
                        }
                    });
                    ui.add_space(4.0);

                    if preview.truncated {
                        ui.label(
                            egui::RichText::new(format!(
                                "Preview truncated to {} (full payload: {}). Use 'Save Body...' to export the complete response.",
                                format_bytes(view_state.inline_preview_limit_bytes),
                                format_bytes(resp.body.len())
                            ))
                            .small()
                            .color(Color32::from_rgb(255, 167, 38)),
                        );
                    }

                    let rendered_text = if view_state.pretty_json {
                        preview
                            .pretty_preview
                            .as_deref()
                            .unwrap_or(&preview.raw_preview)
                    } else {
                        &preview.raw_preview
                    };
                    let mut readonly_text = rendered_text;
                    let resp_ct = resp.header("content-type").unwrap_or("");
                    let lang = if preview.is_binary {
                        SyntaxLanguage::Plain
                    } else {
                        detect_language(resp_ct, rendered_text)
                    };
                    let dark_mode = ui.visuals().dark_mode;
                    let pretty_mode = view_state.pretty_json;
                    let galley_cache = &mut view_state.galley_cache;
                    let mut layouter =
                        |ui: &egui::Ui, buf: &dyn egui::TextBuffer, wrap_width: f32| {
                            let key = ResponseGalleyKey {
                                request_id,
                                generation: response_generation,
                                pretty_json: pretty_mode,
                                dark_mode,
                                wrap_width_bits: wrap_width.to_bits(),
                                pixels_per_point_bits: ui.pixels_per_point().to_bits(),
                            };
                            if let Some((cached_key, cached_galley)) = galley_cache
                                && *cached_key == key
                            {
                                return Arc::clone(cached_galley);
                            }
                            let job = highlight_code(buf.as_str(), lang, dark_mode, wrap_width);
                            let galley = ui.fonts_mut(|f| f.layout_job(job));
                            *galley_cache = Some((key, Arc::clone(&galley)));
                            galley
                        };

                    ui.add(
                        egui::TextEdit::multiline(&mut readonly_text)
                            .code_editor()
                            .layouter(&mut layouter)
                            .desired_rows(12)
                            .desired_width(ui.available_width()),
                    );
                });

            // Section 2: Response Headers
            egui::CollapsingHeader::new(format!("Response Headers ({})", resp.headers.len()))
                .id_salt(("resp_headers", request_id))
                .default_open(false)
                .show(ui, |ui| {
                    let val_max_width = (ui.available_width() - 180.0).max(160.0);
                    egui::Grid::new(("resp_headers_grid", request_id))
                        .num_columns(2)
                        .striped(true)
                        .max_col_width(val_max_width)
                        .spacing([12.0, 4.0])
                        .show(ui, |ui| {
                            for (name, value) in &resp.headers {
                                ui.label(egui::RichText::new(name).monospace().strong());
                                ui.add(egui::Label::new(egui::RichText::new(value).monospace()).wrap());
                                ui.end_row();
                            }
                        });
                });

            // Section 3: Sent Request (URL, Headers & Options)
            egui::CollapsingHeader::new(format!(
                "Sent Request ({} header(s))",
                attempt.headers.len()
            ))
            .id_salt(("sent_request", request_id))
            .default_open(false)
            .show(ui, |ui| {
                render_attempt_summary(ui, ("ok_attempt_grid", request_id), attempt, actions);
            });

            // Section 4: Wire Trace, Timings & Redirect Hops
            egui::CollapsingHeader::new("Wire Trace & Timings")
                .id_salt(("resp_trace", request_id))
                .default_open(true)
                .show(ui, |ui| {
                    ui.horizontal_wrapped(|ui| {
                        pill_badge(
                            ui,
                            method_label(&attempt.method),
                            method_color(&attempt.method),
                        );
                        ui.label(
                            egui::RichText::new(&attempt.sanitized_url)
                                .monospace()
                                .small(),
                        );
                        if ui
                            .small_button("Copy")
                            .on_hover_text("Copy sanitized requested URL")
                            .clicked()
                        {
                            actions.push(UiAction::CopyToClipboard {
                                text: attempt.sanitized_url.clone(),
                                confirmation: "Copied sanitized URL to clipboard.".to_owned(),
                            });
                        }
                    });
                    ui.add_space(6.0);
                    render_trace_panel(ui, request_id, resp);
                });
        });
}

fn render_trace_export_menu(
    ui: &mut egui::Ui,
    request_id: RequestId,
    outcome: &ExecutionOutcome,
    trace_body_limit_bytes: usize,
    actions: &mut Vec<UiAction>,
) {
    ui.menu_button(dropdown_label(icons::EXPORT, "Export Trace"), |ui| {
        if ui
            .button(icon_label(icons::COPY, "Copy Full Trace (Markdown)"))
            .on_hover_text(
                "Copy request, headers, timings, TLS, redirects, and body with secrets redacted",
            )
            .clicked()
        {
            if let Some(md) = format_outcome_trace_with_limit(
                outcome,
                TraceExportFormat::Markdown,
                trace_body_limit_bytes,
            ) {
                actions.push(UiAction::CopyToClipboard {
                    text: md,
                    confirmation: "Copied full trace (Markdown) to clipboard.".to_owned(),
                });
            }
            ui.close();
        }
        if ui
            .button(icon_label(icons::COPY, "Copy Full Trace (JSON)"))
            .on_hover_text("Copy structured JSON trace report with secrets redacted")
            .clicked()
        {
            if let Some(json) = format_outcome_trace_with_limit(
                outcome,
                TraceExportFormat::Json,
                trace_body_limit_bytes,
            ) {
                actions.push(UiAction::CopyToClipboard {
                    text: json,
                    confirmation: "Copied full trace (JSON) to clipboard.".to_owned(),
                });
            }
            ui.close();
        }
        ui.separator();
        if ui
            .button(icon_label(icons::FLOPPY_DISK, "Save Trace as Markdown..."))
            .clicked()
        {
            actions.push(UiAction::SaveTraceToFile(
                request_id,
                TraceExportFormat::Markdown,
            ));
            ui.close();
        }
        if ui
            .button(icon_label(icons::FLOPPY_DISK, "Save Trace as JSON..."))
            .clicked()
        {
            actions.push(UiAction::SaveTraceToFile(
                request_id,
                TraceExportFormat::Json,
            ));
            ui.close();
        }
    });
}

fn render_attempt_summary(
    ui: &mut egui::Ui,
    id_salt: impl egui::AsIdSalt + Copy,
    attempt: &RequestAttemptSummary,
    actions: &mut Vec<UiAction>,
) {
    ui.horizontal_wrapped(|ui| {
        pill_badge(
            ui,
            method_label(&attempt.method),
            method_color(&attempt.method),
        );
        ui.label(
            egui::RichText::new(&attempt.sanitized_url)
                .monospace()
                .small(),
        );
        if ui
            .small_button("Copy")
            .on_hover_text("Copy sanitized requested URL")
            .clicked()
        {
            actions.push(UiAction::CopyToClipboard {
                text: attempt.sanitized_url.clone(),
                confirmation: "Copied sanitized URL to clipboard.".to_owned(),
            });
        }
    });
    ui.add_space(6.0);
    ui.label(
        egui::RichText::new(format!("Sent Headers ({})", attempt.headers.len()))
            .small()
            .strong(),
    );
    if attempt.headers.is_empty() {
        ui.label(
            egui::RichText::new(
                "No custom/auth headers configured (transport sets Host/:authority automatically).",
            )
            .small()
            .weak(),
        );
    } else {
        egui::Grid::new((id_salt, "sent_headers"))
            .num_columns(2)
            .striped(true)
            .spacing([12.0, 4.0])
            .show(ui, |ui| {
                for (name, value) in &attempt.headers {
                    ui.label(egui::RichText::new(name).monospace().small().strong());
                    ui.add(egui::Label::new(egui::RichText::new(value).monospace().small()).wrap());
                    ui.end_row();
                }
            });
    }

    ui.add_space(6.0);
    egui::Grid::new(id_salt)
        .num_columns(2)
        .spacing([12.0, 4.0])
        .show(ui, |ui| {
            ui.label(egui::RichText::new("Timeout").small().weak());
            ui.label(
                egui::RichText::new(format_duration(attempt.options.timeout))
                    .monospace()
                    .small(),
            );
            ui.end_row();

            ui.label(egui::RichText::new("Verify TLS").small().weak());
            ui.label(
                egui::RichText::new(attempt.options.verify_tls.to_string())
                    .monospace()
                    .small(),
            );
            ui.end_row();

            ui.label(egui::RichText::new("Follow Redirects").small().weak());
            ui.label(
                egui::RichText::new(if attempt.options.follow_redirects {
                    format!("true (max {})", attempt.options.max_redirects)
                } else {
                    "false".to_owned()
                })
                .monospace()
                .small(),
            );
            ui.end_row();
        });
}

fn render_trace_panel(ui: &mut egui::Ui, request_id: RequestId, resp: &HttpResponse) {
    let total_ms = resp.timings.total.as_secs_f32() * 1000.0;

    egui::Grid::new(("trace_phases", request_id))
        .num_columns(3)
        .spacing([10.0, 4.0])
        .show(ui, |ui| {
            for (label, duration, color) in [
                (
                    "DNS Lookup",
                    resp.timings.dns,
                    Color32::from_rgb(66, 165, 245),
                ),
                (
                    "TCP Connect",
                    resp.timings.tcp_connect,
                    Color32::from_rgb(38, 198, 218),
                ),
                (
                    "TLS Handshake",
                    resp.timings.tls_handshake,
                    Color32::from_rgb(171, 71, 188),
                ),
                ("TTFB", resp.timings.ttfb, Color32::from_rgb(255, 167, 38)),
                (
                    "Body Download",
                    resp.timings.download,
                    Color32::from_rgb(76, 175, 80),
                ),
            ] {
                ui.label(egui::RichText::new(label).small());
                match duration {
                    Some(d) => {
                        ui.label(egui::RichText::new(format_duration(d)).monospace().small());
                        render_timing_bar(ui, d, total_ms, color);
                    }
                    None => {
                        ui.label(egui::RichText::new("—").weak().small());
                        ui.label("");
                    }
                }
                ui.end_row();
            }

            ui.label(egui::RichText::new("Total").small().strong());
            ui.label(
                egui::RichText::new(format_duration(resp.timings.total))
                    .monospace()
                    .small()
                    .strong(),
            );
            ui.label("");
            ui.end_row();
        });

    ui.add_space(8.0);

    // Connection & TLS Metadata
    egui::Grid::new(("trace_meta", request_id))
        .num_columns(2)
        .spacing([12.0, 4.0])
        .show(ui, |ui| {
            if let Some(addr) = &resp.remote_addr {
                ui.label(egui::RichText::new("Remote Address").small().weak());
                ui.label(egui::RichText::new(addr).monospace().small());
                ui.end_row();
            }
            if let Some(tls) = &resp.tls_info {
                ui.label(egui::RichText::new("TLS Version").small().weak());
                ui.label(
                    egui::RichText::new(&tls.protocol_version)
                        .monospace()
                        .small(),
                );
                ui.end_row();

                ui.label(egui::RichText::new("Cipher Suite").small().weak());
                ui.label(egui::RichText::new(&tls.cipher_suite).monospace().small());
                ui.end_row();

                if let Some(alpn) = &tls.alpn_protocol {
                    ui.label(egui::RichText::new("ALPN").small().weak());
                    ui.label(egui::RichText::new(alpn).monospace().small());
                    ui.end_row();
                }
            }
        });

    // Redirect Hops
    if !resp.redirect_chain.is_empty() {
        ui.add_space(8.0);
        ui.label(
            egui::RichText::new(format!(
                "Redirect Chain ({} hop(s))",
                resp.redirect_chain.len()
            ))
            .strong()
            .small(),
        );
        for (idx, hop) in resp.redirect_chain.iter().enumerate() {
            ui.horizontal_wrapped(|ui| {
                ui.label(egui::RichText::new(format!("#{}", idx + 1)).small().weak());
                pill_badge(ui, &hop.status.to_string(), status_color(hop.status));
                ui.label(
                    egui::RichText::new(format!("{} -> {}", hop.from_url, hop.to_url))
                        .monospace()
                        .small(),
                );
                ui.label(
                    egui::RichText::new(format!("({})", format_duration(hop.timings.total)))
                        .small()
                        .weak(),
                );
            });
        }
    }
}

fn render_timing_bar(ui: &mut egui::Ui, duration: Duration, total_ms: f32, color: Color32) {
    let max_width = 140.0;
    let frac = if total_ms > 0.0 {
        ((duration.as_secs_f32() * 1000.0) / total_ms).clamp(0.02, 1.0)
    } else {
        0.02
    };
    let (rect, _) = ui.allocate_exact_size(egui::vec2(max_width, 10.0), egui::Sense::hover());
    ui.painter()
        .rect_filled(rect, 2.0, ui.visuals().faint_bg_color);
    let filled = egui::Rect::from_min_size(rect.min, egui::vec2(max_width * frac, rect.height()));
    ui.painter().rect_filled(filled, 2.0, color);
}

fn render_assertion_results_list(ui: &mut egui::Ui, assertions: &[AssertionResult]) {
    let pass_color = Color32::from_rgb(76, 175, 80);
    let fail_color = Color32::from_rgb(239, 83, 80);

    for item in assertions {
        let (glyph, color) = if item.passed {
            (icons::CHECK_CIRCLE, pass_color)
        } else {
            (icons::X_CIRCLE, fail_color)
        };
        ui.horizontal_wrapped(|ui| {
            ui.label(egui::RichText::new(glyph).color(color).strong());
            ui.label(egui::RichText::new(&item.label).monospace().strong());
            ui.label(
                egui::RichText::new(format!("expected {}, got {}", item.expected, item.actual))
                    .monospace()
                    .small()
                    .weak(),
            );
        });
        if let Some(msg) = &item.message {
            ui.indent(("assertion_msg", &item.label, &item.actual), |ui| {
                ui.add(
                    egui::Label::new(egui::RichText::new(msg).small().color(if item.passed {
                        ui.visuals().weak_text_color()
                    } else {
                        fail_color
                    }))
                    .wrap(),
                );
            });
        }
    }
}

fn render_test_run_report_section(
    ui: &mut egui::Ui,
    scope_title: &str,
    report: &TestRunReport,
    standalone: bool,
    actions: &mut Vec<UiAction>,
) {
    let pass_color = Color32::from_rgb(76, 175, 80);
    let fail_color = Color32::from_rgb(239, 83, 80);
    let inconclusive_color = Color32::from_rgb(255, 167, 38);
    let header = if report.inconclusive_cases > 0 {
        format!(
            "Test Run: {scope_title} ({}/{} passed, {} inconclusive)",
            report.passed_cases, report.total_cases, report.inconclusive_cases
        )
    } else {
        format!(
            "Test Run: {scope_title} ({}/{} passed)",
            report.passed_cases, report.total_cases
        )
    };

    let render_body = |ui: &mut egui::Ui, actions: &mut Vec<UiAction>| {
        ui.horizontal_wrapped(|ui| {
            let (badge, status_color) = if report.all_passed() {
                ("PASS", pass_color)
            } else if report.failed_cases > 0 {
                ("FAIL", fail_color)
            } else {
                ("INCONCLUSIVE", inconclusive_color)
            };
            pill_badge(ui, badge, status_color);
            let summary = if report.inconclusive_cases > 0 {
                format!(
                    "{}/{} cases ({} failed, {} inconclusive), {}/{} assertions ({} ms)",
                    report.passed_cases,
                    report.total_cases,
                    report.failed_cases,
                    report.inconclusive_cases,
                    report.passed_assertions,
                    report.total_assertions,
                    report.duration_ms
                )
            } else {
                format!(
                    "{}/{} cases, {}/{} assertions ({} ms)",
                    report.passed_cases,
                    report.total_cases,
                    report.passed_assertions,
                    report.total_assertions,
                    report.duration_ms
                )
            };
            ui.label(egui::RichText::new(summary).small().strong());
            if ui
                .small_button(icon_label(icons::COPY, "Copy JSON"))
                .on_hover_text("Copy secret-redacted TestRunReport JSON to clipboard")
                .clicked()
                && let Ok(json) = serde_json::to_string_pretty(report)
            {
                actions.push(UiAction::CopyToClipboard {
                    text: json,
                    confirmation: "Copied test run report JSON to clipboard.".to_owned(),
                });
            }
            if ui
                .small_button(icon_label(icons::X, "Clear"))
                .on_hover_text("Dismiss this test run report")
                .clicked()
            {
                actions.push(UiAction::ClearTestReport);
            }
        });
        ui.add_space(4.0);

        for (idx, case) in report.results.iter().enumerate() {
            let status = case.effective_status();
            let (glyph, color, status_suffix) = match status {
                hopper_core::TestCaseStatus::Passed => (icons::CHECK_CIRCLE, pass_color, ""),
                hopper_core::TestCaseStatus::Failed => (icons::X_CIRCLE, fail_color, ""),
                hopper_core::TestCaseStatus::Inconclusive => {
                    (icons::WARNING, inconclusive_color, " [INCONCLUSIVE]")
                }
            };
            let case_title = format!(
                "{glyph} {}{status_suffix} ({} ms)",
                case.scope_label, case.duration_ms
            );
            egui::CollapsingHeader::new(egui::RichText::new(case_title).color(color))
                .id_salt(("test_run_case", idx, &case.scope_label))
                .default_open(status != hopper_core::TestCaseStatus::Passed)
                .show(ui, |ui| {
                    if let Some(err) = &case.error {
                        ui.add(
                            egui::Label::new(egui::RichText::new(err).small().color(color)).wrap(),
                        );
                    }
                    if !case.assertions.is_empty() {
                        render_assertion_results_list(ui, &case.assertions);
                    }
                });
        }
    };

    if standalone {
        egui::ScrollArea::vertical()
            .id_salt("standalone_test_run_report_scroll")
            .show(ui, |ui| {
                egui::CollapsingHeader::new(header)
                    .id_salt("test_run_report_header")
                    .default_open(true)
                    .show(ui, |ui| render_body(ui, actions));
            });
    } else {
        egui::CollapsingHeader::new(header)
            .id_salt("test_run_report_header")
            .default_open(false)
            .show(ui, |ui| render_body(ui, actions));
    }
}
