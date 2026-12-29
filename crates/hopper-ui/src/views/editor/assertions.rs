//! Inline declarative assertions editor for Request tabs (fluid, resizable layout).

use eframe::egui::{self, Color32};
use egui_phosphor::regular as icons;
use hopper_core::RequestId;

use crate::state::{AssertionKindDraft, AssertionRowDraft};
use crate::views::icon_label;

/// Renders the inline editable assertions list inside a Request editor.
pub(super) fn render_assertions_editor(
    ui: &mut egui::Ui,
    request_id: RequestId,
    rows: &mut Vec<AssertionRowDraft>,
    writable: bool,
) {
    ui.label(
        egui::RichText::new(
            "Evaluated automatically on Send and via right-click Run Tests (secret diffs are always redacted).",
        )
        .small()
        .weak(),
    );
    ui.add_space(4.0);

    let mut remove_idx = None;
    let avail = ui.available_width();
    let target_width = (avail * 0.28).clamp(110.0, 220.0);
    let expected_width = (avail * 0.28).clamp(110.0, 240.0);

    for (idx, row) in rows.iter_mut().enumerate() {
        let validation_err = row.to_rule().err();
        ui.group(|ui| {
            ui.horizontal_wrapped(|ui| {
                // Kind dropdown
                let prev_kind = row.kind;
                ui.add_enabled_ui(writable, |ui| {
                    egui::ComboBox::from_id_salt(("assert_kind", request_id, idx))
                        .selected_text(row.kind.label())
                        .width(116.0)
                        .show_ui(ui, |ui| {
                            for &kind in AssertionKindDraft::ALL {
                                ui.selectable_value(&mut row.kind, kind, kind.label());
                            }
                        });
                });
                if row.kind != prev_kind {
                    if !row.kind.available_ops().contains(&row.op) {
                        row.op = row.kind.default_op();
                    }
                    if !row.kind.uses_target() {
                        row.target.clear();
                    }
                }

                // Target input (Header name / JSONPath / 1-based XPath)
                if row.kind.uses_target() {
                    ui.add_enabled(
                        writable,
                        egui::TextEdit::singleline(&mut row.target)
                            .hint_text(row.kind.target_hint())
                            .font(egui::TextStyle::Monospace)
                            .desired_width(target_width),
                    );
                }

                // Operator dropdown (filtered per Kind)
                let ops = row.kind.available_ops();
                ui.add_enabled_ui(writable, |ui| {
                    egui::ComboBox::from_id_salt(("assert_op", request_id, idx))
                        .selected_text(row.op.label())
                        .width(118.0)
                        .show_ui(ui, |ui| {
                            for &op in ops {
                                ui.selectable_value(&mut row.op, op, op.label());
                            }
                        });
                });

                // Expected value input (hidden for exists / notExists / null / notNull)
                if row.op.uses_expected() {
                    let hint = row.expected_hint();
                    ui.add_enabled(
                        writable,
                        egui::TextEdit::singleline(&mut row.expected)
                            .hint_text(hint)
                            .font(egui::TextStyle::Monospace)
                            .desired_width(expected_width),
                    );
                }

                if ui
                    .add_enabled(writable, egui::Button::new(icons::X).small())
                    .on_hover_text("Remove assertion")
                    .clicked()
                {
                    remove_idx = Some(idx);
                }
            });

            if let Some(err) = validation_err {
                ui.label(
                    egui::RichText::new(format!("{} {err}", icons::WARNING))
                        .small()
                        .color(Color32::from_rgb(239, 83, 80)),
                );
            }
        });
        ui.add_space(2.0);
    }

    if let Some(idx) = remove_idx {
        rows.remove(idx);
    }

    ui.add_space(2.0);
    if ui
        .add_enabled(
            writable,
            egui::Button::new(icon_label(icons::PLUS, "Add Assertion")).small(),
        )
        .clicked()
    {
        rows.push(AssertionRowDraft::default_status_200());
    }
}
