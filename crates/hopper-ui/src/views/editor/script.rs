//! Reusable Hopper Test DSL code editor with syntax highlighting, live static diagnostics,
//! canonical formatting, and starter snippets for Request, Folder, and Collection tabs.

use eframe::egui::{self, Color32};
use egui_phosphor::regular as icons;
use hopper_scripting::ScriptDiagnostic;

use crate::state::SelectedItem;
use crate::views::syntax::{SyntaxLanguage, highlight_code};
use crate::views::{UiAction, icon_label};

/// Scope flavor controlling helper text and starter template snippets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum DslEditorScope {
    Request,
    Folder,
    Collection,
}

impl DslEditorScope {
    const fn from_item(item: SelectedItem) -> Self {
        match item {
            SelectedItem::Request { .. } => Self::Request,
            SelectedItem::Folder { .. } => Self::Folder,
            SelectedItem::Collection(_) => Self::Collection,
        }
    }

    const fn hint(self) -> &'static str {
        match self {
            Self::Request => {
                "Author reusable 'define <name>(ctx) ... end' cases and optional top-level 'when' entrypoints. (Use the Assertions section above for inline assertions.)"
            }
            Self::Folder => {
                "Author multi-step 'define <name>(ctx) ... end' flows referencing requests/cases in this folder or subfolders, plus top-level 'when <name>' entrypoints to run via Run Tests."
            }
            Self::Collection => {
                "Author end-to-end 'define <name>(ctx) ... end' workflows across this collection, plus top-level 'when <name>' entrypoints to run via Run Tests."
            }
        }
    }

    const fn starter_snippet(self) -> &'static str {
        match self {
            Self::Request => {
                "define smoke_case(ctx)\n  expect {\n    code: 200,\n    contentType: 'json'\n  }\n  return extract(json) {\n    id: '$.id'\n  }\nend\n\nwhen smoke_case"
            }
            Self::Folder | Self::Collection => {
                "define feature_flow(ctx)\n  # Call a lower-level request or define case:\n  # when create_account with { email: 'smoke@example.com' }\n  # use 'Get Account' with { id: ctx.account_id }\n  expect {\n    code: 200\n  }\nend\n\nwhen feature_flow"
            }
        }
    }
}

/// Renders the syntax-highlighted Hopper Test DSL editor with live diagnostics and Format button.
pub(super) fn render_test_script_editor(
    ui: &mut egui::Ui,
    id_salt: impl egui::AsIdSalt,
    item: SelectedItem,
    script: &mut String,
    diagnostics: &[ScriptDiagnostic],
    writable: bool,
    actions: &mut Vec<UiAction>,
) {
    let scope = DslEditorScope::from_item(item);
    let has_dormant_only_defines = diagnostics.is_empty()
        && hopper_scripting::parse_dsl(script)
            .is_ok_and(|p| !p.cases.is_empty() && p.entrypoints.is_empty());
    ui.label(egui::RichText::new(scope.hint()).small().weak());
    ui.add_space(4.0);

    ui.horizontal_wrapped(|ui| {
        let can_format = writable && diagnostics.is_empty() && !script.trim().is_empty();
        if ui
            .add_enabled(
                can_format,
                egui::Button::new(icon_label(icons::MAGIC_WAND, "Format DSL")).small(),
            )
            .on_hover_text("Format script into canonical Hopper Test DSL")
            .clicked()
        {
            actions.push(UiAction::FormatTestScript(item));
        }

        if script.trim().is_empty()
            && ui
                .add_enabled(
                    writable,
                    egui::Button::new(icon_label(icons::CODE, "Insert Example")).small(),
                )
                .clicked()
        {
            *script = scope.starter_snippet().to_owned();
        }

        if !script.trim().is_empty() {
            if diagnostics.is_empty() {
                ui.label(
                    egui::RichText::new(format!("{} Valid DSL", icons::CHECK_CIRCLE))
                        .small()
                        .color(Color32::from_rgb(76, 175, 80)),
                );
            } else {
                ui.label(
                    egui::RichText::new(format!(
                        "{} {} issue(s)",
                        icons::WARNING,
                        diagnostics.len()
                    ))
                    .small()
                    .color(Color32::from_rgb(239, 83, 80)),
                );
            }
        }
    });

    ui.add_space(4.0);

    let dark_mode = ui.visuals().dark_mode;
    let mut layouter = |ui: &egui::Ui, buf: &dyn egui::TextBuffer, wrap_width: f32| {
        let job = highlight_code(
            buf.as_str(),
            SyntaxLanguage::HopperDsl,
            dark_mode,
            wrap_width,
        );
        ui.fonts_mut(|f| f.layout_job(job))
    };

    ui.add_enabled(
        writable,
        egui::TextEdit::multiline(script)
            .id_salt(id_salt)
            .code_editor()
            .layouter(&mut layouter)
            .desired_rows(8)
            .desired_width(ui.available_width())
            .hint_text("define my_flow(ctx)\n  ...\nend\n\nwhen my_flow"),
    );

    if has_dormant_only_defines && diagnostics.is_empty() {
        ui.add_space(4.0);
        ui.add(
            egui::Label::new(
                egui::RichText::new(format!(
                    "{} Tip: 'define' blocks are reusable helpers — add 'when <name>' at top level to run them via Run Tests (or call them from a parent Folder/Collection).",
                    icons::INFO
                ))
                .small()
                .color(Color32::from_rgb(255, 167, 38)),
            )
            .wrap(),
        );
    }

    if !diagnostics.is_empty() {
        ui.add_space(4.0);
        for diag in diagnostics {
            ui.add(
                egui::Label::new(
                    egui::RichText::new(format!("{} {diag}", icons::WARNING))
                        .small()
                        .color(Color32::from_rgb(239, 83, 80)),
                )
                .wrap(),
            );
        }
    }
}
