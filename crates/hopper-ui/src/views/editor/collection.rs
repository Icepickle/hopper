//! Collection editor view (metadata, inline base & named environments, auth, request options).

use eframe::egui::{self, Color32};
use hopper_core::CollectionId;

use crate::state::{
    AuthValueDraft, EnvScope, ProxyDraft, SecretFieldKey, SelectedItem, WorkspaceController,
};
use crate::views::{UiAction, pill_badge};

use super::auth::{OAuth2TokenUiInfo, render_auth_editor, render_auth_value_field};
use super::env_table::{render_env_entries_table, snapshot_revealed_secrets};
use super::script::render_test_script_editor;
use super::{EditorAccess, EditorViewState, render_options_editor};

pub(super) fn render_collection_editor(
    ui: &mut egui::Ui,
    controller: &mut WorkspaceController,
    view_state: &mut EditorViewState,
    collection_id: CollectionId,
    oauth2_busy: bool,
    actions: &mut Vec<UiAction>,
) {
    let access = EditorAccess {
        writable: controller.vault_status().is_writable(),
        secrets_unlocked: controller.vault_status().secrets_unlocked(),
    };
    let writable = access.writable;
    let selected_item = SelectedItem::Collection(collection_id);
    let is_dirty = controller.is_item_dirty(selected_item);
    let dsl_diagnostics = controller.draft_script_diagnostics(selected_item);
    let auth_secret_key = SecretFieldKey::CollectionAuth(collection_id);
    let revealed_auth = controller.revealed_secret_text(&auth_secret_key);
    let proxy_secret_key = SecretFieldKey::CollectionProxyPassword(collection_id);
    let revealed_proxy_pw = controller.revealed_secret_text(&proxy_secret_key);
    let cookie_count = controller.collection_cookie_count(collection_id);
    let oauth2_info = OAuth2TokenUiInfo {
        cached: controller.cached_oauth2_token_info(&auth_secret_key),
        busy: oauth2_busy,
    };
    let revealed_map = snapshot_revealed_secrets(controller);

    let active_env_id = controller.active_environment(collection_id);
    let Some((col_name, col_rev, default_env_id)) =
        controller.find_collection(collection_id).map(|c| {
            (
                c.name().to_owned(),
                c.revision(),
                c.default_environment_id(),
            )
        })
    else {
        ui.label("Collection not found.");
        return;
    };

    ui.horizontal(|ui| {
        ui.heading(format!("Collection: {col_name}"));
        pill_badge(
            ui,
            &format!("rev {col_rev}"),
            Color32::from_rgb(120, 144, 156),
        );
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if is_dirty && ui.button("Discard").clicked() {
                actions.push(UiAction::DiscardCurrent);
            }
            if ui
                .add_enabled(writable && is_dirty, egui::Button::new("Save"))
                .on_hover_text("Save collection & environment edits (Ctrl+S)")
                .clicked()
            {
                actions.push(UiAction::SaveCurrent);
            }
        });
    });

    ui.add_space(6.0);

    let Some(draft) = controller.collection_draft_mut(collection_id) else {
        ui.label("Collection draft unavailable.");
        return;
    };

    egui::CollapsingHeader::new("Details")
        .id_salt(("col_details", collection_id))
        .default_open(false)
        .show(ui, |ui| {
            ui.add_enabled_ui(writable, |ui| {
                egui::Grid::new(("col_details_grid", collection_id))
                    .num_columns(2)
                    .spacing([8.0, 6.0])
                    .show(ui, |ui| {
                        ui.label("Name:");
                        ui.add(egui::TextEdit::singleline(&mut draft.name).desired_width(300.0));
                        ui.end_row();

                        ui.label("Description:");
                        ui.add(
                            egui::TextEdit::multiline(&mut draft.description)
                                .desired_rows(2)
                                .desired_width(300.0),
                        );
                        ui.end_row();
                    });
            });
        });

    egui::CollapsingHeader::new(format!(
        "Base Environment ({})",
        draft.base_environment.len()
    ))
    .id_salt(("col_base_env", collection_id))
    .default_open(true)
    .show(ui, |ui| {
        ui.label(
            egui::RichText::new(
                "Shared defaults for every request (overridden by Named Environments & Folder Overrides). Press Save (Ctrl+S) to persist changes.",
            )
            .small()
            .weak(),
        );
        ui.add_space(4.0);
        render_env_entries_table(
            ui,
            format!("col_base_env_{collection_id}"),
            EnvScope::CollectionBase(collection_id),
            &mut draft.base_environment,
            &revealed_map,
            view_state,
            access,
            actions,
        );
    });

    egui::CollapsingHeader::new(format!("Named Environments ({})", draft.environments.len()))
        .id_salt(("col_named_envs", collection_id))
        .default_open(true)
        .show(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                if ui
                    .add_enabled(writable, egui::Button::new("+ New Environment"))
                    .clicked()
                {
                    actions.push(UiAction::OpenNewEnvironmentModal { collection_id });
                }

                let current_selected = view_state
                    .selected_named_env
                    .get(&collection_id)
                    .copied()
                    .filter(|id| draft.environments.iter().any(|e| e.id == *id))
                    .or_else(|| draft.environments.first().map(|e| e.id));

                for env in &draft.environments {
                    let is_sel = current_selected == Some(env.id);
                    let is_default = default_env_id == Some(env.id);
                    let is_active = active_env_id == Some(env.id);
                    let label = match (is_default, is_active) {
                        (true, true) => format!("{} (default, active)", env.name),
                        (true, false) => format!("{} (default)", env.name),
                        (false, true) => format!("{} (active)", env.name),
                        (false, false) => env.name.clone(),
                    };
                    if ui.selectable_label(is_sel, label).clicked() {
                        view_state.selected_named_env.insert(collection_id, env.id);
                    }
                }
            });

            let selected_env_id = view_state
                .selected_named_env
                .get(&collection_id)
                .copied()
                .filter(|id| draft.environments.iter().any(|e| e.id == *id))
                .or_else(|| draft.environments.first().map(|e| e.id));

            if let Some(env_id) = selected_env_id
                && let Some(env_draft) = draft.environments.iter_mut().find(|e| e.id == env_id)
            {
                ui.add_space(6.0);
                ui.horizontal_wrapped(|ui| {
                    ui.add_enabled_ui(writable, |ui| {
                        ui.label("Name:");
                        ui.add(
                            egui::TextEdit::singleline(&mut env_draft.name).desired_width(150.0),
                        );
                    });

                    let is_default = default_env_id == Some(env_id);
                    if ui
                        .add_enabled(
                            writable,
                            egui::Button::new(if is_default {
                                "Clear Default"
                            } else {
                                "Set as Default"
                            }),
                        )
                        .clicked()
                    {
                        let next = if is_default { None } else { Some(env_id) };
                        actions.push(UiAction::SetDefaultEnvironment(collection_id, next));
                    }
                    if ui
                        .add_enabled(writable, egui::Button::new("Delete Environment"))
                        .clicked()
                    {
                        actions.push(UiAction::DeleteNamedEnvironment(collection_id, env_id));
                    }
                });
                ui.add_space(4.0);
                render_env_entries_table(
                    ui,
                    format!("col_named_env_{collection_id}_{env_id}"),
                    EnvScope::NamedEnvironment {
                        collection_id,
                        environment_id: env_id,
                    },
                    &mut env_draft.entries,
                    &revealed_map,
                    view_state,
                    access,
                    actions,
                );
            }
        });

    egui::CollapsingHeader::new("Collection Authentication")
        .id_salt(("col_auth", collection_id))
        .default_open(false)
        .show(ui, |ui| {
            render_auth_editor(
                ui,
                ("col_auth_ed", collection_id),
                &mut draft.auth,
                false,
                access,
                &auth_secret_key,
                revealed_auth.as_ref(),
                &mut view_state.auth_secret_inputs,
                &mut view_state.oidc_issuer_inputs,
                &oauth2_info,
                actions,
            );
        });

    egui::CollapsingHeader::new("Collection Request Options")
        .id_salt(("col_opts", collection_id))
        .default_open(false)
        .show(ui, |ui| {
            render_options_editor(
                ui,
                ("col_opts_grid", collection_id),
                &mut draft.options,
                writable,
            );
        });

    egui::CollapsingHeader::new("Collection Proxy & Cookie Jar")
        .id_salt(("col_network", collection_id))
        .default_open(false)
        .show(ui, |ui| {
            ui.label(egui::RichText::new("Cookie Jar (In-Memory Only)").strong());
            ui.horizontal_wrapped(|ui| {
                ui.add_enabled(
                    writable,
                    egui::Checkbox::new(
                        &mut draft.cookie_jar_enabled,
                        "Enable per-collection Cookie Jar (auto-store Set-Cookie & send Cookie)",
                    ),
                );
                if cookie_count > 0 {
                    pill_badge(
                        ui,
                        &format!("{cookie_count} cookie(s)"),
                        Color32::from_rgb(76, 175, 80),
                    );
                    if ui.small_button("Clear Cookies").clicked() {
                        actions.push(UiAction::ClearCollectionCookies(collection_id));
                    }
                }
            });
            ui.label(
                egui::RichText::new(
                    "Cookies stay strictly in zeroized RAM per collection and are wiped on vault lock, workspace switch, or exit.",
                )
                .small()
                .weak(),
            );

            ui.add_space(8.0);
            ui.separator();
            ui.label(egui::RichText::new("Outbound Proxy Override").strong());
            ui.add_space(4.0);

            let current_mode = match &draft.proxy {
                ProxyDraft::Inherit => "Inherit App Default",
                ProxyDraft::Direct => "Direct (No Proxy)",
                ProxyDraft::Manual { .. } => "Manual (Collection Proxy)",
            };

            ui.add_enabled_ui(writable, |ui| {
                egui::ComboBox::from_id_salt(("col_proxy_mode", collection_id))
                    .selected_text(current_mode)
                    .show_ui(ui, |ui| {
                        if ui
                            .selectable_label(
                                matches!(draft.proxy, ProxyDraft::Inherit),
                                "Inherit App Default",
                            )
                            .clicked()
                        {
                            draft.proxy = ProxyDraft::Inherit;
                        }
                        if ui
                            .selectable_label(
                                matches!(draft.proxy, ProxyDraft::Direct),
                                "Direct (No Proxy)",
                            )
                            .clicked()
                        {
                            draft.proxy = ProxyDraft::Direct;
                        }
                        if ui
                            .selectable_label(
                                matches!(draft.proxy, ProxyDraft::Manual { .. }),
                                "Manual (Collection Proxy)",
                            )
                            .clicked()
                            && !matches!(draft.proxy, ProxyDraft::Manual { .. })
                        {
                            draft.proxy = ProxyDraft::Manual {
                                url: String::new(),
                                username: String::new(),
                                password: AuthValueDraft::Plain(String::new()),
                                no_proxy: String::new(),
                            };
                        }
                    });
            });

            if let ProxyDraft::Manual {
                url,
                username,
                password,
                no_proxy,
            } = &mut draft.proxy
            {
                ui.add_space(4.0);
                ui.add_enabled_ui(writable, |ui| {
                    egui::Grid::new(("col_proxy_grid", collection_id))
                        .num_columns(2)
                        .spacing([8.0, 6.0])
                        .show(ui, |ui| {
                            ui.label("Proxy URL:");
                            ui.add(
                                egui::TextEdit::singleline(url)
                                    .hint_text(
                                        "http://proxy:8080, socks5://127.0.0.1:1080, or {{proxy_url}}",
                                    )
                                    .desired_width(320.0),
                            );
                            ui.end_row();

                            ui.label("Bypass (NO_PROXY):");
                            ui.add(
                                egui::TextEdit::singleline(no_proxy)
                                    .hint_text("localhost, 127.0.0.1, .internal.corp")
                                    .desired_width(320.0),
                            );
                            ui.end_row();

                            ui.label("Username (optional):");
                            ui.add(
                                egui::TextEdit::singleline(username)
                                    .hint_text("Proxy username or {{proxy_user}}")
                                    .desired_width(240.0),
                            );
                            ui.end_row();
                        });
                });

                ui.add_space(4.0);
                render_auth_value_field(
                    ui,
                    "Proxy Password:",
                    password,
                    access,
                    &proxy_secret_key,
                    revealed_proxy_pw.as_ref(),
                    &mut view_state.auth_secret_inputs,
                    actions,
                );
            }
        });

    let has_script = !draft.test_script.trim().is_empty();
    let dsl_title = if dsl_diagnostics.is_empty() {
        "Collection Test Script (DSL)".to_owned()
    } else {
        format!(
            "Collection Test Script (DSL — {} issue(s))",
            dsl_diagnostics.len()
        )
    };
    egui::CollapsingHeader::new(dsl_title)
        .id_salt(("col_test_dsl", collection_id))
        .default_open(has_script || !dsl_diagnostics.is_empty())
        .show(ui, |ui| {
            render_test_script_editor(
                ui,
                ("col_test_dsl_edit", collection_id),
                selected_item,
                &mut draft.test_script,
                &dsl_diagnostics,
                writable,
                actions,
            );
        });
}
