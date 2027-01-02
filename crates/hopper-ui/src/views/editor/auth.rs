//! Shared authentication editor supporting Inherit, None, Bearer, Basic, API Key, OAuth2, and JWT (HMAC).

use std::collections::HashMap;
use std::time::Duration;

use eframe::egui::{self, Color32};
use hopper_core::{
    ApiKeyLocation, DEFAULT_JWT_TTL_SECONDS, JwtClaimValueType, JwtCustomClaim, JwtHmacAlgorithm,
    JwtSecretEncoding, MAX_JWT_TTL_SECONDS, OAuth2ClientAuthMethod, SecretText,
};
use zeroize::Zeroize;

use crate::state::{AuthDraft, AuthValueDraft, SecretFieldKey};
use crate::views::{UiAction, pill_badge};

use super::{EditorAccess, EditorViewState};

/// Optional cached OAuth2 / JWT token status rendered inside the auth editor section.
#[derive(Debug, Clone, Default)]
pub(super) struct AuthTokenUiInfo {
    /// `Some((remaining_ttl, scope))` when a valid OAuth2 token is currently held in memory.
    pub cached: Option<(Option<Duration>, Option<String>)>,
    /// `true` while a background OIDC discovery or token fetch operation is running.
    pub busy: bool,
    /// `Some(remaining_ttl)` when a valid locally-signed JWT (HMAC) is currently cached in memory.
    pub jwt_cached: Option<Duration>,
}

#[allow(clippy::too_many_arguments)]
pub(super) fn render_auth_section(
    ui: &mut egui::Ui,
    title: &str,
    header_id_salt: impl egui::AsIdSalt,
    editor_id_salt: impl egui::AsIdSalt,
    auth: &mut AuthDraft,
    allow_inherit: bool,
    access: EditorAccess,
    secret_key: &SecretFieldKey,
    revealed_secret: Option<&SecretText>,
    view_state: &mut EditorViewState,
    token_info: &AuthTokenUiInfo,
    actions: &mut Vec<UiAction>,
) {
    egui::CollapsingHeader::new(title)
        .id_salt(header_id_salt)
        .default_open(false)
        .show(ui, |ui| {
            render_auth_editor(
                ui,
                editor_id_salt,
                auth,
                allow_inherit,
                access,
                secret_key,
                revealed_secret,
                &mut view_state.auth_secret_inputs,
                &mut view_state.oidc_issuer_inputs,
                token_info,
                actions,
            );
        });
}

#[allow(clippy::too_many_arguments)]
fn render_auth_editor(
    ui: &mut egui::Ui,
    id_salt: impl egui::AsIdSalt,
    auth: &mut AuthDraft,
    allow_inherit: bool,
    access: EditorAccess,
    secret_key: &SecretFieldKey,
    revealed_secret: Option<&SecretText>,
    secret_inputs: &mut HashMap<SecretFieldKey, String>,
    oidc_issuer_inputs: &mut HashMap<SecretFieldKey, String>,
    token_info: &AuthTokenUiInfo,
    actions: &mut Vec<UiAction>,
) {
    render_auth_mode_selector(ui, id_salt, auth, allow_inherit, access.writable);
    ui.add_space(6.0);

    match auth {
        AuthDraft::Inherit => {
            ui.label(
                egui::RichText::new("Inherits authentication from parent folder or collection.")
                    .small()
                    .weak(),
            );
        }
        AuthDraft::None => {}
        AuthDraft::Bearer { token } => {
            render_bearer_editor(
                ui,
                token,
                access,
                secret_key,
                revealed_secret,
                secret_inputs,
                actions,
            );
        }
        AuthDraft::Basic { username, password } => {
            render_basic_editor(
                ui,
                username,
                password,
                access,
                secret_key,
                revealed_secret,
                secret_inputs,
                actions,
            );
        }
        AuthDraft::ApiKey {
            key,
            value,
            location,
            prefix,
        } => {
            render_api_key_editor(
                ui,
                key,
                value,
                location,
                prefix,
                access,
                secret_key,
                revealed_secret,
                secret_inputs,
                actions,
            );
        }
        AuthDraft::OAuth2ClientCredentials {
            token_url,
            client_id,
            client_secret,
            scope,
            client_auth,
        } => {
            render_oauth2_client_credentials_editor(
                ui,
                token_url,
                client_id,
                client_secret,
                scope,
                client_auth,
                access,
                secret_key,
                revealed_secret,
                secret_inputs,
                oidc_issuer_inputs,
                token_info,
                actions,
            );
        }
        AuthDraft::JwtHmac { .. } => {
            render_jwt_hmac_editor(
                ui,
                auth,
                access,
                secret_key,
                revealed_secret,
                secret_inputs,
                token_info.jwt_cached,
                actions,
            );
        }
    }
}

fn render_auth_mode_selector(
    ui: &mut egui::Ui,
    id_salt: impl egui::AsIdSalt,
    auth: &mut AuthDraft,
    allow_inherit: bool,
    writable: bool,
) {
    let current_label = match auth {
        AuthDraft::Inherit => "Inherit from Parent",
        AuthDraft::None => "No Auth",
        AuthDraft::Bearer { .. } => "Bearer Token",
        AuthDraft::Basic { .. } => "Basic Auth",
        AuthDraft::ApiKey { .. } => "API Key",
        AuthDraft::OAuth2ClientCredentials { .. } => "OAuth2 (Client Credentials)",
        AuthDraft::JwtHmac { .. } => "JWT (HMAC)",
    };

    ui.add_enabled_ui(writable, |ui| {
        egui::ComboBox::from_id_salt(id_salt)
            .selected_text(current_label)
            .show_ui(ui, |ui| {
                if allow_inherit
                    && ui
                        .selectable_label(matches!(auth, AuthDraft::Inherit), "Inherit from Parent")
                        .clicked()
                    && !matches!(auth, AuthDraft::Inherit)
                {
                    *auth = AuthDraft::Inherit;
                }
                if ui
                    .selectable_label(matches!(auth, AuthDraft::None), "No Auth")
                    .clicked()
                    && !matches!(auth, AuthDraft::None)
                {
                    *auth = AuthDraft::None;
                }
                if ui
                    .selectable_label(matches!(auth, AuthDraft::Bearer { .. }), "Bearer Token")
                    .clicked()
                    && !matches!(auth, AuthDraft::Bearer { .. })
                {
                    *auth = AuthDraft::Bearer {
                        token: AuthValueDraft::Plain(String::new()),
                    };
                }
                if ui
                    .selectable_label(matches!(auth, AuthDraft::Basic { .. }), "Basic Auth")
                    .clicked()
                    && !matches!(auth, AuthDraft::Basic { .. })
                {
                    *auth = AuthDraft::Basic {
                        username: String::new(),
                        password: AuthValueDraft::Plain(String::new()),
                    };
                }
                if ui
                    .selectable_label(matches!(auth, AuthDraft::ApiKey { .. }), "API Key")
                    .clicked()
                    && !matches!(auth, AuthDraft::ApiKey { .. })
                {
                    *auth = AuthDraft::ApiKey {
                        key: "X-API-Key".to_owned(),
                        value: AuthValueDraft::Plain(String::new()),
                        location: ApiKeyLocation::Header,
                        prefix: String::new(),
                    };
                }
                if ui
                    .selectable_label(
                        matches!(auth, AuthDraft::OAuth2ClientCredentials { .. }),
                        "OAuth2 (Client Credentials)",
                    )
                    .clicked()
                    && !matches!(auth, AuthDraft::OAuth2ClientCredentials { .. })
                {
                    *auth = AuthDraft::OAuth2ClientCredentials {
                        token_url: String::new(),
                        client_id: String::new(),
                        client_secret: AuthValueDraft::Plain(String::new()),
                        scope: String::new(),
                        client_auth: OAuth2ClientAuthMethod::BasicHeader,
                    };
                }
                if ui
                    .selectable_label(matches!(auth, AuthDraft::JwtHmac { .. }), "JWT (HMAC)")
                    .clicked()
                    && !matches!(auth, AuthDraft::JwtHmac { .. })
                {
                    *auth = AuthDraft::JwtHmac {
                        algorithm: JwtHmacAlgorithm::Hs256,
                        secret: AuthValueDraft::Plain(String::new()),
                        secret_encoding: JwtSecretEncoding::Utf8,
                        issuer: String::new(),
                        subject: String::new(),
                        audience: String::new(),
                        audience_as_array: false,
                        ttl_seconds: DEFAULT_JWT_TTL_SECONDS,
                        include_nbf: false,
                        include_jti: false,
                        fresh_token_per_request: false,
                        custom_claims: Vec::new(),
                    };
                }
            });
    });
}

#[allow(clippy::too_many_arguments)]
fn render_bearer_editor(
    ui: &mut egui::Ui,
    token: &mut AuthValueDraft,
    access: EditorAccess,
    secret_key: &SecretFieldKey,
    revealed_secret: Option<&SecretText>,
    secret_inputs: &mut HashMap<SecretFieldKey, String>,
    actions: &mut Vec<UiAction>,
) {
    render_auth_value_field(
        ui,
        "Token:",
        token,
        access,
        secret_key,
        revealed_secret,
        secret_inputs,
        actions,
    );
    ui.label(
        egui::RichText::new(
            "Sends Authorization: Bearer <token> automatically (enter only the token value).",
        )
        .small()
        .weak(),
    );
}

#[allow(clippy::too_many_arguments)]
fn render_basic_editor(
    ui: &mut egui::Ui,
    username: &mut String,
    password: &mut AuthValueDraft,
    access: EditorAccess,
    secret_key: &SecretFieldKey,
    revealed_secret: Option<&SecretText>,
    secret_inputs: &mut HashMap<SecretFieldKey, String>,
    actions: &mut Vec<UiAction>,
) {
    ui.add_enabled_ui(access.writable, |ui| {
        ui.horizontal(|ui| {
            ui.label("Username:");
            ui.add(egui::TextEdit::singleline(username).desired_width(220.0));
        });
    });
    render_auth_value_field(
        ui,
        "Password:",
        password,
        access,
        secret_key,
        revealed_secret,
        secret_inputs,
        actions,
    );
}

#[allow(clippy::too_many_arguments)]
fn render_api_key_editor(
    ui: &mut egui::Ui,
    key: &mut String,
    value: &mut AuthValueDraft,
    location: &mut ApiKeyLocation,
    prefix: &mut String,
    access: EditorAccess,
    secret_key: &SecretFieldKey,
    revealed_secret: Option<&SecretText>,
    secret_inputs: &mut HashMap<SecretFieldKey, String>,
    actions: &mut Vec<UiAction>,
) {
    ui.add_enabled_ui(access.writable, |ui| {
        ui.horizontal_wrapped(|ui| {
            ui.label("Key name:");
            ui.add(egui::TextEdit::singleline(key).desired_width(160.0));
            ui.label("In:");
            ui.selectable_value(location, ApiKeyLocation::Header, "Header");
            ui.selectable_value(location, ApiKeyLocation::Query, "Query");
        });
        if *location == ApiKeyLocation::Header {
            ui.horizontal_wrapped(|ui| {
                ui.label("Prefix:");
                ui.add(
                    egui::TextEdit::singleline(prefix)
                        .hint_text("Optional (e.g. ApiKey, Token)")
                        .desired_width(180.0),
                );
            });
        }
    });
    render_auth_value_field(
        ui,
        "Value:",
        value,
        access,
        secret_key,
        revealed_secret,
        secret_inputs,
        actions,
    );
}

#[allow(clippy::too_many_arguments)]
fn render_oauth2_client_credentials_editor(
    ui: &mut egui::Ui,
    token_url: &mut String,
    client_id: &mut String,
    client_secret: &mut AuthValueDraft,
    scope: &mut String,
    client_auth: &mut OAuth2ClientAuthMethod,
    access: EditorAccess,
    secret_key: &SecretFieldKey,
    revealed_secret: Option<&SecretText>,
    secret_inputs: &mut HashMap<SecretFieldKey, String>,
    oidc_issuer_inputs: &mut HashMap<SecretFieldKey, String>,
    oauth2_info: &AuthTokenUiInfo,
    actions: &mut Vec<UiAction>,
) {
    let field_width = (ui.available_width() - 120.0).clamp(180.0, 460.0);

    // OIDC Discovery helper row (auto-fills Token URL + preferred Client Auth method)
    ui.add_enabled_ui(access.writable && !oauth2_info.busy, |ui| {
        let issuer = oidc_issuer_inputs.entry(secret_key.clone()).or_default();
        ui.horizontal_wrapped(|ui| {
            ui.label("OIDC Issuer:");
            let resp = ui.add(
                egui::TextEdit::singleline(issuer)
                    .hint_text("https://login.microsoftonline.com/{{tenant}}/v2.0")
                    .desired_width((field_width - 80.0).max(160.0)),
            );
            let discover_clicked = ui
                .button(if oauth2_info.busy {
                    "Discovering..."
                } else {
                    "Discover"
                })
                .on_hover_text("Fetch /.well-known/openid-configuration to fill Token URL")
                .clicked();
            if (discover_clicked
                || (resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter))))
                && !issuer.trim().is_empty()
            {
                actions.push(UiAction::DiscoverOidc {
                    target: secret_key.clone(),
                    issuer_url: issuer.trim().to_owned(),
                });
            }
        });
    });

    ui.add_space(4.0);

    ui.add_enabled_ui(access.writable, |ui| {
        egui::Grid::new(("oauth2_cc_grid", secret_key))
            .num_columns(2)
            .spacing([8.0, 4.0])
            .show(ui, |ui| {
                ui.label("Token URL:");
                ui.add(
                    egui::TextEdit::singleline(token_url)
                        .hint_text("https://idp.example.com/oauth2/token or {{token_url}}")
                        .desired_width(field_width),
                );
                ui.end_row();

                ui.label("Client ID:");
                ui.add(
                    egui::TextEdit::singleline(client_id)
                        .hint_text("client-id or {{client_id}}")
                        .desired_width(field_width),
                );
                ui.end_row();

                ui.label("Scope:");
                ui.add(
                    egui::TextEdit::singleline(scope)
                        .hint_text("Optional (e.g. api://service/.default)")
                        .desired_width(field_width),
                );
                ui.end_row();

                ui.label("Client Auth:");
                ui.horizontal(|ui| {
                    ui.selectable_value(
                        client_auth,
                        OAuth2ClientAuthMethod::BasicHeader,
                        "Basic Header",
                    );
                    ui.selectable_value(
                        client_auth,
                        OAuth2ClientAuthMethod::RequestBody,
                        "Request Body",
                    );
                });
                ui.end_row();
            });
    });

    ui.add_space(4.0);
    render_auth_value_field(
        ui,
        "Client Secret:",
        client_secret,
        access,
        secret_key,
        revealed_secret,
        secret_inputs,
        actions,
    );

    ui.add_space(6.0);
    ui.horizontal_wrapped(|ui| {
        if let Some((remaining_ttl, granted_scope)) = &oauth2_info.cached {
            pill_badge(ui, "TOKEN CACHED", Color32::from_rgb(76, 175, 80));
            let ttl_text = match remaining_ttl {
                Some(dur) => format!("expires in {}", format_ttl(*dur)),
                None => "in memory (no expiry reported)".to_owned(),
            };
            ui.label(egui::RichText::new(ttl_text).small().weak());
            if let Some(sc) = granted_scope {
                ui.label(egui::RichText::new(format!("scope: {sc}")).small().weak());
            }
        } else {
            ui.label(
                egui::RichText::new(
                    "In-memory only (auto-fetches on Send, wiped on vault lock / quit).",
                )
                .small()
                .weak(),
            );
        }
    });

    ui.add_space(4.0);
    ui.horizontal_wrapped(|ui| {
        let fetch_label = if oauth2_info.busy {
            "Fetching..."
        } else if oauth2_info.cached.is_some() {
            "Refresh Token"
        } else {
            "Fetch Token"
        };
        if ui
            .add_enabled(!oauth2_info.busy, egui::Button::new(fetch_label).small())
            .clicked()
        {
            actions.push(UiAction::FetchOAuth2Token {
                target: secret_key.clone(),
                force_refresh: true,
            });
        }
        if oauth2_info.cached.is_some() && ui.small_button("Clear Token").clicked() {
            actions.push(UiAction::ClearOAuth2Token(secret_key.clone()));
        }
    });
}

fn format_ttl(duration: Duration) -> String {
    let secs = duration.as_secs();
    if secs >= 3600 {
        format!("{}h {}m", secs / 3600, (secs % 3600) / 60)
    } else if secs >= 60 {
        format!("{}m {}s", secs / 60, secs % 60)
    } else {
        format!("{secs}s")
    }
}

#[allow(clippy::too_many_arguments)]
fn render_jwt_hmac_editor(
    ui: &mut egui::Ui,
    auth: &mut AuthDraft,
    access: EditorAccess,
    secret_key: &SecretFieldKey,
    revealed_secret: Option<&SecretText>,
    secret_inputs: &mut HashMap<SecretFieldKey, String>,
    jwt_cached: Option<Duration>,
    actions: &mut Vec<UiAction>,
) {
    let AuthDraft::JwtHmac {
        algorithm,
        secret,
        secret_encoding,
        issuer,
        subject,
        audience,
        audience_as_array,
        ttl_seconds,
        include_nbf,
        include_jti,
        fresh_token_per_request,
        custom_claims,
    } = auth
    else {
        return;
    };
    ui.add_enabled_ui(access.writable, |ui| {
        ui.horizontal_wrapped(|ui| {
            ui.label("Algorithm:");
            ui.selectable_value(algorithm, JwtHmacAlgorithm::Hs256, "HS256");
            ui.selectable_value(algorithm, JwtHmacAlgorithm::Hs384, "HS384");
            ui.selectable_value(algorithm, JwtHmacAlgorithm::Hs512, "HS512");
            ui.add_space(12.0);
            ui.label("Key encoding:");
            ui.selectable_value(secret_encoding, JwtSecretEncoding::Utf8, "UTF-8");
            ui.selectable_value(secret_encoding, JwtSecretEncoding::Base64, "Base64");
        });
    });

    ui.add_space(4.0);
    render_auth_value_field(
        ui,
        "Signing Secret:",
        secret,
        access,
        secret_key,
        revealed_secret,
        secret_inputs,
        actions,
    );

    ui.add_space(6.0);
    render_jwt_standard_claims_and_lifetime(
        ui,
        secret_key,
        access.writable,
        issuer,
        subject,
        audience,
        audience_as_array,
        ttl_seconds,
        include_nbf,
        include_jti,
        fresh_token_per_request,
    );

    ui.add_space(6.0);
    render_jwt_custom_claims_table(ui, secret_key, access.writable, custom_claims);

    ui.add_space(6.0);
    render_jwt_cache_controls(
        ui,
        secret_key,
        *fresh_token_per_request,
        jwt_cached,
        actions,
    );
}

#[allow(clippy::too_many_arguments)]
fn render_jwt_standard_claims_and_lifetime(
    ui: &mut egui::Ui,
    secret_key: &SecretFieldKey,
    writable: bool,
    issuer: &mut String,
    subject: &mut String,
    audience: &mut String,
    audience_as_array: &mut bool,
    ttl_seconds: &mut u64,
    include_nbf: &mut bool,
    include_jti: &mut bool,
    fresh_token_per_request: &mut bool,
) {
    let field_width = (ui.available_width() - 120.0).clamp(160.0, 440.0);

    ui.add_enabled_ui(writable, |ui| {
        egui::Grid::new(("jwt_hmac_claims_grid", secret_key))
            .num_columns(2)
            .spacing([8.0, 4.0])
            .show(ui, |ui| {
                ui.label("Issuer (iss):");
                ui.add(
                    egui::TextEdit::singleline(issuer)
                        .hint_text("Optional (e.g. https://localhost or {{issuer}})")
                        .desired_width(field_width),
                );
                ui.end_row();

                ui.label("Subject (sub):");
                ui.add(
                    egui::TextEdit::singleline(subject)
                        .hint_text("Optional (e.g. dev-user or {{user_id}})")
                        .desired_width(field_width),
                );
                ui.end_row();

                ui.label("Audience (aud):");
                ui.vertical(|ui| {
                    ui.add(
                        egui::TextEdit::singleline(audience)
                            .hint_text("Optional; comma-separated for multiple audiences")
                            .desired_width(field_width),
                    );
                    ui.checkbox(audience_as_array, "Pass single audience as JSON array");
                });
                ui.end_row();

                ui.label("Lifetime:");
                ui.horizontal_wrapped(|ui| {
                    ui.add(
                        egui::DragValue::new(ttl_seconds)
                            .range(1..=MAX_JWT_TTL_SECONDS)
                            .suffix(" s"),
                    );
                    for (label, secs) in [("1m", 60u64), ("5m", 300), ("10m", 600), ("20m", 1200)] {
                        if ui.selectable_label(*ttl_seconds == secs, label).clicked() {
                            *ttl_seconds = secs;
                        }
                    }
                    ui.label(
                        egui::RichText::new(format!(
                            "({}, max 20m)",
                            format_ttl(Duration::from_secs(*ttl_seconds))
                        ))
                        .small()
                        .weak(),
                    );
                });
                ui.end_row();
            });

        ui.add_space(4.0);
        ui.horizontal_wrapped(|ui| {
            ui.checkbox(include_nbf, "Include nbf (= iat)");
            ui.checkbox(include_jti, "Include jti (UUID)");
            ui.checkbox(fresh_token_per_request, "Fresh token on every request")
                .on_hover_text("Bypass in-memory caching and sign a new JWT on every Send");
        });
    });
}

fn render_jwt_custom_claims_table(
    ui: &mut egui::Ui,
    secret_key: &SecretFieldKey,
    writable: bool,
    custom_claims: &mut Vec<JwtCustomClaim>,
) {
    ui.horizontal_wrapped(|ui| {
        ui.label(egui::RichText::new("Custom Claims:").strong().small());
        if ui
            .add_enabled(writable, egui::Button::new("+ Add Claim").small())
            .clicked()
        {
            custom_claims.push(JwtCustomClaim::text("", ""));
        }
    });

    if custom_claims.is_empty() {
        ui.label(
            egui::RichText::new("No custom claims (iat and exp are added automatically).")
                .small()
                .weak(),
        );
        return;
    }

    let available = ui.available_width();
    let name_width = (available * 0.28).clamp(100.0, 200.0);
    let value_width = (available - name_width - 150.0).clamp(120.0, 320.0);

    let mut remove_idx = None;
    ui.add_enabled_ui(writable, |ui| {
        egui::Grid::new(("jwt_custom_claims_grid", secret_key))
            .num_columns(5)
            .spacing([6.0, 4.0])
            .show(ui, |ui| {
                ui.label(egui::RichText::new("On").small().weak());
                ui.label(egui::RichText::new("Claim").small().weak());
                ui.label(egui::RichText::new("Value").small().weak());
                ui.label(egui::RichText::new("Type").small().weak());
                ui.label("");
                ui.end_row();

                for (idx, claim) in custom_claims.iter_mut().enumerate() {
                    ui.checkbox(&mut claim.enabled, "");
                    ui.add(
                        egui::TextEdit::singleline(&mut claim.name)
                            .hint_text("e.g. role")
                            .desired_width(name_width),
                    );
                    let val_hint = match claim.value_type {
                        JwtClaimValueType::Text => "String or {{var}}",
                        JwtClaimValueType::Json => r#"JSON (e.g. ["Admin"], 42, true)"#,
                    };
                    ui.add(
                        egui::TextEdit::singleline(&mut claim.value)
                            .hint_text(val_hint)
                            .desired_width(value_width),
                    );
                    ui.horizontal(|ui| {
                        ui.selectable_value(&mut claim.value_type, JwtClaimValueType::Text, "Text");
                        ui.selectable_value(&mut claim.value_type, JwtClaimValueType::Json, "JSON");
                    });
                    if ui
                        .small_button("×")
                        .on_hover_text("Remove custom claim")
                        .clicked()
                    {
                        remove_idx = Some(idx);
                    }
                    ui.end_row();
                }
            });
    });

    if let Some(idx) = remove_idx {
        custom_claims.remove(idx);
    }
}

fn render_jwt_cache_controls(
    ui: &mut egui::Ui,
    secret_key: &SecretFieldKey,
    fresh_token_per_request: bool,
    jwt_cached: Option<Duration>,
    actions: &mut Vec<UiAction>,
) {
    if fresh_token_per_request {
        ui.label(
            egui::RichText::new(
                "Generates a fresh Authorization: Bearer <jwt> on every request (never persisted).",
            )
            .small()
            .weak(),
        );
        return;
    }

    ui.horizontal_wrapped(|ui| {
        if let Some(remaining_ttl) = jwt_cached {
            pill_badge(ui, "TOKEN CACHED", Color32::from_rgb(76, 175, 80));
            ui.label(
                egui::RichText::new(format!("expires in {}", format_ttl(remaining_ttl)))
                    .small()
                    .weak(),
            );
        } else {
            ui.label(
                egui::RichText::new(
                    "In-memory only (auto-signs on Send, auto-refreshes on expiry, wiped on vault lock / quit).",
                )
                .small()
                .weak(),
            );
        }
    });

    ui.add_space(4.0);
    ui.horizontal_wrapped(|ui| {
        let refresh_label = if jwt_cached.is_some() {
            "Refresh Token"
        } else {
            "Generate Token"
        };
        if ui.small_button(refresh_label).clicked() {
            actions.push(UiAction::RefreshJwtToken(secret_key.clone()));
        }
        if jwt_cached.is_some() && ui.small_button("Clear Token").clicked() {
            actions.push(UiAction::ClearJwtToken(secret_key.clone()));
        }
    });
}

#[allow(clippy::too_many_arguments)]
pub(super) fn render_auth_value_field(
    ui: &mut egui::Ui,
    label: &str,
    field: &mut AuthValueDraft,
    access: EditorAccess,
    secret_key: &SecretFieldKey,
    revealed_secret: Option<&SecretText>,
    secret_inputs: &mut HashMap<SecretFieldKey, String>,
    actions: &mut Vec<UiAction>,
) {
    let mut is_secret = field.is_secret();

    ui.horizontal_wrapped(|ui| {
        ui.label(label);
        if ui
            .add_enabled(
                access.writable,
                egui::Checkbox::new(&mut is_secret, "Store as Secret"),
            )
            .changed()
        {
            if is_secret {
                let raw = match field {
                    AuthValueDraft::Plain(s) => s.clone(),
                    _ => String::new(),
                };
                secret_inputs.insert(secret_key.clone(), raw.clone());
                *field = AuthValueDraft::NewSecret(SecretText::new(raw));
            } else {
                if let Some(mut old) = secret_inputs.remove(secret_key) {
                    old.zeroize();
                }
                *field = AuthValueDraft::Plain(String::new());
            }
        }
    });

    match field {
        AuthValueDraft::Plain(plain) => {
            ui.add_enabled_ui(access.writable, |ui| {
                ui.add(
                    egui::TextEdit::singleline(plain)
                        .hint_text("Plain text or {{env_var}}")
                        .desired_width(280.0),
                );
            });
        }
        AuthValueDraft::ExistingSecret(enc) => {
            let is_unset = enc.is_none();
            ui.horizontal(|ui| {
                if is_unset {
                    pill_badge(ui, "SECRET", Color32::from_rgb(171, 71, 188));
                    ui.label(
                        egui::RichText::new("<unset — enter a secret value>")
                            .small()
                            .color(Color32::from_rgb(255, 167, 38)),
                    );
                    if ui
                        .add_enabled(access.writable, egui::Button::new("Set Secret").small())
                        .clicked()
                    {
                        secret_inputs.insert(secret_key.clone(), String::new());
                        *field = AuthValueDraft::NewSecret(SecretText::new(""));
                    }
                } else {
                    if let Some(secret) = revealed_secret {
                        let mut readonly_slice: &str = secret.expose();
                        ui.add(
                            egui::TextEdit::singleline(&mut readonly_slice)
                                .font(egui::TextStyle::Monospace)
                                .desired_width(240.0),
                        );
                        if ui.small_button("Hide").clicked() {
                            actions.push(UiAction::HideSecret(secret_key.clone()));
                        }
                    } else {
                        ui.label(
                            egui::RichText::new("•••••••••••• (encrypted)")
                                .monospace()
                                .weak(),
                        );
                        if ui
                            .add_enabled(
                                access.secrets_unlocked,
                                egui::Button::new("Reveal").small(),
                            )
                            .clicked()
                        {
                            actions.push(UiAction::RevealSecret(secret_key.clone()));
                        }
                    }
                    if ui
                        .add_enabled(access.writable, egui::Button::new("Replace").small())
                        .clicked()
                    {
                        secret_inputs.insert(secret_key.clone(), String::new());
                        *field = AuthValueDraft::NewSecret(SecretText::new(""));
                    }
                }
            });
        }
        AuthValueDraft::NewSecret(secret) => {
            let buf = secret_inputs
                .entry(secret_key.clone())
                .or_insert_with(|| secret.expose().to_owned());
            ui.add_enabled_ui(access.writable, |ui| {
                if ui
                    .add(
                        egui::TextEdit::singleline(buf)
                            .password(true)
                            .hint_text("Enter secret (encrypted on Save)")
                            .desired_width(280.0),
                    )
                    .changed()
                {
                    *secret = SecretText::new(buf.as_str());
                }
            });
        }
    }
}
