//! Live URL previews, inline variable source inspection, and redacted multi-shell cURL export.

use std::collections::BTreeMap;

use hopper_core::{
    AuthConfig, Collection, CollectionId, RequestId, RequestOptionsOverrides, ResolvedEnvironment,
    ValidationIssue, expand_template, resolve_execution_options_for_chain,
};
use hopper_import::{CurlShell, export_request_as_curl_for_shell};

use super::super::drafts::{AuthDraft, AuthValueDraft, EnvValueDraft};
use super::super::preview::{
    InspectedVariable, UrlPreview, VariableSourceLayer, build_url_preview,
    collect_template_references,
};
use super::execution::find_ancestor_folder_ids;
use super::{CurlExportPreview, WorkspaceController};

impl WorkspaceController {
    /// Computes a live, secret-redacted URL preview for `request_id` (using active draft URL,
    /// enabled query parameters, and any unsaved draft environment edits without decrypting secrets).
    #[must_use]
    pub fn preview_request_url(
        &self,
        collection_id: CollectionId,
        request_id: RequestId,
    ) -> Option<UrlPreview> {
        let collection = self.find_collection(collection_id)?;
        let (raw_url, query_params) = if let Some(draft) = self.request_drafts.get(&request_id) {
            (draft.url.as_str(), draft.query_params.as_slice())
        } else {
            let req = collection.find_request(request_id)?;
            (req.url(), req.query_params())
        };
        let preview_env = self.resolve_preview_env_with_drafts(collection, request_id)?;
        build_url_preview(raw_url, query_params, &preview_env)
    }

    /// Inspects every `{{var}}` and `{{?var}}` token referenced by `request_id` (including
    /// nested placeholders inside resolved plain variables) and reports its secret-masked display
    /// value alongside the cascading layer that supplied it.
    #[must_use]
    pub fn inspect_request_variables(
        &self,
        collection_id: CollectionId,
        request_id: RequestId,
    ) -> Vec<InspectedVariable> {
        let Some(collection) = self.find_collection(collection_id) else {
            return Vec::new();
        };
        let Some(ancestor_ids) = find_ancestor_folder_ids(collection, request_id) else {
            return Vec::new();
        };

        // 1. Collect all referenced template tokens across URL, query params, headers, body, and auth
        //    directly from the active draft (when present) without cloning the entire Collection.
        let mut refs: Vec<(String, bool)> = Vec::new();
        if let Some(draft) = self.request_drafts.get(&request_id) {
            collect_template_references(&draft.url, &mut refs);
            for p in draft.query_params.iter().filter(|p| p.enabled) {
                collect_template_references(&p.name, &mut refs);
                collect_template_references(&p.value, &mut refs);
            }
            for h in draft.headers.iter().filter(|h| h.enabled) {
                collect_template_references(&h.name, &mut refs);
                collect_template_references(&h.value, &mut refs);
            }
            match draft.body_kind {
                super::super::drafts::BodyKind::None => {}
                super::super::drafts::BodyKind::Json
                | super::super::drafts::BodyKind::Xml
                | super::super::drafts::BodyKind::Text => {
                    collect_template_references(&draft.body_content, &mut refs);
                }
                super::super::drafts::BodyKind::FormUrlEncoded => {
                    for f in draft.body_form_fields.iter().filter(|f| f.enabled) {
                        collect_template_references(&f.name, &mut refs);
                        collect_template_references(&f.value, &mut refs);
                    }
                }
                super::super::drafts::BodyKind::MultipartForm => {
                    for f in draft.body_multipart_fields.iter().filter(|f| f.enabled) {
                        collect_template_references(&f.name, &mut refs);
                        match &f.value {
                            hopper_core::MultipartFieldValue::Text { value } => {
                                collect_template_references(value, &mut refs);
                            }
                            hopper_core::MultipartFieldValue::File { path, .. } => {
                                collect_template_references(path, &mut refs);
                            }
                        }
                    }
                }
            }
        } else {
            let Some(request) = collection.find_request(request_id) else {
                return Vec::new();
            };
            collect_template_references(request.url(), &mut refs);
            for p in request.query_params().iter().filter(|p| p.enabled) {
                collect_template_references(&p.name, &mut refs);
                collect_template_references(&p.value, &mut refs);
            }
            for h in request.headers().iter().filter(|h| h.enabled) {
                collect_template_references(&h.name, &mut refs);
                collect_template_references(&h.value, &mut refs);
            }
            match request.body() {
                hopper_core::RequestBody::None => {}
                hopper_core::RequestBody::Text { content, .. } => {
                    collect_template_references(content, &mut refs);
                }
                hopper_core::RequestBody::FormUrlEncoded { fields } => {
                    for f in fields.iter().filter(|f| f.enabled) {
                        collect_template_references(&f.name, &mut refs);
                        collect_template_references(&f.value, &mut refs);
                    }
                }
                hopper_core::RequestBody::MultipartForm { fields } => {
                    for f in fields.iter().filter(|f| f.enabled) {
                        collect_template_references(&f.name, &mut refs);
                        match &f.value {
                            hopper_core::MultipartFieldValue::Text { value } => {
                                collect_template_references(value, &mut refs);
                            }
                            hopper_core::MultipartFieldValue::File { path, .. } => {
                                collect_template_references(path, &mut refs);
                            }
                        }
                    }
                }
            }
        }
        if let Some(auth) = self.effective_auth_draft(collection, request_id) {
            collect_auth_template_references(&auth, &mut refs);
        }

        // 2. Build layered map tracking effective value + winning source layer (never decrypts secrets).
        let layers = self.collect_labeled_draft_env_layers(collection, &ancestor_ids);

        // Map key -> (display_value, is_secret, source_layer)
        let mut effective: BTreeMap<String, (Option<String>, bool, VariableSourceLayer)> =
            BTreeMap::new();
        for (source_layer, entries) in layers {
            for entry in entries {
                let key = entry.key.trim();
                if !entry.enabled || key.is_empty() {
                    continue;
                }
                let (val, is_secret) = match entry.value {
                    EnvValueDraft::Plain(s) => (if s.is_empty() { None } else { Some(s) }, false),
                    EnvValueDraft::ExistingSecret(Some(_)) => (Some("[SECRET]".to_owned()), true),
                    EnvValueDraft::ExistingSecret(None) => (None, true),
                    EnvValueDraft::NewSecret(secret) => (
                        if secret.expose().is_empty() {
                            None
                        } else {
                            Some("[SECRET]".to_owned())
                        },
                        true,
                    ),
                };
                effective.insert(key.to_owned(), (val, is_secret, source_layer.clone()));
            }
        }

        // 3. Expand nested template references inside resolved plain variables (BFS up to 32 vars).
        let mut cursor = 0;
        while cursor < refs.len() && refs.len() < 32 {
            let key = refs[cursor].0.clone();
            if let Some((Some(raw_val), false, _)) = effective.get(&key) {
                let raw_clone = raw_val.clone();
                collect_template_references(&raw_clone, &mut refs);
            }
            cursor += 1;
        }

        refs.into_iter()
            .map(|(key, optional)| match effective.get(&key) {
                Some((display_value, is_secret, source)) => InspectedVariable {
                    key,
                    optional,
                    display_value: display_value.clone(),
                    is_secret: *is_secret,
                    source: source.clone(),
                },
                None => InspectedVariable {
                    key,
                    optional,
                    display_value: None,
                    is_secret: false,
                    source: VariableSourceLayer::Missing,
                },
            })
            .collect()
    }

    /// Builds a multi-shell (`POSIX`, `PowerShell`, `cmd`) secret-redacted cURL preview for
    /// `request_id`, expanding non-secret active environment variables and collecting actionable
    /// warnings for missing variables, redacted secrets, or invalid URLs.
    #[must_use]
    pub fn build_curl_export_preview(
        &self,
        collection_id: CollectionId,
        request_id: RequestId,
    ) -> Option<CurlExportPreview> {
        let collection = self.collection_with_runtime_drafts(collection_id, request_id)?;
        let mut request = collection.find_request(request_id)?.clone();
        let request_name = request.name().to_owned();
        let mut effective_auth =
            self.resolve_effective_auth_redacted_for_export(&collection, request_id)?;
        let chain = collection.request_options_chain(request_id)?;
        let curl_env = self.resolve_curl_export_env_with_drafts(&collection, request_id)?;
        let mut warnings: Vec<String> = Vec::new();

        let url_warnings_before = warnings.len();
        let expanded_url =
            expand_for_curl_collecting(request.url(), "URL", &curl_env, &mut warnings);
        if warnings.len() == url_warnings_before
            && !expanded_url.trim().is_empty()
            && !(expanded_url.starts_with("http://") || expanded_url.starts_with("https://"))
        {
            warnings.push(format!(
                "Resolved URL '{expanded_url}' is missing an http:// or https:// scheme."
            ));
        }
        request.set_url(expanded_url);

        let expanded_params: Vec<hopper_core::KeyValueEntry> = request
            .query_params()
            .iter()
            .map(|p| {
                if !p.enabled {
                    return p.clone();
                }
                let field = format!("query '{}'", p.name);
                hopper_core::KeyValueEntry {
                    name: expand_for_curl_collecting(&p.name, &field, &curl_env, &mut warnings),
                    value: expand_for_curl_collecting(&p.value, &field, &curl_env, &mut warnings),
                    enabled: p.enabled,
                }
            })
            .collect();
        request.set_query_params(expanded_params);

        let expanded_headers: Vec<hopper_core::KeyValueEntry> = request
            .headers()
            .iter()
            .map(|h| {
                if !h.enabled {
                    return h.clone();
                }
                let field = format!("header '{}'", h.name);
                hopper_core::KeyValueEntry {
                    name: expand_for_curl_collecting(&h.name, &field, &curl_env, &mut warnings),
                    value: expand_for_curl_collecting(&h.value, &field, &curl_env, &mut warnings),
                    enabled: h.enabled,
                }
            })
            .collect();
        request.set_headers(expanded_headers);

        match request.body().clone() {
            hopper_core::RequestBody::None => {}
            hopper_core::RequestBody::Text {
                content,
                content_type,
            } => {
                request.set_body(hopper_core::RequestBody::Text {
                    content: expand_for_curl_collecting(&content, "body", &curl_env, &mut warnings),
                    content_type: content_type.map(|ct| {
                        expand_for_curl_collecting(&ct, "Content-Type", &curl_env, &mut warnings)
                    }),
                });
            }
            hopper_core::RequestBody::FormUrlEncoded { fields } => {
                let expanded: Vec<hopper_core::KeyValueEntry> = fields
                    .into_iter()
                    .map(|f| {
                        if !f.enabled {
                            return f;
                        }
                        let label = format!("form '{}'", f.name);
                        hopper_core::KeyValueEntry {
                            name: expand_for_curl_collecting(
                                &f.name,
                                &label,
                                &curl_env,
                                &mut warnings,
                            ),
                            value: expand_for_curl_collecting(
                                &f.value,
                                &label,
                                &curl_env,
                                &mut warnings,
                            ),
                            enabled: f.enabled,
                        }
                    })
                    .collect();
                request.set_body(hopper_core::RequestBody::FormUrlEncoded { fields: expanded });
            }
            hopper_core::RequestBody::MultipartForm { fields } => {
                let expanded: Vec<hopper_core::MultipartField> = fields
                    .into_iter()
                    .map(|f| {
                        if !f.enabled {
                            return f;
                        }
                        let label = format!("multipart '{}'", f.name);
                        let name =
                            expand_for_curl_collecting(&f.name, &label, &curl_env, &mut warnings);
                        let value = match f.value {
                            hopper_core::MultipartFieldValue::Text { value } => {
                                hopper_core::MultipartFieldValue::Text {
                                    value: expand_for_curl_collecting(
                                        &value,
                                        &label,
                                        &curl_env,
                                        &mut warnings,
                                    ),
                                }
                            }
                            hopper_core::MultipartFieldValue::File { path, content_type } => {
                                hopper_core::MultipartFieldValue::File {
                                    path: expand_for_curl_collecting(
                                        &path,
                                        &label,
                                        &curl_env,
                                        &mut warnings,
                                    ),
                                    content_type,
                                }
                            }
                        };
                        hopper_core::MultipartField {
                            name,
                            value,
                            enabled: f.enabled,
                        }
                    })
                    .collect();
                request.set_body(hopper_core::RequestBody::MultipartForm { fields: expanded });
            }
        }

        match &mut effective_auth {
            AuthConfig::Basic { username, .. } => {
                *username = expand_for_curl_collecting(
                    username,
                    "Basic username",
                    &curl_env,
                    &mut warnings,
                );
            }
            AuthConfig::ApiKey { key, .. } => {
                *key = expand_for_curl_collecting(key, "API Key name", &curl_env, &mut warnings);
            }
            _ => {}
        }

        let effective_opts =
            if let Ok(resolved) = resolve_execution_options_for_chain(&chain, &curl_env) {
                RequestOptionsOverrides {
                    timeout_ms: Some(hopper_core::OptionValue::Literal(
                        u64::try_from(resolved.timeout.as_millis()).unwrap_or(u64::MAX),
                    )),
                    follow_redirects: Some(hopper_core::OptionValue::Literal(
                        resolved.follow_redirects,
                    )),
                    max_redirects: Some(hopper_core::OptionValue::Literal(resolved.max_redirects)),
                    verify_tls: Some(hopper_core::OptionValue::Literal(resolved.verify_tls)),
                }
            } else {
                let mut merged_opts = RequestOptionsOverrides::default();
                for layer in chain {
                    merged_opts.merge_from(layer);
                }
                merged_opts
            };

        let posix = export_request_as_curl_for_shell(
            &request,
            &effective_auth,
            &effective_opts,
            CurlShell::Posix,
        );
        let powershell = export_request_as_curl_for_shell(
            &request,
            &effective_auth,
            &effective_opts,
            CurlShell::PowerShell,
        );
        let cmd = export_request_as_curl_for_shell(
            &request,
            &effective_auth,
            &effective_opts,
            CurlShell::Cmd,
        );

        if posix.contains("[REDACTED]") {
            warnings.push(
                "Contains [REDACTED] secret placeholder(s) — replace them locally if your terminal command requires credentials."
                    .to_owned(),
            );
        }

        Some(CurlExportPreview {
            request_name,
            posix,
            powershell,
            cmd,
            warnings,
        })
    }

    /// Exports `request_id` (overlaying active unsaved drafts and expanding non-secret active
    /// environment variables while keeping every secret env var and auth credential strictly
    /// redacted as `[REDACTED]`) as a runnable POSIX `curl` command.
    #[must_use]
    pub fn export_request_curl(
        &self,
        collection_id: CollectionId,
        request_id: RequestId,
    ) -> Option<String> {
        self.build_curl_export_preview(collection_id, request_id)
            .map(|preview| preview.posix)
    }

    fn resolve_effective_auth_redacted_for_export(
        &self,
        collection: &Collection,
        request_id: RequestId,
    ) -> Option<AuthConfig> {
        self.effective_auth_draft(collection, request_id)
            .map(|draft| draft.to_redacted_auth_config())
    }
}

fn expand_for_curl_collecting(
    raw: &str,
    field: &str,
    env: &ResolvedEnvironment,
    warnings: &mut Vec<String>,
) -> String {
    if !raw.contains("{{") {
        return raw.to_owned();
    }
    let mut issues = Vec::new();
    let expanded = expand_template(raw, field, env, &mut issues);
    if issues.is_empty() {
        return expanded.value.clone();
    }
    for issue in issues {
        let msg = match issue {
            ValidationIssue::MissingVariable { field, key } => {
                format!("Missing variable '{{{{{key}}}}}' in {field}.")
            }
            ValidationIssue::CyclicVariableReference { field, chain } => {
                format!(
                    "Cyclic variable reference ({}) in {field}.",
                    chain.join(" -> ")
                )
            }
            ValidationIssue::MalformedTemplate { field, detail } => {
                format!("Malformed template in {field}: {detail}.")
            }
            _ => continue,
        };
        if !warnings.contains(&msg) {
            warnings.push(msg);
        }
    }
    raw.to_owned()
}

fn collect_auth_template_references(auth: &AuthDraft, out: &mut Vec<(String, bool)>) {
    match auth {
        AuthDraft::Inherit | AuthDraft::None => {}
        AuthDraft::Bearer { token } => {
            if let AuthValueDraft::Plain(s) = token {
                collect_template_references(s, out);
            }
        }
        AuthDraft::Basic { username, password } => {
            collect_template_references(username, out);
            if let AuthValueDraft::Plain(s) = password {
                collect_template_references(s, out);
            }
        }
        AuthDraft::ApiKey { key, value, .. } => {
            collect_template_references(key, out);
            if let AuthValueDraft::Plain(s) = value {
                collect_template_references(s, out);
            }
        }
        AuthDraft::OAuth2ClientCredentials {
            token_url,
            client_id,
            client_secret,
            scope,
            ..
        } => {
            collect_template_references(token_url, out);
            collect_template_references(client_id, out);
            collect_template_references(scope, out);
            if let AuthValueDraft::Plain(s) = client_secret {
                collect_template_references(s, out);
            }
        }
    }
}
