//! Live URL previews, inline variable source inspection, and redacted multi-shell cURL export.

use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};

use hopper_core::{
    AuthConfig, AuthValue, Collection, CollectionId, EnvironmentEntry, EnvironmentSelection,
    EnvironmentValue, InspectEnvEntry, MultipartFieldValue, RequestBody, RequestId,
    RequestOptionsOverrides, ResolvedEnvironment, ValidationIssue,
    collect_auth_template_references, collect_request_template_references, expand_template,
    resolve_execution_options_for_chain, resolve_inspected_variables,
};
use hopper_import::{CurlShell, export_request_as_curl_for_shell};

use super::super::drafts::{AuthDraft, AuthValueDraft, BodyKind, EnvEntryDraft, EnvValueDraft};
use super::super::preview::{
    InspectedVariable, UrlPreview, build_url_preview, collect_template_references,
};
use super::execution::find_ancestor_folder_ids;
use super::{CurlExportPreview, WorkspaceController};

impl WorkspaceController {
    /// Computes a lightweight structural fingerprint of every non-secret input affecting
    /// [`Self::preview_request_url`] and [`Self::inspect_request_variables`] (without cloning
    /// drafts or hashing secret plaintext) so UI editors can memoize inspection across repaints.
    #[must_use]
    pub fn request_inspection_fingerprint(
        &self,
        collection_id: CollectionId,
        request_id: RequestId,
    ) -> Option<u64> {
        let collection = self.find_collection(collection_id)?;
        let ancestor_ids = find_ancestor_folder_ids(collection, request_id)?;
        let mut h = DefaultHasher::new();

        collection_id.hash(&mut h);
        request_id.hash(&mut h);
        collection.revision().hash(&mut h);

        let selection = EnvironmentSelection::from_override(
            self.active_environments.get(&collection_id).copied(),
        );
        let active_env_id = selection.resolve_id(collection);
        active_env_id.hash(&mut h);

        if let Some(draft) = self.request_drafts.get(&request_id) {
            1u8.hash(&mut h);
            draft.url.hash(&mut h);
            draft.query_params.len().hash(&mut h);
            for p in &draft.query_params {
                p.enabled.hash(&mut h);
                p.name.hash(&mut h);
                p.value.hash(&mut h);
            }
            draft.headers.len().hash(&mut h);
            for hdr in &draft.headers {
                hdr.enabled.hash(&mut h);
                hdr.name.hash(&mut h);
                hdr.value.hash(&mut h);
            }
            std::mem::discriminant(&draft.body_kind).hash(&mut h);
            match draft.body_kind {
                BodyKind::None => {}
                BodyKind::Json | BodyKind::Xml | BodyKind::Text => {
                    draft.body_content.hash(&mut h);
                }
                BodyKind::FormUrlEncoded => {
                    draft.body_form_fields.len().hash(&mut h);
                    for f in &draft.body_form_fields {
                        f.enabled.hash(&mut h);
                        f.name.hash(&mut h);
                        f.value.hash(&mut h);
                    }
                }
                BodyKind::MultipartForm => {
                    draft.body_multipart_fields.len().hash(&mut h);
                    for f in &draft.body_multipart_fields {
                        f.enabled.hash(&mut h);
                        f.name.hash(&mut h);
                        match &f.value {
                            MultipartFieldValue::Text { value } => {
                                0u8.hash(&mut h);
                                value.hash(&mut h);
                            }
                            MultipartFieldValue::File { path, content_type } => {
                                1u8.hash(&mut h);
                                path.hash(&mut h);
                                content_type.hash(&mut h);
                            }
                        }
                    }
                }
            }
            hash_auth_draft(&draft.auth, &mut h);
        } else {
            let request = collection.find_request(request_id)?;
            0u8.hash(&mut h);
            request.url().hash(&mut h);
            request.query_params().len().hash(&mut h);
            for p in request.query_params() {
                p.enabled.hash(&mut h);
                p.name.hash(&mut h);
                p.value.hash(&mut h);
            }
            request.headers().len().hash(&mut h);
            for hdr in request.headers() {
                hdr.enabled.hash(&mut h);
                hdr.name.hash(&mut h);
                hdr.value.hash(&mut h);
            }
            match request.body() {
                RequestBody::None => 0u8.hash(&mut h),
                RequestBody::Text {
                    content,
                    content_type,
                } => {
                    1u8.hash(&mut h);
                    content.hash(&mut h);
                    content_type.hash(&mut h);
                }
                RequestBody::FormUrlEncoded { fields } => {
                    2u8.hash(&mut h);
                    fields.len().hash(&mut h);
                    for f in fields {
                        f.enabled.hash(&mut h);
                        f.name.hash(&mut h);
                        f.value.hash(&mut h);
                    }
                }
                RequestBody::MultipartForm { fields } => {
                    3u8.hash(&mut h);
                    fields.len().hash(&mut h);
                    for f in fields {
                        f.enabled.hash(&mut h);
                        f.name.hash(&mut h);
                        match &f.value {
                            MultipartFieldValue::Text { value } => {
                                0u8.hash(&mut h);
                                value.hash(&mut h);
                            }
                            MultipartFieldValue::File { path, content_type } => {
                                1u8.hash(&mut h);
                                path.hash(&mut h);
                                content_type.hash(&mut h);
                            }
                        }
                    }
                }
            }
            hash_auth_config(request.auth(), &mut h);
        }

        // Collection-level auth & environments (base + active named env)
        if let Some(col_draft) = self.collection_drafts.get(&collection_id) {
            1u8.hash(&mut h);
            hash_auth_draft(&col_draft.auth, &mut h);
            hash_env_entry_drafts(&col_draft.base_environment, &mut h);
            if let Some(env_id) = active_env_id {
                if let Some(named) = col_draft.environments.iter().find(|e| e.id == env_id) {
                    named.name.hash(&mut h);
                    hash_env_entry_drafts(&named.entries, &mut h);
                } else if let Some(named) = collection.find_environment(env_id) {
                    named.name().hash(&mut h);
                    hash_env_entries(named.entries(), &mut h);
                }
            }
        } else {
            0u8.hash(&mut h);
            hash_auth_config(collection.auth(), &mut h);
            hash_env_entries(collection.base_environment(), &mut h);
            if let Some(env_id) = active_env_id
                && let Some(named) = collection.find_environment(env_id)
            {
                named.name().hash(&mut h);
                hash_env_entries(named.entries(), &mut h);
            }
        }

        // Ancestor folder auth & overrides
        ancestor_ids.len().hash(&mut h);
        for &folder_id in &ancestor_ids {
            folder_id.hash(&mut h);
            if let Some(fd) = self.folder_drafts.get(&folder_id) {
                1u8.hash(&mut h);
                fd.name.hash(&mut h);
                hash_auth_draft(&fd.auth, &mut h);
                hash_env_entry_drafts(&fd.environment_overrides, &mut h);
            } else if let Some(folder) = collection.find_folder(folder_id) {
                0u8.hash(&mut h);
                folder.name().hash(&mut h);
                hash_auth_config(folder.auth(), &mut h);
                hash_env_entries(folder.environment_overrides(), &mut h);
            }
        }

        Some(h.finish())
    }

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
            collect_request_template_references(request, None, &mut refs);
        }
        if let Some(auth) = self.effective_auth_draft(collection, request_id) {
            collect_auth_template_references(&auth.to_redacted_auth_config(), &mut refs);
        }

        // 2. Map active draft layers (never decrypting secrets) into shared core variable inspection.
        let draft_layers = self.collect_labeled_draft_env_layers(collection, &ancestor_ids);
        let core_layers = draft_layers.iter().map(|(source_layer, entries)| {
            let mapped: Vec<InspectEnvEntry<'_>> = entries
                .iter()
                .map(|entry| {
                    let (display_value, is_secret) = match &entry.value {
                        EnvValueDraft::Plain(s) => {
                            (if s.is_empty() { None } else { Some(s.as_str()) }, false)
                        }
                        EnvValueDraft::ExistingSecret(Some(_)) => (Some("[SECRET]"), true),
                        EnvValueDraft::ExistingSecret(None) => (None, true),
                        EnvValueDraft::NewSecret(secret) => (
                            if secret.expose().is_empty() {
                                None
                            } else {
                                Some("[SECRET]")
                            },
                            true,
                        ),
                    };
                    InspectEnvEntry {
                        key: entry.key.as_str(),
                        enabled: entry.enabled,
                        display_value,
                        is_secret,
                    }
                })
                .collect();
            (source_layer.clone(), mapped)
        });

        resolve_inspected_variables(refs, core_layers)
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
            AuthConfig::ApiKey {
                key,
                prefix,
                location,
                ..
            } => {
                *key = expand_for_curl_collecting(key, "API Key name", &curl_env, &mut warnings);
                if *location == hopper_core::ApiKeyLocation::Header
                    && let Some(p) = prefix
                {
                    *p = expand_for_curl_collecting(p, "API Key prefix", &curl_env, &mut warnings);
                }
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

fn hash_auth_value_draft<H: Hasher>(val: &AuthValueDraft, h: &mut H) {
    match val {
        AuthValueDraft::Plain(s) => {
            0u8.hash(h);
            s.hash(h);
        }
        AuthValueDraft::ExistingSecret(opt) => {
            1u8.hash(h);
            opt.is_some().hash(h);
        }
        AuthValueDraft::NewSecret(secret) => {
            2u8.hash(h);
            (!secret.expose().is_empty()).hash(h);
        }
    }
}

fn hash_auth_draft<H: Hasher>(auth: &AuthDraft, h: &mut H) {
    match auth {
        AuthDraft::Inherit => 0u8.hash(h),
        AuthDraft::None => 1u8.hash(h),
        AuthDraft::Bearer { token } => {
            2u8.hash(h);
            hash_auth_value_draft(token, h);
        }
        AuthDraft::Basic { username, password } => {
            3u8.hash(h);
            username.hash(h);
            hash_auth_value_draft(password, h);
        }
        AuthDraft::ApiKey {
            key,
            value,
            location,
            prefix,
        } => {
            4u8.hash(h);
            key.hash(h);
            hash_auth_value_draft(value, h);
            std::mem::discriminant(location).hash(h);
            prefix.hash(h);
        }
        AuthDraft::OAuth2ClientCredentials {
            token_url,
            client_id,
            client_secret,
            scope,
            client_auth,
        } => {
            5u8.hash(h);
            token_url.hash(h);
            client_id.hash(h);
            hash_auth_value_draft(client_secret, h);
            scope.hash(h);
            std::mem::discriminant(client_auth).hash(h);
        }
        AuthDraft::JwtHmac {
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
        } => {
            6u8.hash(h);
            algorithm.hash(h);
            hash_auth_value_draft(secret, h);
            secret_encoding.hash(h);
            issuer.hash(h);
            subject.hash(h);
            audience.hash(h);
            audience_as_array.hash(h);
            ttl_seconds.hash(h);
            include_nbf.hash(h);
            include_jti.hash(h);
            fresh_token_per_request.hash(h);
            custom_claims.hash(h);
        }
    }
}

fn hash_auth_value<H: Hasher>(val: &AuthValue, h: &mut H) {
    match val {
        AuthValue::Plain(s) => {
            0u8.hash(h);
            s.hash(h);
        }
        AuthValue::Secret(opt) => {
            1u8.hash(h);
            opt.is_some().hash(h);
        }
    }
}

fn hash_auth_config<H: Hasher>(auth: &AuthConfig, h: &mut H) {
    match auth {
        AuthConfig::Inherit => 0u8.hash(h),
        AuthConfig::None => 1u8.hash(h),
        AuthConfig::Bearer { token } => {
            2u8.hash(h);
            hash_auth_value(token, h);
        }
        AuthConfig::Basic { username, password } => {
            3u8.hash(h);
            username.hash(h);
            hash_auth_value(password, h);
        }
        AuthConfig::ApiKey {
            key,
            value,
            location,
            prefix,
        } => {
            4u8.hash(h);
            key.hash(h);
            hash_auth_value(value, h);
            std::mem::discriminant(location).hash(h);
            prefix.hash(h);
        }
        AuthConfig::OAuth2ClientCredentials(cfg) => {
            5u8.hash(h);
            cfg.token_url.hash(h);
            cfg.client_id.hash(h);
            hash_auth_value(&cfg.client_secret, h);
            cfg.scope.hash(h);
            std::mem::discriminant(&cfg.client_auth).hash(h);
        }
        AuthConfig::JwtHmac(cfg) => {
            6u8.hash(h);
            cfg.algorithm.hash(h);
            hash_auth_value(&cfg.secret, h);
            cfg.secret_encoding.hash(h);
            cfg.issuer.hash(h);
            cfg.subject.hash(h);
            cfg.audience.hash(h);
            cfg.audience_as_array.hash(h);
            cfg.ttl_seconds.hash(h);
            cfg.include_nbf.hash(h);
            cfg.include_jti.hash(h);
            cfg.fresh_token_per_request.hash(h);
            cfg.custom_claims.hash(h);
        }
    }
}

fn hash_env_entry_drafts<H: Hasher>(entries: &[EnvEntryDraft], h: &mut H) {
    entries.len().hash(h);
    for entry in entries {
        entry.enabled.hash(h);
        entry.key.hash(h);
        match &entry.value {
            EnvValueDraft::Plain(s) => {
                0u8.hash(h);
                s.hash(h);
            }
            EnvValueDraft::ExistingSecret(opt) => {
                1u8.hash(h);
                opt.is_some().hash(h);
            }
            EnvValueDraft::NewSecret(secret) => {
                2u8.hash(h);
                (!secret.expose().is_empty()).hash(h);
            }
        }
    }
}

fn hash_env_entries<H: Hasher>(entries: &[EnvironmentEntry], h: &mut H) {
    entries.len().hash(h);
    for entry in entries {
        entry.is_enabled().hash(h);
        entry.key().hash(h);
        match entry.value() {
            EnvironmentValue::Plain { value } => {
                0u8.hash(h);
                value.hash(h);
            }
            EnvironmentValue::Secret { value } => {
                1u8.hash(h);
                value.is_some().hash(h);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use hopper_core::HttpMethod;
    use tempfile::tempdir;

    use super::super::SelectedItem;
    use super::*;

    #[tokio::test]
    async fn request_inspection_fingerprint_is_stable_and_invalidates_on_draft_edits() {
        // Arrange
        let dir = tempdir().expect("tempdir");
        let mut controller = WorkspaceController::new();
        controller
            .open_workspace(dir.path().to_path_buf())
            .await
            .expect("open workspace");
        let col_id = controller.create_collection("API").await.expect("col");
        let req_id = controller
            .create_request(col_id, None, "Ping", HttpMethod::Get, "{{base}}/ping")
            .await
            .expect("req");
        controller.select_item(SelectedItem::Request {
            collection_id: col_id,
            request_id: req_id,
        });

        // Act
        let fp_initial = controller
            .request_inspection_fingerprint(col_id, req_id)
            .expect("initial fp");
        let fp_repeat = controller
            .request_inspection_fingerprint(col_id, req_id)
            .expect("repeat fp");

        controller.request_draft_mut(req_id).expect("req draft").url =
            "{{base}}/v2/ping".to_owned();
        let fp_after_url = controller
            .request_inspection_fingerprint(col_id, req_id)
            .expect("url fp");

        controller.select_item(SelectedItem::Collection(col_id));
        controller
            .collection_draft_mut(col_id)
            .expect("col draft")
            .base_environment
            .push(EnvEntryDraft::new_plain("base", "https://api.example.com"));
        let fp_after_env = controller
            .request_inspection_fingerprint(col_id, req_id)
            .expect("env fp");

        // Assert
        assert_eq!(fp_initial, fp_repeat);
        assert_ne!(fp_initial, fp_after_url);
        assert_ne!(fp_after_url, fp_after_env);
    }
}
