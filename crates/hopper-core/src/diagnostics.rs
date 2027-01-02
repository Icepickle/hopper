//! Secret-redacted URL previews, HTTP attempt summaries, variable source inspection,
//! and Markdown/JSON trace formatting shared across desktop UI and CLI runners.

use std::collections::{BTreeMap, HashSet, VecDeque};
use std::fmt::Write as _;
use std::time::Duration;

use serde::Serialize;

use crate::env::{EnvironmentSelection, EnvironmentValue, ResolvedEnvironment};
use crate::execution::{
    HttpError, HttpExecutionOptions, HttpResponse, PreparedHttpRequest, ResponseTimings,
    ValidationIssue,
};
use crate::model::{
    ApiKeyLocation, ApiRequest, AuthConfig, AuthValue, Collection, HttpMethod, KeyValueEntry,
    MultipartFieldValue, OptionValue, ProxyConfig, RequestBody, RequestId, RequestOptionsOverrides,
};
use crate::response_preview::decode_utf8_prefix;
use crate::template::expand_template;
use crate::testing::{
    AssertionRule, StringMatcher, TestExpr, ValueMatcher, is_sensitive_response_header,
};

/// Maximum UTF-8 response body bytes embedded in an exported trace report.
pub const MAX_TRACE_BODY_BYTES: usize = 64 * 1024;

/// Supported export formats for copying or saving a complete HTTP request/response trace.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TraceExportFormat {
    Markdown,
    Json,
}

/// Secret-redacted summary of an executed HTTP request attempt for debug/trace panels and CLI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestAttemptSummary {
    pub method: HttpMethod,
    pub sanitized_url: String,
    pub headers: Vec<(String, String)>,
    pub options: HttpExecutionOptions,
}

impl RequestAttemptSummary {
    /// Builds a secret-redacted attempt summary from a [`PreparedHttpRequest`], appending a
    /// redacted `Cookie: [REDACTED]` entry when an attached [`crate::CookieJar`] supplies cookies
    /// for the initial request URL.
    #[must_use]
    pub fn from_prepared(prepared: &PreparedHttpRequest) -> Self {
        let sanitized_url = prepared.redacted_url().to_owned();
        let mut headers: Vec<(String, String)> = prepared
            .headers()
            .iter()
            .map(|h| {
                let name = if h.is_name_sensitive() {
                    "[REDACTED]".to_owned()
                } else {
                    h.name().to_owned()
                };
                let value = if h.is_sensitive() {
                    "[REDACTED]".to_owned()
                } else {
                    h.value().to_owned()
                };
                (name, value)
            })
            .collect();
        if let Some((col_id, jar)) = prepared.cookie_jar()
            && !prepared.has_header("Cookie")
            && jar.has_cookies_for(col_id, prepared.url())
        {
            headers.push(("Cookie".to_owned(), "[REDACTED]".to_owned()));
        }
        Self {
            method: prepared.method().clone(),
            sanitized_url,
            headers,
            options: *prepared.options(),
        }
    }
}

/// Live secret-redacted URL expansion preview displayed under request URL editors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UrlPreview {
    Resolved {
        url: String,
        warning: Option<String>,
    },
    Unresolved {
        issues: Vec<ValidationIssue>,
    },
}

/// Cascading layer from which an inspected `{{var}}` receives its effective value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VariableSourceLayer {
    CollectionBase,
    NamedEnvironment(String),
    FolderOverride(String),
    Missing,
}

impl VariableSourceLayer {
    #[must_use]
    pub fn label(&self) -> String {
        match self {
            Self::CollectionBase => "Base Environment".to_owned(),
            Self::NamedEnvironment(name) => format!("Env: {name}"),
            Self::FolderOverride(name) => format!("Folder: {name}"),
            Self::Missing => "Unresolved".to_owned(),
        }
    }
}

/// Non-secret inspection entry for a `{{var}}` or `{{?var}}` token referenced by a request.
/// Secret values are always masked as `Some("[SECRET]")`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InspectedVariable {
    pub key: String,
    pub optional: bool,
    pub display_value: Option<String>,
    pub is_secret: bool,
    pub source: VariableSourceLayer,
}

/// Borrowed environment entry metadata passed to [`resolve_inspected_variables`] without
/// decrypting secrets or cloning collections.
#[derive(Debug, Clone, Copy)]
pub struct InspectEnvEntry<'a> {
    pub key: &'a str,
    pub enabled: bool,
    pub display_value: Option<&'a str>,
    pub is_secret: bool,
}

/// Last execution outcome recorded for a request (UI response pane, CLI output, trace export).
#[derive(Debug, Clone)]
pub enum ExecutionOutcome {
    Success {
        response: Box<HttpResponse>,
        attempt: Box<RequestAttemptSummary>,
    },
    ValidationFailed(Vec<ValidationIssue>),
    HttpFailed {
        error: HttpError,
        attempt: Box<RequestAttemptSummary>,
    },
    Error(String),
}

/// Scans `input` for `{{var}}` and `{{?var}}` references, appending `(key, optional)` pairs
/// in encounter order while deduplicating by `key` (required takes precedence over optional).
pub fn collect_template_references(input: &str, out: &mut Vec<(String, bool)>) {
    let bytes = input.as_bytes();
    let mut i = 0;
    while i + 1 < bytes.len() {
        if bytes[i] == b'{' && bytes[i + 1] == b'{' {
            let start = i + 2;
            if let Some(rel_end) = input[start..].find("}}") {
                let raw = input[start..start + rel_end].trim();
                let (optional, name) = match raw.strip_prefix('?') {
                    Some(rest) => (true, rest.trim()),
                    None => (false, raw),
                };
                if !name.is_empty() && !name.contains('{') && !name.contains('}') {
                    if let Some(existing) = out.iter_mut().find(|(k, _)| k == name) {
                        // If referenced both as required and optional, mark required.
                        existing.1 &= optional;
                    } else {
                        out.push((name.to_owned(), optional));
                    }
                }
                i = start + rel_end + 2;
                continue;
            }
            break;
        }
        i += 1;
    }
}

/// Collects template references inside plain fields of an [`AuthConfig`].
pub fn collect_auth_template_references(auth: &AuthConfig, out: &mut Vec<(String, bool)>) {
    match auth {
        AuthConfig::Inherit | AuthConfig::None => {}
        AuthConfig::Bearer { token } => {
            if let AuthValue::Plain(s) = token {
                collect_template_references(s, out);
            }
        }
        AuthConfig::Basic { username, password } => {
            collect_template_references(username, out);
            if let AuthValue::Plain(s) = password {
                collect_template_references(s, out);
            }
        }
        AuthConfig::ApiKey {
            key,
            value,
            location,
            prefix,
        } => {
            collect_template_references(key, out);
            if *location == ApiKeyLocation::Header
                && let Some(p) = prefix
            {
                collect_template_references(p, out);
            }
            if let AuthValue::Plain(s) = value {
                collect_template_references(s, out);
            }
        }
        AuthConfig::OAuth2ClientCredentials(cfg) => {
            collect_template_references(&cfg.token_url, out);
            collect_template_references(&cfg.client_id, out);
            if let Some(scope) = &cfg.scope {
                collect_template_references(scope, out);
            }
            if let AuthValue::Plain(s) = &cfg.client_secret {
                collect_template_references(s, out);
            }
        }
        AuthConfig::JwtHmac(cfg) => {
            if let AuthValue::Plain(s) = &cfg.secret {
                collect_template_references(s, out);
            }
            if let Some(iss) = &cfg.issuer {
                collect_template_references(iss, out);
            }
            if let Some(sub) = &cfg.subject {
                collect_template_references(sub, out);
            }
            if let Some(aud) = &cfg.audience {
                collect_template_references(aud, out);
            }
            for claim in cfg.custom_claims.iter().filter(|c| c.enabled) {
                collect_template_references(&claim.name, out);
                collect_template_references(&claim.value, out);
            }
        }
    }
}

/// Collects template references across a persisted [`ApiRequest`] and optional effective [`AuthConfig`].
pub fn collect_request_template_references(
    request: &ApiRequest,
    effective_auth: Option<&AuthConfig>,
    out: &mut Vec<(String, bool)>,
) {
    collect_template_references(request.url(), out);
    for p in request.query_params().iter().filter(|p| p.enabled) {
        collect_template_references(&p.name, out);
        collect_template_references(&p.value, out);
    }
    for h in request.headers().iter().filter(|h| h.enabled) {
        collect_template_references(&h.name, out);
        collect_template_references(&h.value, out);
    }
    match request.body() {
        RequestBody::None => {}
        RequestBody::Text { content, .. } => {
            collect_template_references(content, out);
        }
        RequestBody::FormUrlEncoded { fields } => {
            for f in fields.iter().filter(|f| f.enabled) {
                collect_template_references(&f.name, out);
                collect_template_references(&f.value, out);
            }
        }
        RequestBody::MultipartForm { fields } => {
            for f in fields.iter().filter(|f| f.enabled) {
                collect_template_references(&f.name, out);
                match &f.value {
                    MultipartFieldValue::Text { value } => {
                        collect_template_references(value, out);
                    }
                    MultipartFieldValue::File { path, .. } => {
                        collect_template_references(path, out);
                    }
                }
            }
        }
    }
    if let Some(auth) = effective_auth {
        collect_auth_template_references(auth, out);
    }
}

/// Expands `initial_keys` transitively through plain-variable values returned by `lookup_plain`
/// (ignoring cycles cleanly via a visited set), returning all directly and transitively
/// referenced environment variable keys.
#[must_use]
pub fn expand_referenced_plain_keys<'a, F>(
    initial_keys: &HashSet<String>,
    mut lookup_plain: F,
) -> HashSet<String>
where
    F: FnMut(&str) -> Option<&'a str>,
{
    let mut needed = HashSet::new();
    let mut queue = VecDeque::new();
    for key in initial_keys {
        if needed.insert(key.clone()) {
            queue.push_back(key.clone());
        }
    }
    while let Some(key) = queue.pop_front() {
        if let Some(raw) = lookup_plain(&key) {
            let mut nested = Vec::new();
            collect_template_references(raw, &mut nested);
            for (nested_key, _) in nested {
                if needed.insert(nested_key.clone()) {
                    queue.push_back(nested_key);
                }
            }
        }
    }
    needed
}

/// Collects template references across a [`ProxyConfig::Manual`]'s plain fields.
pub fn collect_proxy_template_references(proxy: &ProxyConfig, out: &mut Vec<(String, bool)>) {
    if let ProxyConfig::Manual {
        url,
        username,
        password,
        no_proxy,
    } = proxy
    {
        collect_template_references(url, out);
        collect_template_references(username, out);
        collect_template_references(no_proxy, out);
        if let Some(AuthValue::Plain(raw)) = password {
            collect_template_references(raw, out);
        }
    }
}

/// Collects template references from a [`RequestOptionsOverrides`] layer.
pub fn collect_options_template_references(
    opts: &RequestOptionsOverrides,
    out: &mut Vec<(String, bool)>,
) {
    if let Some(OptionValue::Template(raw)) = &opts.timeout_ms {
        collect_template_references(raw, out);
    }
    if let Some(OptionValue::Template(raw)) = &opts.follow_redirects {
        collect_template_references(raw, out);
    }
    if let Some(OptionValue::Template(raw)) = &opts.verify_tls {
        collect_template_references(raw, out);
    }
    if let Some(OptionValue::Template(raw)) = &opts.max_redirects {
        collect_template_references(raw, out);
    }
}

/// Collects template references inside string expressions of an [`AssertionRule`].
pub fn collect_assertion_rule_template_references(
    rule: &AssertionRule,
    out: &mut Vec<(String, bool)>,
) {
    let collect_expr = |expr: &TestExpr, out: &mut Vec<(String, bool)>| {
        if let TestExpr::String(s) = expr {
            collect_template_references(s, out);
        }
    };
    match rule {
        AssertionRule::ContentType { matcher } => match matcher {
            StringMatcher::Equals(e)
            | StringMatcher::Contains(e)
            | StringMatcher::StartsWith(e)
            | StringMatcher::EndsWith(e) => collect_expr(e, out),
            StringMatcher::Matches(_) => {}
        },
        AssertionRule::Header { matcher, .. }
        | AssertionRule::JsonPath { matcher, .. }
        | AssertionRule::XmlPath { matcher, .. } => match matcher {
            ValueMatcher::Equals(e)
            | ValueMatcher::NotEquals(e)
            | ValueMatcher::Contains(e)
            | ValueMatcher::StartsWith(e)
            | ValueMatcher::EndsWith(e)
            | ValueMatcher::GreaterThan(e)
            | ValueMatcher::GreaterOrEqual(e)
            | ValueMatcher::LessThan(e)
            | ValueMatcher::LessOrEqual(e) => collect_expr(e, out),
            ValueMatcher::Exists
            | ValueMatcher::NotExists
            | ValueMatcher::IsNull
            | ValueMatcher::NotNull
            | ValueMatcher::Matches(_) => {}
        },
        AssertionRule::StatusCode { .. }
        | AssertionRule::BodySize { .. }
        | AssertionRule::DurationMs { .. } => {}
    }
}

/// Collects all environment template references evaluated when executing `request`:
/// request fields, effective auth, effective merged execution options, collection proxy,
/// and the explicit `assertions` slice to be evaluated against the response.
///
/// Callers running standalone / inline request assertions pass `&request.tests().inline_assertions`;
/// multi-step `use <request>` steps pass `&[]` (supplying their own step-level `expect` keys).
pub fn collect_request_execution_template_references(
    request: &ApiRequest,
    effective_auth: Option<&AuthConfig>,
    options_chain: &[&RequestOptionsOverrides],
    proxy: Option<&ProxyConfig>,
    assertions: &[AssertionRule],
    out: &mut Vec<(String, bool)>,
) {
    collect_request_template_references(request, effective_auth, out);

    // Merge cascading options via `merge_from` so overridden parent templates are not treated as
    // referenced and all `RequestOptionsOverrides` fields (including `follow_redirects`) stay in sync.
    let mut merged_opts = RequestOptionsOverrides::default();
    for layer in options_chain {
        merged_opts.merge_from(layer);
    }
    collect_options_template_references(&merged_opts, out);

    if let Some(proxy) = proxy {
        collect_proxy_template_references(proxy, out);
    }
    for rule in assertions {
        collect_assertion_rule_template_references(rule, out);
    }
}

/// Resolves inspected variables (including nested template references inside resolved plain
/// values up to 32 tokens) across ordered cascading layers without decrypting secrets.
#[must_use]
pub fn resolve_inspected_variables<'a>(
    mut refs: Vec<(String, bool)>,
    layers: impl IntoIterator<Item = (VariableSourceLayer, Vec<InspectEnvEntry<'a>>)>,
) -> Vec<InspectedVariable> {
    let mut effective: BTreeMap<String, (Option<String>, bool, VariableSourceLayer)> =
        BTreeMap::new();
    for (source_layer, entries) in layers {
        for entry in entries {
            let key = entry.key.trim();
            if !entry.enabled || key.is_empty() {
                continue;
            }
            let display_value = entry.display_value.map(str::to_owned);
            effective.insert(
                key.to_owned(),
                (display_value, entry.is_secret, source_layer.clone()),
            );
        }
    }

    // Expand nested template references inside resolved plain variables (BFS up to 32 vars).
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

/// Inspects every `{{var}}` and `{{?var}}` token referenced by `request_id` inside `collection`
/// using `selection`, reporting secret-masked values alongside the cascading source layer.
#[must_use]
pub fn inspect_request_variables(
    collection: &Collection,
    selection: EnvironmentSelection,
    request_id: RequestId,
) -> Vec<InspectedVariable> {
    let Some(request) = collection.find_request(request_id) else {
        return Vec::new();
    };
    let Some(ancestor_folders) = collection.folder_path_for_request(request_id) else {
        return Vec::new();
    };

    let effective_auth = collection.resolve_auth_for_request(request_id);
    let mut refs = Vec::new();
    collect_request_template_references(request, effective_auth.as_ref(), &mut refs);

    let mut layers: Vec<(VariableSourceLayer, Vec<InspectEnvEntry<'_>>)> = Vec::new();
    layers.push((
        VariableSourceLayer::CollectionBase,
        map_inspect_entries(collection.base_environment()),
    ));
    if let Some(env_id) = selection.resolve_id(collection)
        && let Some(env) = collection.find_environment(env_id)
    {
        layers.push((
            VariableSourceLayer::NamedEnvironment(env.name().to_owned()),
            map_inspect_entries(env.entries()),
        ));
    }
    for folder in ancestor_folders {
        layers.push((
            VariableSourceLayer::FolderOverride(folder.name().to_owned()),
            map_inspect_entries(folder.environment_overrides()),
        ));
    }

    resolve_inspected_variables(refs, layers)
}

fn map_inspect_entries(entries: &[crate::env::EnvironmentEntry]) -> Vec<InspectEnvEntry<'_>> {
    entries
        .iter()
        .map(|entry| {
            let (display_value, is_secret) = match entry.value() {
                EnvironmentValue::Plain { value } => {
                    (value.as_deref().filter(|s| !s.is_empty()), false)
                }
                EnvironmentValue::Secret { value: Some(_) } => (Some("[SECRET]"), true),
                EnvironmentValue::Secret { value: None } => (None, true),
            };
            InspectEnvEntry {
                key: entry.key(),
                enabled: entry.is_enabled(),
                display_value,
                is_secret,
            }
        })
        .collect()
}

/// Expands `raw_url` and enabled `query_params` against a secret-masked `preview_env` to produce
/// a live URL preview (including scheme warnings).
#[must_use]
pub fn build_url_preview(
    raw_url: &str,
    query_params: &[KeyValueEntry],
    preview_env: &ResolvedEnvironment,
) -> Option<UrlPreview> {
    if raw_url.trim().is_empty() {
        return None;
    }

    let mut issues = Vec::new();
    let expanded_url = expand_template(raw_url, "url", preview_env, &mut issues);

    let mut expanded_query: Vec<(String, String)> = Vec::new();
    for param in query_params {
        if !param.enabled {
            continue;
        }
        let name = expand_template(&param.name, "query_param.name", preview_env, &mut issues);
        let value = expand_template(&param.value, "query_param.value", preview_env, &mut issues);
        if !name.value.trim().is_empty() || !value.value.is_empty() {
            expanded_query.push((name.value.clone(), value.value.clone()));
        }
    }

    if !issues.is_empty() {
        return Some(UrlPreview::Unresolved { issues });
    }

    let warning = detect_url_preview_warning(&expanded_url.value);
    let final_preview = if expanded_query.is_empty() {
        expanded_url.value.clone()
    } else if let Ok(mut parsed) = url::Url::parse(&expanded_url.value) {
        {
            let mut pairs = parsed.query_pairs_mut();
            for (k, v) in &expanded_query {
                pairs.append_pair(k, v);
            }
        }
        parsed.to_string()
    } else {
        let sep = if expanded_url.value.contains('?') {
            "&"
        } else {
            "?"
        };
        let suffix = expanded_query
            .iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect::<Vec<_>>()
            .join("&");
        format!("{}{sep}{suffix}", expanded_url.value)
    };

    Some(UrlPreview::Resolved {
        url: final_preview,
        warning,
    })
}

fn detect_url_preview_warning(expanded_url: &str) -> Option<String> {
    let lower = expanded_url.trim().to_ascii_lowercase();
    if lower.starts_with("http://http://")
        || lower.starts_with("http://https://")
        || lower.starts_with("https://http://")
        || lower.starts_with("https://https://")
    {
        return Some(
            "URL contains a duplicate scheme (check if your base_url variable already starts with http:// or https://)".to_owned(),
        );
    }
    if !lower.starts_with("http://") && !lower.starts_with("https://") {
        return Some("URL is missing http:// or https:// scheme".to_owned());
    }
    None
}

/// Formats an [`ExecutionOutcome`] (`Success` or `HttpFailed`) as a complete, secret-redacted
/// trace report in Markdown or structured JSON using [`MAX_TRACE_BODY_BYTES`].
#[must_use]
pub fn format_outcome_trace(
    outcome: &ExecutionOutcome,
    format: TraceExportFormat,
) -> Option<String> {
    format_outcome_trace_with_limit(outcome, format, MAX_TRACE_BODY_BYTES)
}

/// Formats an [`ExecutionOutcome`] (`Success` or `HttpFailed`) as a complete, secret-redacted
/// trace report in Markdown or structured JSON, capping embedded response body bytes at
/// `max_body_bytes`.
#[must_use]
pub fn format_outcome_trace_with_limit(
    outcome: &ExecutionOutcome,
    format: TraceExportFormat,
    max_body_bytes: usize,
) -> Option<String> {
    let report = match outcome {
        ExecutionOutcome::Success { response, attempt } => {
            TraceReport::from_success(attempt, response, max_body_bytes)
        }
        ExecutionOutcome::HttpFailed { error, attempt } => {
            TraceReport::from_failure(attempt, error)
        }
        ExecutionOutcome::ValidationFailed(_) | ExecutionOutcome::Error(_) => return None,
    };

    match format {
        TraceExportFormat::Markdown => Some(report.to_markdown()),
        TraceExportFormat::Json => serde_json::to_string_pretty(&report).ok(),
    }
}

#[derive(Debug, Serialize)]
struct TraceReport {
    schema_version: u32,
    outcome: &'static str,
    request: TraceRequestSection,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    response: Option<TraceResponseSection>,
}

#[derive(Debug, Serialize)]
struct TraceRequestSection {
    method: String,
    url: String,
    headers: Vec<(String, String)>,
    options: TraceOptionsSection,
}

#[derive(Debug, Serialize)]
struct TraceOptionsSection {
    timeout_ms: u64,
    follow_redirects: bool,
    max_redirects: usize,
    verify_tls: bool,
}

#[derive(Debug, Serialize)]
struct TraceResponseSection {
    status: u16,
    protocol: Option<String>,
    remote_addr: Option<String>,
    tls: Option<TraceTlsSection>,
    timings_ms: TraceTimingsMs,
    redirect_chain: Vec<TraceRedirectHop>,
    headers: Vec<(String, String)>,
    body_bytes: usize,
    body_truncated: bool,
    body_text: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    body_note: Option<String>,
}

#[derive(Debug, Serialize)]
struct TraceTlsSection {
    protocol_version: String,
    cipher_suite: String,
    alpn_protocol: Option<String>,
}

#[derive(Debug, Serialize)]
struct TraceTimingsMs {
    dns: Option<f64>,
    tcp_connect: Option<f64>,
    tls_handshake: Option<f64>,
    ttfb: Option<f64>,
    download: Option<f64>,
    total: f64,
}

#[derive(Debug, Serialize)]
struct TraceRedirectHop {
    status: u16,
    from_url: String,
    to_url: String,
    total_ms: f64,
}

impl TraceReport {
    fn from_attempt(attempt: &RequestAttemptSummary) -> TraceRequestSection {
        TraceRequestSection {
            method: attempt.method.as_str().to_owned(),
            url: attempt.sanitized_url.clone(),
            headers: attempt.headers.clone(),
            options: TraceOptionsSection {
                timeout_ms: u64::try_from(attempt.options.timeout.as_millis()).unwrap_or(u64::MAX),
                follow_redirects: attempt.options.follow_redirects,
                max_redirects: attempt.options.max_redirects,
                verify_tls: attempt.options.verify_tls,
            },
        }
    }

    fn from_success(
        attempt: &RequestAttemptSummary,
        resp: &HttpResponse,
        max_body_bytes: usize,
    ) -> Self {
        let sanitized_headers: Vec<(String, String)> = resp
            .headers
            .iter()
            .map(|(k, v)| {
                if is_sensitive_response_header(k) {
                    (k.clone(), "[REDACTED]".to_owned())
                } else {
                    (k.clone(), v.clone())
                }
            })
            .collect();

        let (body_text, body_truncated, body_note) = extract_trace_body(resp, max_body_bytes);

        Self {
            schema_version: 1,
            outcome: "success",
            request: Self::from_attempt(attempt),
            error: None,
            response: Some(TraceResponseSection {
                status: resp.status,
                protocol: resp.protocol.clone(),
                remote_addr: resp.remote_addr.clone(),
                tls: resp.tls_info.as_ref().map(|t| TraceTlsSection {
                    protocol_version: t.protocol_version.clone(),
                    cipher_suite: t.cipher_suite.clone(),
                    alpn_protocol: t.alpn_protocol.clone(),
                }),
                timings_ms: TraceTimingsMs::from_timings(&resp.timings),
                redirect_chain: resp
                    .redirect_chain
                    .iter()
                    .map(|hop| TraceRedirectHop {
                        status: hop.status,
                        from_url: hop.from_url.clone(),
                        to_url: hop.to_url.clone(),
                        total_ms: round_ms(hop.timings.total),
                    })
                    .collect(),
                headers: sanitized_headers,
                body_bytes: resp.body.len(),
                body_truncated,
                body_text,
                body_note,
            }),
        }
    }

    fn from_failure(attempt: &RequestAttemptSummary, error: &HttpError) -> Self {
        Self {
            schema_version: 1,
            outcome: "http_error",
            request: Self::from_attempt(attempt),
            error: Some(error.to_string()),
            response: None,
        }
    }

    fn to_markdown(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(out, "# Hopper HTTP Trace\n");
        let _ = writeln!(out, "## Request");
        let _ = writeln!(out, "- **Method:** `{}`", self.request.method);
        let _ = writeln!(out, "- **URL:** `{}`", self.request.url);
        let _ = writeln!(
            out,
            "- **Options:** timeout=`{} ms`, verify_tls=`{}`, follow_redirects=`{}` (max `{}`)",
            self.request.options.timeout_ms,
            self.request.options.verify_tls,
            self.request.options.follow_redirects,
            self.request.options.max_redirects,
        );
        if !self.request.headers.is_empty() {
            let _ = writeln!(out, "\n### Request Headers");
            for (k, v) in &self.request.headers {
                let _ = writeln!(out, "- `{k}`: `{v}`");
            }
        }

        if let Some(err) = &self.error {
            let _ = writeln!(out, "\n## Error");
            let _ = writeln!(out, "{err}");
            return out;
        }

        if let Some(resp) = &self.response {
            let _ = writeln!(out, "\n## Response");
            let _ = writeln!(out, "- **Status:** `{}`", resp.status);
            if let Some(proto) = &resp.protocol {
                let _ = writeln!(out, "- **Protocol:** `{proto}`");
            }
            if let Some(addr) = &resp.remote_addr {
                let _ = writeln!(out, "- **Remote Address:** `{addr}`");
            }
            if let Some(tls) = &resp.tls {
                let alpn = tls.alpn_protocol.as_deref().unwrap_or("none");
                let _ = writeln!(
                    out,
                    "- **TLS:** `{}` / `{}` (ALPN: `{alpn}`)",
                    tls.protocol_version, tls.cipher_suite
                );
            }
            let _ = writeln!(out, "- **Body Size:** `{} B`", resp.body_bytes);

            let _ = writeln!(out, "\n### Timings");
            for (label, val) in [
                ("DNS Lookup", resp.timings_ms.dns),
                ("TCP Connect", resp.timings_ms.tcp_connect),
                ("TLS Handshake", resp.timings_ms.tls_handshake),
                ("TTFB", resp.timings_ms.ttfb),
                ("Body Download", resp.timings_ms.download),
            ] {
                if let Some(ms) = val {
                    let _ = writeln!(out, "- **{label}:** `{ms:.2} ms`");
                }
            }
            let _ = writeln!(out, "- **Total:** `{:.2} ms`", resp.timings_ms.total);

            if !resp.redirect_chain.is_empty() {
                let _ = writeln!(out, "\n### Redirect Chain");
                for (idx, hop) in resp.redirect_chain.iter().enumerate() {
                    let _ = writeln!(
                        out,
                        "{}. `{}` `{}` -> `{}` (`{:.2} ms`)",
                        idx + 1,
                        hop.status,
                        hop.from_url,
                        hop.to_url,
                        hop.total_ms
                    );
                }
            }

            if !resp.headers.is_empty() {
                let _ = writeln!(out, "\n### Response Headers");
                for (k, v) in &resp.headers {
                    let _ = writeln!(out, "- `{k}`: `{v}`");
                }
            }

            let _ = writeln!(out, "\n### Response Body");
            if let Some(note) = &resp.body_note {
                let _ = writeln!(out, "_{note}_");
            }
            if let Some(body) = &resp.body_text {
                let fence_lang = if serde_json::from_str::<serde_json::Value>(body).is_ok() {
                    "json"
                } else {
                    ""
                };
                let _ = writeln!(out, "```{fence_lang}\n{body}\n```");
            }
        }

        out
    }
}

impl TraceTimingsMs {
    fn from_timings(timings: &ResponseTimings) -> Self {
        Self {
            dns: timings.dns.map(round_ms),
            tcp_connect: timings.tcp_connect.map(round_ms),
            tls_handshake: timings.tls_handshake.map(round_ms),
            ttfb: timings.ttfb.map(round_ms),
            download: timings.download.map(round_ms),
            total: round_ms(timings.total),
        }
    }
}

fn round_ms(duration: Duration) -> f64 {
    (duration.as_secs_f64() * 100_000.0).round() / 100.0
}

fn extract_trace_body(
    resp: &HttpResponse,
    max_body_bytes: usize,
) -> (Option<String>, bool, Option<String>) {
    if resp.body.is_empty() {
        return (None, false, Some("Empty response body".to_owned()));
    }
    let encoding = resp
        .headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("content-encoding"))
        .map(|(_, v)| v.trim().to_ascii_lowercase());
    if resp.decoded_content_encoding.is_none()
        && let Some(enc) = encoding
        && !enc.is_empty()
        && enc != "identity"
    {
        return (
            None,
            false,
            Some(format!(
                "Compressed payload ({enc}, {} bytes) omitted from trace text",
                resp.body.len()
            )),
        );
    }

    let limit = max_body_bytes.max(1024);
    let truncated = resp.body.len() > limit;
    let slice = if truncated {
        &resp.body[..limit]
    } else {
        &resp.body
    };

    let valid_utf8 = decode_utf8_prefix(slice, truncated);

    match valid_utf8 {
        Some(text) => {
            let formatted = if !truncated {
                serde_json::from_str::<serde_json::Value>(text)
                    .ok()
                    .and_then(|v| serde_json::to_string_pretty(&v).ok())
                    .unwrap_or_else(|| text.to_owned())
            } else {
                text.to_owned()
            };
            let note = truncated.then(|| {
                format!(
                    "Body truncated to {} bytes (total: {} bytes)",
                    slice.len(),
                    resp.body.len()
                )
            });
            (Some(formatted), truncated, note)
        }
        None => (
            None,
            false,
            Some(format!(
                "Binary payload ({} bytes) omitted from trace text",
                resp.body.len()
            )),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn collect_template_references_deduplicates_with_required_precedence() {
        // Arrange
        let mut refs = Vec::new();

        // Act
        collect_template_references("https://{{?env}}.example.com/{{id}}/{{env}}", &mut refs);

        // Assert
        assert_eq!(
            refs,
            vec![("env".to_owned(), false), ("id".to_owned(), false)]
        );
    }
}
