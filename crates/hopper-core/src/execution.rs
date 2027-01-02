//! Pre-flight request validation, HTTP request preparation, and async [`HttpExecutor`] port.

#[cfg(any(test, feature = "test-utils"))]
use std::collections::VecDeque;
use std::fmt;
use std::future::Future;
#[cfg(any(test, feature = "test-utils"))]
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use thiserror::Error;
use url::Url;
use zeroize::{Zeroize, Zeroizing};

use crate::env::ResolvedEnvironment;
use crate::model::{
    ApiKeyLocation, ApiRequest, HttpMethod, MultipartField, MultipartFieldValue, OptionValue,
    RequestBody, RequestOptionsOverrides,
};
use crate::service::{ResolvedAuth, ResolvedAuthValue};
use crate::template::{ExpandedText, expand_template};

/// Resolved runtime HTTP execution options attached to a [`PreparedHttpRequest`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HttpExecutionOptions {
    pub timeout: Duration,
    pub follow_redirects: bool,
    pub max_redirects: usize,
    pub verify_tls: bool,
}

impl Default for HttpExecutionOptions {
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(30),
            follow_redirects: false,
            max_redirects: 3,
            verify_tls: true,
        }
    }
}

/// Structured validation problem collected during pre-flight request preparation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ValidationIssue {
    MissingVariable {
        field: String,
        key: String,
    },
    CyclicVariableReference {
        field: String,
        chain: Vec<String>,
    },
    MalformedTemplate {
        field: String,
        detail: String,
    },
    MissingSecretCredential {
        field: String,
    },
    InvalidMethod {
        method: String,
        reason: String,
    },
    InvalidUrl {
        url: String,
        reason: String,
    },
    InvalidHeader {
        name: String,
        reason: String,
    },
    InvalidBodyFormat {
        content_type: String,
        reason: String,
    },
    InvalidOption {
        option: String,
        value: String,
        reason: String,
    },
}

/// Resolved HTTP header ready for transmission, redacting sensitive values (and secret-tainted
/// header names) in `Debug` and zeroizing sensitive buffers on drop.
#[derive(Clone, PartialEq, Eq)]
pub struct PreparedHeader {
    name: String,
    value: String,
    sensitive: bool,
    name_sensitive: bool,
}

impl PreparedHeader {
    /// Creates a prepared header.
    #[must_use]
    pub fn new(name: impl Into<String>, value: impl Into<String>, sensitive: bool) -> Self {
        Self {
            name: name.into(),
            value: value.into(),
            sensitive,
            name_sensitive: false,
        }
    }

    pub(crate) fn new_with_flags(
        name: impl Into<String>,
        value: impl Into<String>,
        sensitive: bool,
        name_sensitive: bool,
    ) -> Self {
        Self {
            name: name.into(),
            value: value.into(),
            sensitive,
            name_sensitive,
        }
    }

    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    #[must_use]
    pub fn value(&self) -> &str {
        &self.value
    }

    #[must_use]
    pub const fn is_sensitive(&self) -> bool {
        self.sensitive
    }

    #[must_use]
    pub const fn is_name_sensitive(&self) -> bool {
        self.name_sensitive
    }
}

impl Drop for PreparedHeader {
    fn drop(&mut self) {
        if self.name_sensitive {
            self.name.zeroize();
        }
        if self.sensitive {
            self.value.zeroize();
        }
    }
}

impl fmt::Debug for PreparedHeader {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let display_name = if self.name_sensitive {
            "[REDACTED]"
        } else {
            self.name.as_str()
        };
        let display_value = if self.sensitive {
            "[REDACTED]"
        } else {
            self.value.as_str()
        };
        f.debug_struct("PreparedHeader")
            .field("name", &display_name)
            .field("value", &display_value)
            .field("sensitive", &self.sensitive)
            .finish()
    }
}

/// Resolved HTTP body payload, redacting sensitive content in `Debug`
/// and zeroizing sensitive bytes on drop.
#[derive(Clone, PartialEq, Eq)]
pub struct PreparedBody {
    content: Vec<u8>,
    content_type: Option<String>,
    sensitive: bool,
}

impl PreparedBody {
    pub(crate) fn new_internal(
        content: Vec<u8>,
        content_type: Option<String>,
        sensitive: bool,
    ) -> Self {
        Self {
            content,
            content_type,
            sensitive,
        }
    }

    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        &self.content
    }

    #[must_use]
    pub fn content_type(&self) -> Option<&str> {
        self.content_type.as_deref()
    }

    #[must_use]
    pub const fn is_sensitive(&self) -> bool {
        self.sensitive
    }
}

impl Drop for PreparedBody {
    fn drop(&mut self) {
        if self.sensitive {
            self.content.zeroize();
        }
    }
}

impl fmt::Debug for PreparedBody {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let preview = if self.sensitive {
            "[REDACTED]"
        } else {
            std::str::from_utf8(&self.content).unwrap_or("<binary>")
        };
        f.debug_struct("PreparedBody")
            .field("content_type", &self.content_type)
            .field("len", &self.content.len())
            .field("sensitive", &self.sensitive)
            .field("preview", &preview)
            .finish()
    }
}

/// Default maximum file size accepted for a single `multipart/form-data` file part (50 MiB).
pub const DEFAULT_MAX_MULTIPART_FILE_BYTES: u64 = 50 * 1024 * 1024;

/// Fully validated and template-expanded HTTP request ready for an [`HttpExecutor`].
#[derive(Clone)]
pub struct PreparedHttpRequest {
    method: HttpMethod,
    url: String,
    redacted_url: String,
    url_sensitive: bool,
    headers: Vec<PreparedHeader>,
    body: Option<PreparedBody>,
    options: HttpExecutionOptions,
    proxy: Option<crate::proxy::ResolvedProxy>,
    cookie_jar: Option<(crate::model::CollectionId, crate::cookies::CookieJar)>,
}

impl PartialEq for PreparedHttpRequest {
    fn eq(&self, other: &Self) -> bool {
        self.method == other.method
            && self.url == other.url
            && self.redacted_url == other.redacted_url
            && self.url_sensitive == other.url_sensitive
            && self.headers == other.headers
            && self.body == other.body
            && self.options == other.options
            && self.proxy == other.proxy
            && self.cookie_jar.as_ref().map(|(id, _)| *id)
                == other.cookie_jar.as_ref().map(|(id, _)| *id)
    }
}

impl Eq for PreparedHttpRequest {}

impl PreparedHttpRequest {
    pub(crate) fn new_internal(
        method: HttpMethod,
        url: String,
        redacted_url: String,
        url_sensitive: bool,
        headers: Vec<PreparedHeader>,
        body: Option<PreparedBody>,
        options: HttpExecutionOptions,
    ) -> Self {
        Self {
            method,
            url,
            redacted_url,
            url_sensitive,
            headers,
            body,
            options,
            proxy: None,
            cookie_jar: None,
        }
    }

    #[must_use]
    pub const fn method(&self) -> &HttpMethod {
        &self.method
    }

    #[must_use]
    pub fn url(&self) -> &str {
        &self.url
    }

    /// Returns a display- and log-safe URL with any secret segments (host, path, query, or
    /// userinfo) replaced by `[REDACTED]`.
    #[must_use]
    pub fn redacted_url(&self) -> &str {
        &self.redacted_url
    }

    /// Returns `true` when the URL or query string contains expanded secret material.
    #[must_use]
    pub const fn is_url_sensitive(&self) -> bool {
        self.url_sensitive
    }

    #[must_use]
    pub fn headers(&self) -> &[PreparedHeader] {
        &self.headers
    }

    #[must_use]
    pub const fn body(&self) -> Option<&PreparedBody> {
        self.body.as_ref()
    }

    #[must_use]
    pub const fn options(&self) -> &HttpExecutionOptions {
        &self.options
    }

    /// Returns any resolved outbound HTTP/SOCKS5 proxy configured for this request.
    #[must_use]
    pub const fn proxy(&self) -> Option<&crate::proxy::ResolvedProxy> {
        self.proxy.as_ref()
    }

    /// Attaches or clears an outbound HTTP/SOCKS5 proxy on this prepared request.
    pub fn set_proxy(&mut self, proxy: Option<crate::proxy::ResolvedProxy>) {
        self.proxy = proxy;
    }

    /// Returns any per-collection [`crate::CookieJar`] attached to this request for automatic
    /// cookie injection and `Set-Cookie` capture across hops (including redirects).
    #[must_use]
    pub fn cookie_jar(&self) -> Option<(crate::model::CollectionId, &crate::cookies::CookieJar)> {
        self.cookie_jar.as_ref().map(|(id, jar)| (*id, jar))
    }

    /// Attaches or clears an in-memory [`crate::CookieJar`] for this request execution.
    pub fn set_cookie_jar(
        &mut self,
        jar: Option<(crate::model::CollectionId, crate::cookies::CookieJar)>,
    ) {
        self.cookie_jar = jar;
    }

    /// Returns `true` if a header matching `name` (case-insensitive) is already present.
    #[must_use]
    pub fn has_header(&self, name: &str) -> bool {
        has_header_ignore_case(&self.headers, name)
    }

    /// Injects a sensitive `Authorization` header (e.g., from an OAuth2 access token) unless the
    /// request already carries an explicit `Authorization` header.
    pub fn set_authorization_if_absent(
        &mut self,
        scheme: &str,
        token: &crate::secrets::SecretText,
    ) {
        if self.has_header("Authorization") {
            return;
        }
        self.headers.push(PreparedHeader::new(
            "Authorization",
            format!("{scheme} {}", token.expose()),
            true,
        ));
    }

    /// Injects a sensitive `Cookie` header from an active [`crate::CookieJar`] unless the request
    /// already carries an explicit `Cookie` header.
    pub fn set_cookie_header_if_absent(&mut self, cookie_header: &crate::secrets::SecretText) {
        if self.has_header("Cookie") {
            return;
        }
        self.headers
            .push(PreparedHeader::new("Cookie", cookie_header.expose(), true));
    }
}

impl Drop for PreparedHttpRequest {
    fn drop(&mut self) {
        if self.url_sensitive {
            self.url.zeroize();
        }
    }
}

impl fmt::Debug for PreparedHttpRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PreparedHttpRequest")
            .field("method", &self.method)
            .field("url", &self.redacted_url)
            .field("headers", &self.headers)
            .field("body", &self.body)
            .field("options", &self.options)
            .finish()
    }
}

/// Per-phase lifecycle timing telemetry captured during HTTP execution.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ResponseTimings {
    pub dns: Option<Duration>,
    pub tcp_connect: Option<Duration>,
    pub tls_handshake: Option<Duration>,
    pub ttfb: Option<Duration>,
    pub download: Option<Duration>,
    pub total: Duration,
}

/// Negotiated TLS connection metadata for HTTPS requests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsInfo {
    pub protocol_version: String,
    pub cipher_suite: String,
    pub alpn_protocol: Option<String>,
}

/// Record of a single HTTP redirect hop followed during execution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RedirectHop {
    pub status: u16,
    pub from_url: String,
    pub to_url: String,
    pub timings: ResponseTimings,
}

/// Structured HTTP response returned by an [`HttpExecutor`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpResponse {
    pub status: u16,
    pub protocol: Option<String>,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub remote_addr: Option<String>,
    pub tls_info: Option<TlsInfo>,
    pub redirect_chain: Vec<RedirectHop>,
    pub timings: ResponseTimings,
    /// Original `Content-Encoding` chain when the transport automatically decompressed `body`.
    pub decoded_content_encoding: Option<String>,
    /// Wire-compressed byte length before automatic decompression, when decoded.
    pub wire_body_len: Option<usize>,
}

impl HttpResponse {
    /// Decodes the response body as UTF-8 text.
    pub fn text(&self) -> Result<&str, std::str::Utf8Error> {
        std::str::from_utf8(&self.body)
    }

    /// Returns the first header value matching `name` (case-insensitive).
    #[must_use]
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    /// Returns total elapsed execution duration.
    #[must_use]
    pub const fn elapsed(&self) -> Duration {
        self.timings.total
    }
}

/// Transport errors returned by [`HttpExecutor`] implementations.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum HttpError {
    #[error("HTTP transport error: {0}")]
    Transport(String),

    #[error("HTTP request timed out")]
    Timeout,

    #[error("exceeded maximum redirect limit of {max}")]
    TooManyRedirects { max: usize },

    #[error("invalid HTTP response: {0}")]
    InvalidResponse(String),
}

/// Async transport port for sending a validated [`PreparedHttpRequest`].
pub trait HttpExecutor: Send + Sync {
    fn execute(
        &self,
        request: &PreparedHttpRequest,
    ) -> impl Future<Output = Result<HttpResponse, HttpError>> + Send;
}

/// Validates and prepares an [`ApiRequest`] against `env` and `auth`, collecting all issues.
pub fn prepare_request(
    request: &ApiRequest,
    env: &ResolvedEnvironment,
    auth: &ResolvedAuth,
) -> Result<PreparedHttpRequest, Vec<ValidationIssue>> {
    prepare_request_with_options(request, env, auth, &[request.request_options()])
}

/// Validates an [`ApiRequest`] using cascading `options_chain` layers without reading local
/// multipart upload file bytes into RAM (checks existence, readability, and size limits only).
pub fn validate_request_with_options(
    request: &ApiRequest,
    env: &ResolvedEnvironment,
    auth: &ResolvedAuth,
    options_chain: &[&RequestOptionsOverrides],
) -> Vec<ValidationIssue> {
    match prepare_request_inner(
        request,
        env,
        auth,
        options_chain,
        false,
        DEFAULT_MAX_MULTIPART_FILE_BYTES,
    ) {
        Ok(_) => Vec::new(),
        Err(issues) => issues,
    }
}

/// Validates and prepares an [`ApiRequest`] using cascading `options_chain` layers
/// (from collection → folders → request), reading any enabled multipart upload files into memory
/// up to [`DEFAULT_MAX_MULTIPART_FILE_BYTES`].
pub fn prepare_request_with_options(
    request: &ApiRequest,
    env: &ResolvedEnvironment,
    auth: &ResolvedAuth,
    options_chain: &[&RequestOptionsOverrides],
) -> Result<PreparedHttpRequest, Vec<ValidationIssue>> {
    prepare_request_inner(
        request,
        env,
        auth,
        options_chain,
        true,
        DEFAULT_MAX_MULTIPART_FILE_BYTES,
    )
}

fn prepare_request_inner(
    request: &ApiRequest,
    env: &ResolvedEnvironment,
    auth: &ResolvedAuth,
    options_chain: &[&RequestOptionsOverrides],
    read_multipart_files: bool,
    max_multipart_file_bytes: u64,
) -> Result<PreparedHttpRequest, Vec<ValidationIssue>> {
    let mut issues = Vec::new();

    // 0. Resolve cascading & environment-templated execution options
    let options = resolve_execution_options(options_chain, env, &mut issues);

    // 1. Validate custom HTTP method
    validate_method(request.method(), &mut issues);

    // 2. Expand URL template
    let url_issues_before = issues.len();
    let expanded_url = expand_template(request.url(), "url", env, &mut issues);
    let url_had_template_issues = issues.len() > url_issues_before;
    let mut url_sensitive = expanded_url.contains_secret;

    // 3. Expand enabled query parameters
    let mut query_pairs: Vec<(String, String)> = Vec::new();
    let mut redacted_query_pairs: Vec<(String, String)> = Vec::new();
    for param in request.query_params() {
        if !param.enabled {
            continue;
        }
        let field_name = format!("query:{}", param.name);
        let key = expand_template(&param.name, &field_name, env, &mut issues);
        let value = expand_template(&param.value, &field_name, env, &mut issues);
        url_sensitive |= key.contains_secret || value.contains_secret;
        query_pairs.push((key.value.clone(), value.value.clone()));
        redacted_query_pairs.push((key.redacted_value.clone(), value.redacted_value.clone()));
    }

    // 4. Expand and validate enabled headers
    let mut headers: Vec<PreparedHeader> = Vec::new();
    let mut explicit_content_type: Option<String> = None;
    for header in request.headers() {
        if !header.enabled {
            continue;
        }
        let field_name = format!("header:{}", header.name);
        let header_issues_before = issues.len();
        let name = expand_template(&header.name, &field_name, env, &mut issues);
        let value = expand_template(&header.value, &field_name, env, &mut issues);
        let had_template_issues = issues.len() > header_issues_before;
        let sensitive = name.contains_secret || value.contains_secret;

        if !had_template_issues {
            validate_header(&name.value, &value.value, name.contains_secret, &mut issues);
            if name.value.eq_ignore_ascii_case("content-type") {
                explicit_content_type = Some(value.value.clone());
            }
        }
        headers.push(PreparedHeader::new_with_flags(
            name.value.clone(),
            value.value.clone(),
            sensitive,
            name.contains_secret,
        ));
    }

    // 5. Resolve and apply effective authentication (explicit headers take precedence)
    apply_auth(
        auth,
        env,
        options,
        &mut headers,
        &mut query_pairs,
        &mut redacted_query_pairs,
        &mut url_sensitive,
        &mut issues,
    );

    // 6. Validate final URL & append query params
    url_sensitive |= url_has_userinfo(&expanded_url.value);
    let final_url = if url_had_template_issues {
        expanded_url.value.clone()
    } else {
        validate_and_build_url(
            &expanded_url.value,
            url_sensitive,
            &query_pairs,
            &mut issues,
        )
    };
    if let Ok(parsed) = Url::parse(&final_url)
        && (!parsed.username().is_empty() || parsed.password().is_some())
    {
        url_sensitive = true;
    }
    let redacted_url = build_redacted_url(
        &final_url,
        &expanded_url.redacted_value,
        &redacted_query_pairs,
        url_sensitive,
    );

    // 7. Expand and validate request body (explicit Content-Type header wins over body default)
    let body = match request.body() {
        RequestBody::None => None,
        RequestBody::Text {
            content,
            content_type,
        } => {
            let body_issues_before = issues.len();
            let expanded = expand_template(content, "body", env, &mut issues);
            let body_had_template_issues = issues.len() > body_issues_before;

            let effective_ct = explicit_content_type
                .clone()
                .or_else(|| content_type.clone());

            if explicit_content_type.is_none()
                && let Some(ref ct) = *content_type
            {
                validate_header("Content-Type", ct, false, &mut issues);
                headers.push(PreparedHeader::new("Content-Type", ct.clone(), false));
            }

            if !body_had_template_issues && let Some(ref ct) = effective_ct {
                if is_json_content_type(ct) {
                    if let Err(err) = serde_json::from_str::<serde_json::Value>(&expanded.value) {
                        issues.push(ValidationIssue::InvalidBodyFormat {
                            content_type: ct.clone(),
                            reason: err.to_string(),
                        });
                    }
                } else if crate::xml::is_xml_content_type(ct)
                    && let Err(reason) = crate::xml::validate_xml(&expanded.value)
                {
                    let safe_reason = if expanded.contains_secret {
                        "XML body containing secret values is not well-formed".to_owned()
                    } else {
                        reason
                    };
                    issues.push(ValidationIssue::InvalidBodyFormat {
                        content_type: ct.clone(),
                        reason: safe_reason,
                    });
                }
            }

            Some(PreparedBody {
                content: expanded.value.as_bytes().to_vec(),
                content_type: effective_ct,
                sensitive: expanded.contains_secret,
            })
        }
        RequestBody::FormUrlEncoded { fields } => {
            let mut form = url::form_urlencoded::Serializer::new(String::new());
            let mut body_sensitive = false;
            for field in fields.iter().filter(|f| f.enabled) {
                let field_label = format!("form:{}", field.name);
                let k = expand_template(&field.name, &field_label, env, &mut issues);
                let v = expand_template(&field.value, &field_label, env, &mut issues);
                body_sensitive |= k.contains_secret || v.contains_secret;
                if !k.value.is_empty() || !v.value.is_empty() {
                    form.append_pair(&k.value, &v.value);
                }
            }
            let default_ct = "application/x-www-form-urlencoded".to_owned();
            let effective_ct = explicit_content_type
                .clone()
                .unwrap_or_else(|| default_ct.clone());
            if explicit_content_type.is_none() {
                headers.push(PreparedHeader::new("Content-Type", default_ct, false));
            }
            Some(PreparedBody {
                content: form.finish().into_bytes(),
                content_type: Some(effective_ct),
                sensitive: body_sensitive,
            })
        }
        RequestBody::MultipartForm { fields } => {
            let (content, boundary, body_sensitive) = build_multipart_body(
                fields,
                env,
                read_multipart_files,
                max_multipart_file_bytes,
                &mut issues,
            );
            let default_ct = format!("multipart/form-data; boundary={boundary}");
            let effective_ct = match explicit_content_type.clone() {
                Some(ct)
                    if ct.to_ascii_lowercase().starts_with("multipart/")
                        && !ct.to_ascii_lowercase().contains("boundary=") =>
                {
                    let with_boundary =
                        format!("{}; boundary={boundary}", ct.trim_end_matches(';'));
                    if let Some(hdr) = headers
                        .iter_mut()
                        .find(|h| h.name().eq_ignore_ascii_case("content-type"))
                    {
                        *hdr = PreparedHeader::new(
                            "Content-Type",
                            with_boundary.clone(),
                            hdr.is_sensitive(),
                        );
                    }
                    with_boundary
                }
                Some(ct) => ct,
                None => {
                    headers.push(PreparedHeader::new(
                        "Content-Type",
                        default_ct.clone(),
                        false,
                    ));
                    default_ct
                }
            };
            Some(PreparedBody {
                content,
                content_type: Some(effective_ct),
                sensitive: body_sensitive,
            })
        }
    };

    if !issues.is_empty() {
        return Err(issues);
    }

    Ok(PreparedHttpRequest {
        method: request.method().clone(),
        url: final_url,
        redacted_url,
        url_sensitive,
        headers,
        body,
        options,
        proxy: None,
        cookie_jar: None,
    })
}

/// Builds an RFC 7578 `multipart/form-data` payload with a unique boundary, expanding templates
/// and validating (or reading, when `read_files` is `true`) enabled file parts up to
/// `max_file_bytes`.
fn build_multipart_body(
    fields: &[MultipartField],
    env: &ResolvedEnvironment,
    read_files: bool,
    max_file_bytes: u64,
    issues: &mut Vec<ValidationIssue>,
) -> (Vec<u8>, String, bool) {
    use std::io::Read;

    let boundary = format!("----HopperBoundary{}", uuid::Uuid::new_v4().simple());
    let mut out = Vec::new();
    let mut sensitive = false;

    for (idx, field) in fields.iter().enumerate() {
        if !field.enabled {
            continue;
        }
        let field_label = format!("multipart:{}", field.name);
        let before = issues.len();
        let name = expand_template(&field.name, &field_label, env, issues);
        sensitive |= name.contains_secret;
        if issues.len() == before && name.value.trim().is_empty() {
            issues.push(ValidationIssue::InvalidBodyFormat {
                content_type: "multipart/form-data".to_owned(),
                reason: format!("multipart field #{} has an empty name", idx + 1),
            });
            continue;
        }
        let safe_name = escape_disposition_param(&name.value);

        match &field.value {
            MultipartFieldValue::Text { value } => {
                let expanded = expand_template(value, &field_label, env, issues);
                sensitive |= expanded.contains_secret;
                if read_files {
                    out.extend_from_slice(b"--");
                    out.extend_from_slice(boundary.as_bytes());
                    out.extend_from_slice(b"\r\nContent-Disposition: form-data; name=\"");
                    out.extend_from_slice(safe_name.as_bytes());
                    out.extend_from_slice(b"\"\r\n\r\n");
                    out.extend_from_slice(expanded.value.as_bytes());
                    out.extend_from_slice(b"\r\n");
                }
            }
            MultipartFieldValue::File { path, content_type } => {
                let path_before = issues.len();
                let expanded_path = expand_template(path, &field_label, env, issues);
                sensitive |= expanded_path.contains_secret;
                if issues.len() > path_before {
                    continue;
                }
                let trimmed = expanded_path.value.trim();
                let display_name = if name.contains_secret {
                    "[REDACTED]"
                } else {
                    name.value.as_str()
                };
                if let Some(explicit_ct) = content_type
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    && !is_valid_header_value(explicit_ct)
                {
                    issues.push(ValidationIssue::InvalidBodyFormat {
                        content_type: "multipart/form-data".to_owned(),
                        reason: format!(
                            "file field '{display_name}' has invalid Content-Type header value"
                        ),
                    });
                    continue;
                }
                if trimmed.is_empty() {
                    issues.push(ValidationIssue::InvalidBodyFormat {
                        content_type: "multipart/form-data".to_owned(),
                        reason: format!("file field '{display_name}' has an empty file path"),
                    });
                    continue;
                }
                let file_path = std::path::Path::new(trimmed);
                let display_path = if expanded_path.contains_secret {
                    "[REDACTED]".to_owned()
                } else {
                    trimmed.to_owned()
                };
                let mut file = match std::fs::File::open(file_path) {
                    Ok(f) => f,
                    Err(err) => {
                        issues.push(ValidationIssue::InvalidBodyFormat {
                            content_type: "multipart/form-data".to_owned(),
                            reason: format!(
                                "failed to read file '{display_path}' for field '{display_name}': {err}"
                            ),
                        });
                        continue;
                    }
                };
                let meta = match file.metadata() {
                    Ok(m) => m,
                    Err(err) => {
                        issues.push(ValidationIssue::InvalidBodyFormat {
                            content_type: "multipart/form-data".to_owned(),
                            reason: format!(
                                "failed to inspect file '{display_path}' for field '{display_name}': {err}"
                            ),
                        });
                        continue;
                    }
                };
                if !meta.is_file() {
                    issues.push(ValidationIssue::InvalidBodyFormat {
                        content_type: "multipart/form-data".to_owned(),
                        reason: format!(
                            "path '{display_path}' for field '{display_name}' is not a regular file"
                        ),
                    });
                    continue;
                }
                if meta.len() > max_file_bytes {
                    issues.push(ValidationIssue::InvalidBodyFormat {
                        content_type: "multipart/form-data".to_owned(),
                        reason: format!(
                            "file '{display_path}' for field '{display_name}' ({} bytes) exceeds maximum upload size of {max_file_bytes} bytes",
                            meta.len()
                        ),
                    });
                    continue;
                }
                if !read_files {
                    continue;
                }

                let mut file_bytes = Vec::new();
                if let Err(err) = file
                    .by_ref()
                    .take(max_file_bytes.saturating_add(1))
                    .read_to_end(&mut file_bytes)
                {
                    issues.push(ValidationIssue::InvalidBodyFormat {
                        content_type: "multipart/form-data".to_owned(),
                        reason: format!(
                            "failed to read file '{display_path}' for field '{display_name}': {err}"
                        ),
                    });
                    continue;
                }
                if (file_bytes.len() as u64) > max_file_bytes {
                    issues.push(ValidationIssue::InvalidBodyFormat {
                        content_type: "multipart/form-data".to_owned(),
                        reason: format!(
                            "file '{display_path}' for field '{display_name}' exceeded maximum upload size of {max_file_bytes} bytes while reading"
                        ),
                    });
                    continue;
                }

                let filename = file_path
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("upload.bin");
                let safe_filename = escape_disposition_param(filename);
                let mime = content_type
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| guess_mime_type(file_path));
                if !is_valid_header_value(mime) {
                    issues.push(ValidationIssue::InvalidBodyFormat {
                        content_type: "multipart/form-data".to_owned(),
                        reason: format!(
                            "file field '{display_name}' has invalid Content-Type header value"
                        ),
                    });
                    continue;
                }

                out.extend_from_slice(b"--");
                out.extend_from_slice(boundary.as_bytes());
                out.extend_from_slice(b"\r\nContent-Disposition: form-data; name=\"");
                out.extend_from_slice(safe_name.as_bytes());
                out.extend_from_slice(b"\"; filename=\"");
                out.extend_from_slice(safe_filename.as_bytes());
                out.extend_from_slice(b"\"\r\nContent-Type: ");
                out.extend_from_slice(mime.as_bytes());
                out.extend_from_slice(b"\r\n\r\n");
                out.extend_from_slice(&file_bytes);
                out.extend_from_slice(b"\r\n");
            }
        }
    }

    if read_files {
        out.extend_from_slice(b"--");
        out.extend_from_slice(boundary.as_bytes());
        out.extend_from_slice(b"--\r\n");
    }
    (out, boundary, sensitive)
}

fn escape_disposition_param(raw: &str) -> String {
    raw.replace(['\r', '\n'], " ")
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
}

fn guess_mime_type(path: &std::path::Path) -> &'static str {
    match path
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase)
        .as_deref()
    {
        Some("json") => "application/json",
        Some("xml") => "application/xml",
        Some("txt" | "log") => "text/plain",
        Some("csv") => "text/csv",
        Some("html" | "htm") => "text/html",
        Some("png") => "image/png",
        Some("jpg" | "jpeg") => "image/jpeg",
        Some("gif") => "image/gif",
        Some("webp") => "image/webp",
        Some("svg") => "image/svg+xml",
        Some("pdf") => "application/pdf",
        Some("zip") => "application/zip",
        _ => "application/octet-stream",
    }
}

/// Resolves cascading & environment-templated [`HttpExecutionOptions`] without preparing a full request.
pub fn resolve_execution_options_for_chain(
    chain: &[&RequestOptionsOverrides],
    env: &ResolvedEnvironment,
) -> Result<HttpExecutionOptions, Vec<ValidationIssue>> {
    let mut issues = Vec::new();
    let options = resolve_execution_options(chain, env, &mut issues);
    if !issues.is_empty() {
        return Err(issues);
    }
    Ok(options)
}

fn resolve_execution_options(
    chain: &[&RequestOptionsOverrides],
    env: &ResolvedEnvironment,
    issues: &mut Vec<ValidationIssue>,
) -> HttpExecutionOptions {
    let mut resolved = HttpExecutionOptions::default();

    for layer in chain {
        if let Some(opt) = &layer.timeout_ms
            && let Some(ms) = resolve_option_value(opt, "timeout_ms", env, issues, |raw| {
                let parsed = raw
                    .parse::<u64>()
                    .map_err(|_| "expected positive integer milliseconds".to_owned())?;
                if parsed == 0 {
                    return Err("timeout_ms must be greater than 0".to_owned());
                }
                Ok(parsed)
            })
        {
            if ms == 0 {
                issues.push(ValidationIssue::InvalidOption {
                    option: "timeout_ms".to_owned(),
                    value: "0".to_owned(),
                    reason: "timeout_ms must be greater than 0".to_owned(),
                });
            } else {
                resolved.timeout = Duration::from_millis(ms);
            }
        }

        if let Some(opt) = &layer.follow_redirects
            && let Some(val) =
                resolve_option_value(opt, "follow_redirects", env, issues, parse_bool)
        {
            resolved.follow_redirects = val;
        }

        if let Some(opt) = &layer.max_redirects
            && let Some(val) = resolve_option_value(opt, "max_redirects", env, issues, |raw| {
                raw.parse::<usize>()
                    .map_err(|_| "expected non-negative integer".to_owned())
            })
        {
            resolved.max_redirects = val;
        }

        if let Some(opt) = &layer.verify_tls
            && let Some(val) = resolve_option_value(opt, "verify_tls", env, issues, parse_bool)
        {
            resolved.verify_tls = val;
        }
    }

    resolved
}

fn parse_bool(raw: &str) -> Result<bool, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "true" => Ok(true),
        "false" => Ok(false),
        _ => Err("expected boolean 'true' or 'false'".to_owned()),
    }
}

fn resolve_option_value<T: Copy, F>(
    option: &OptionValue<T>,
    name: &str,
    env: &ResolvedEnvironment,
    issues: &mut Vec<ValidationIssue>,
    parse: F,
) -> Option<T>
where
    F: FnOnce(&str) -> Result<T, String>,
{
    match option {
        OptionValue::Literal(val) => Some(*val),
        OptionValue::Template(raw) => {
            let field = format!("options:{name}");
            let before = issues.len();
            let expanded = expand_template(raw, &field, env, issues);
            if issues.len() > before {
                return None;
            }
            let trimmed = expanded.value.trim();
            if trimmed.is_empty() {
                // Optional placeholder (e.g. `{{?verify_tls}}`) expanded to empty: fall back to parent/default.
                return None;
            }
            match parse(trimmed) {
                Ok(parsed) => Some(parsed),
                Err(reason) => {
                    let display = if expanded.contains_secret {
                        "[REDACTED]".to_owned()
                    } else {
                        trimmed.to_owned()
                    };
                    issues.push(ValidationIssue::InvalidOption {
                        option: name.to_owned(),
                        value: display,
                        reason,
                    });
                    None
                }
            }
        }
    }
}

fn has_header_ignore_case(headers: &[PreparedHeader], target: &str) -> bool {
    headers
        .iter()
        .any(|header| header.name().eq_ignore_ascii_case(target))
}

fn expand_auth_value(
    value: &ResolvedAuthValue,
    field: &str,
    env: &ResolvedEnvironment,
    issues: &mut Vec<ValidationIssue>,
) -> ExpandedText {
    match value {
        ResolvedAuthValue::Plain(raw) => expand_template(raw, field, env, issues),
        ResolvedAuthValue::Secret(Some(secret)) => ExpandedText {
            value: secret.expose().to_owned(),
            redacted_value: "[REDACTED]".to_owned(),
            contains_secret: true,
        },
        ResolvedAuthValue::Secret(None) => {
            issues.push(ValidationIssue::MissingSecretCredential {
                field: field.to_owned(),
            });
            ExpandedText {
                value: String::new(),
                redacted_value: "[REDACTED]".to_owned(),
                contains_secret: true,
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn apply_auth(
    auth: &ResolvedAuth,
    env: &ResolvedEnvironment,
    options: HttpExecutionOptions,
    headers: &mut Vec<PreparedHeader>,
    query_pairs: &mut Vec<(String, String)>,
    redacted_query_pairs: &mut Vec<(String, String)>,
    url_sensitive: &mut bool,
    issues: &mut Vec<ValidationIssue>,
) {
    match auth {
        ResolvedAuth::None => {}
        ResolvedAuth::Bearer { token } => {
            if has_header_ignore_case(headers, "Authorization") {
                return;
            }
            let expanded = expand_auth_value(token, "auth:bearer.token", env, issues);
            let header_val = format!("Bearer {}", expanded.value);
            validate_header("Authorization", &header_val, false, issues);
            headers.push(PreparedHeader::new("Authorization", header_val, true));
        }
        ResolvedAuth::Basic { username, password } => {
            if has_header_ignore_case(headers, "Authorization") {
                return;
            }
            let user = expand_template(username, "auth:basic.username", env, issues);
            let pass = expand_auth_value(password, "auth:basic.password", env, issues);
            let raw_creds = Zeroizing::new(format!("{}:{}", user.value, pass.value));
            let encoded = Zeroizing::new(BASE64.encode(raw_creds.as_bytes()));
            headers.push(PreparedHeader::new(
                "Authorization",
                format!("Basic {}", encoded.as_str()),
                true,
            ));
        }
        ResolvedAuth::ApiKey {
            key,
            value,
            location,
            prefix,
        } => apply_api_key_auth(
            key,
            value,
            *location,
            prefix.as_deref(),
            env,
            headers,
            query_pairs,
            redacted_query_pairs,
            url_sensitive,
            issues,
        ),
        ResolvedAuth::OAuth2ClientCredentials {
            token_url,
            client_id,
            client_secret,
            scope,
            client_auth,
        } => {
            if has_header_ignore_case(headers, "Authorization") {
                return;
            }
            // Validate all OAuth2 templates, URL syntax, and credential slots pre-flight;
            // the live Bearer token is acquired and injected via `set_authorization_if_absent`.
            let _ = crate::oauth2::expand_oauth2_fields(
                token_url,
                client_id,
                client_secret,
                scope.as_deref(),
                *client_auth,
                options,
                env,
                issues,
            );
        }
        ResolvedAuth::JwtHmac {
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
            if has_header_ignore_case(headers, "Authorization") {
                return;
            }
            // Validate all JWT templates, Base64 key encoding, TTL bounds, and JSON claims
            // pre-flight; the signed Bearer JWT is injected via `set_authorization_if_absent`.
            let _ = crate::jwt::expand_jwt_hmac_fields(
                crate::jwt::JwtExpandInput {
                    algorithm: *algorithm,
                    secret,
                    secret_encoding: *secret_encoding,
                    issuer: issuer.as_deref(),
                    subject: subject.as_deref(),
                    audience: audience.as_deref(),
                    audience_as_array: *audience_as_array,
                    ttl_seconds: *ttl_seconds,
                    include_nbf: *include_nbf,
                    include_jti: *include_jti,
                    fresh_token_per_request: *fresh_token_per_request,
                    custom_claims,
                },
                env,
                issues,
            );
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn apply_api_key_auth(
    key: &str,
    value: &ResolvedAuthValue,
    location: ApiKeyLocation,
    prefix: Option<&str>,
    env: &ResolvedEnvironment,
    headers: &mut Vec<PreparedHeader>,
    query_pairs: &mut Vec<(String, String)>,
    redacted_query_pairs: &mut Vec<(String, String)>,
    url_sensitive: &mut bool,
    issues: &mut Vec<ValidationIssue>,
) {
    let expanded_key = expand_template(key, "auth:api_key.key", env, issues);
    match location {
        ApiKeyLocation::Header => {
            if has_header_ignore_case(headers, &expanded_key.value) {
                return;
            }
            let expanded_val = expand_auth_value(value, "auth:api_key.value", env, issues);
            let header_val =
                if let Some(raw_prefix) = prefix.map(str::trim).filter(|p| !p.is_empty()) {
                    let expanded_prefix =
                        expand_template(raw_prefix, "auth:api_key.prefix", env, issues);
                    let trimmed_prefix = expanded_prefix.value.trim();
                    if trimmed_prefix.is_empty() {
                        expanded_val.value.clone()
                    } else {
                        format!("{trimmed_prefix} {}", expanded_val.value)
                    }
                } else {
                    expanded_val.value.clone()
                };
            validate_header(
                &expanded_key.value,
                &header_val,
                expanded_key.contains_secret,
                issues,
            );
            headers.push(PreparedHeader::new_with_flags(
                expanded_key.value.clone(),
                header_val,
                true,
                expanded_key.contains_secret,
            ));
        }
        ApiKeyLocation::Query => {
            let expanded_val = expand_auth_value(value, "auth:api_key.value", env, issues);
            *url_sensitive = true;
            query_pairs.push((expanded_key.value.clone(), expanded_val.value.clone()));
            redacted_query_pairs
                .push((expanded_key.redacted_value.clone(), "[REDACTED]".to_owned()));
        }
    }
}

/// Checks RFC 9110 `token` (`1*tchar`) syntax used for HTTP methods and header names.
fn is_http_token(value: &str) -> bool {
    !value.is_empty() && value.bytes().all(is_tchar)
}

const fn is_tchar(byte: u8) -> bool {
    matches!(
        byte,
        b'!' | b'#'
            | b'$'
            | b'%'
            | b'&'
            | b'\''
            | b'*'
            | b'+'
            | b'-'
            | b'.'
            | b'^'
            | b'_'
            | b'`'
            | b'|'
            | b'~'
            | b'0'..=b'9'
            | b'A'..=b'Z'
            | b'a'..=b'z'
    )
}

/// Checks RFC 9110 / `http::HeaderValue` byte rules (visible ASCII, HTAB, and obs-text).
fn is_valid_header_value(value: &str) -> bool {
    value
        .bytes()
        .all(|b| b == b'\t' || (0x20..=0x7E).contains(&b) || b >= 0x80)
}

fn validate_method(method: &HttpMethod, issues: &mut Vec<ValidationIssue>) {
    if let HttpMethod::Custom(raw) = method
        && !is_http_token(raw)
    {
        let reason = if raw.is_empty() {
            "custom HTTP method cannot be empty".to_owned()
        } else {
            "custom HTTP method must contain only RFC 9110 token characters".to_owned()
        };
        issues.push(ValidationIssue::InvalidMethod {
            method: raw.replace(['\r', '\n'], ""),
            reason,
        });
    }
}

fn validate_header(
    name: &str,
    value: &str,
    name_sensitive: bool,
    issues: &mut Vec<ValidationIssue>,
) {
    let clean_name = if name_sensitive {
        "[REDACTED]".to_owned()
    } else {
        name.replace(['\r', '\n'], "")
    };
    if name.trim().is_empty() {
        issues.push(ValidationIssue::InvalidHeader {
            name: clean_name,
            reason: "header name cannot be empty".to_owned(),
        });
        return;
    }
    if !is_http_token(name) {
        issues.push(ValidationIssue::InvalidHeader {
            name: clean_name.clone(),
            reason: "header name must contain only RFC 9110 token characters".to_owned(),
        });
    }
    if !is_valid_header_value(value) {
        issues.push(ValidationIssue::InvalidHeader {
            name: clean_name,
            reason: "header value contains invalid control characters".to_owned(),
        });
    }
}

fn validate_and_build_url(
    raw_url: &str,
    sensitive: bool,
    query_pairs: &[(String, String)],
    issues: &mut Vec<ValidationIssue>,
) -> String {
    let display_url = || {
        if sensitive {
            "[REDACTED]".to_owned()
        } else {
            raw_url.to_owned()
        }
    };

    let mut parsed = match Url::parse(raw_url) {
        Ok(url) => url,
        Err(err) => {
            issues.push(ValidationIssue::InvalidUrl {
                url: display_url(),
                reason: err.to_string(),
            });
            return raw_url.to_owned();
        }
    };

    if !matches!(parsed.scheme(), "http" | "https") {
        issues.push(ValidationIssue::InvalidUrl {
            url: display_url(),
            reason: format!(
                "unsupported URL scheme '{}' (expected 'http' or 'https')",
                parsed.scheme()
            ),
        });
        return raw_url.to_owned();
    }

    if !parsed.has_host() {
        issues.push(ValidationIssue::InvalidUrl {
            url: display_url(),
            reason: "URL must include a host".to_owned(),
        });
        return raw_url.to_owned();
    }

    if !query_pairs.is_empty() {
        let mut pairs = parsed.query_pairs_mut();
        for (k, v) in query_pairs {
            pairs.append_pair(k, v);
        }
    }

    parsed.into()
}

fn build_redacted_url(
    final_url: &str,
    redacted_base: &str,
    redacted_query_pairs: &[(String, String)],
    url_sensitive: bool,
) -> String {
    if !url_sensitive && !url_has_userinfo(final_url) {
        return final_url.to_owned();
    }

    let safe_base = redact_userinfo_in_url_str(redacted_base);
    if redacted_query_pairs.is_empty() {
        return safe_base;
    }

    let (before_frag, frag) = match safe_base.split_once('#') {
        Some((head, tail)) => (head, Some(tail)),
        None => (safe_base.as_str(), None),
    };

    let mut out = before_frag.to_owned();
    for (k, v) in redacted_query_pairs {
        if !out.contains('?') {
            out.push('?');
        } else if !out.ends_with('?') && !out.ends_with('&') {
            out.push('&');
        }
        out.push_str(&encode_query_preserving_redacted(k));
        out.push('=');
        out.push_str(&encode_query_preserving_redacted(v));
    }
    if let Some(tail) = frag {
        out.push('#');
        out.push_str(tail);
    }
    out
}

pub(crate) fn url_has_userinfo(raw: &str) -> bool {
    let Some((_, rest)) = raw.split_once("://") else {
        return false;
    };
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    rest[..authority_end].contains('@')
}

fn redact_userinfo_in_url_str(raw: &str) -> String {
    let Some((scheme, rest)) = raw.split_once("://") else {
        return raw.to_owned();
    };
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    let Some(at_idx) = authority.rfind('@') else {
        return raw.to_owned();
    };
    let host_and_tail = &rest[at_idx + 1..];
    format!("{scheme}://[REDACTED]@{host_and_tail}")
}

fn encode_query_preserving_redacted(input: &str) -> String {
    const MARKER: &str = "[REDACTED]";
    input
        .split(MARKER)
        .map(|segment| url::form_urlencoded::byte_serialize(segment.as_bytes()).collect::<String>())
        .collect::<Vec<String>>()
        .join(MARKER)
}

fn is_json_content_type(content_type: &str) -> bool {
    let media_type = content_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    media_type == "application/json" || media_type.ends_with("+json")
}

/// Thread-safe mock [`HttpExecutor`] recording sent requests for fast AAA tests.
///
/// Gated behind `#[cfg(any(test, feature = "test-utils"))]`.
#[cfg(any(test, feature = "test-utils"))]
#[derive(Debug, Default, Clone)]
pub struct MockHttpExecutor {
    responses: Arc<Mutex<VecDeque<Result<HttpResponse, HttpError>>>>,
    recorded: Arc<Mutex<Vec<PreparedHttpRequest>>>,
}

#[cfg(any(test, feature = "test-utils"))]
impl MockHttpExecutor {
    /// Creates an empty mock executor.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Enqueues a response (or error) to return on the next [`HttpExecutor::execute`] call.
    pub fn push_response(&self, response: Result<HttpResponse, HttpError>) {
        if let Ok(mut guard) = self.responses.lock() {
            guard.push_back(response);
        }
    }

    /// Returns a snapshot of all [`PreparedHttpRequest`]s sent to this mock.
    #[must_use]
    pub fn recorded_requests(&self) -> Vec<PreparedHttpRequest> {
        self.recorded
            .lock()
            .map(|guard| guard.clone())
            .unwrap_or_default()
    }
}

#[cfg(any(test, feature = "test-utils"))]
impl HttpExecutor for MockHttpExecutor {
    async fn execute(&self, request: &PreparedHttpRequest) -> Result<HttpResponse, HttpError> {
        if let Ok(mut recorded) = self.recorded.lock() {
            recorded.push(request.clone());
        }
        let next = self
            .responses
            .lock()
            .map_err(|err| HttpError::Transport(format!("mock lock poisoned: {err}")))?
            .pop_front();
        next.unwrap_or_else(|| {
            Err(HttpError::Transport(
                "no mock response configured".to_owned(),
            ))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::env::ResolvedValue;
    use crate::model::{HttpMethod, KeyValueEntry, MultipartField, MultipartFieldValue};
    use crate::secrets::SecretText;

    #[test]
    fn prepared_header_debug_and_invalid_header_redact_secret_header_names() {
        // Arrange
        let mut env = ResolvedEnvironment::default();
        env.insert(
            "bad_secret_hdr",
            ResolvedValue::Secret(Some(SecretText::new("X-Secret Bad\r\nName"))),
        );
        env.insert(
            "good_secret_hdr",
            ResolvedValue::Secret(Some(SecretText::new("X-Secret-Name"))),
        );

        let mut req = ApiRequest::new("Hdrs", HttpMethod::Get, "https://example.com").expect("req");
        req.add_header(KeyValueEntry::new("{{bad_secret_hdr}}", "val"));

        // Act
        let issues = validate_request_with_options(&req, &env, &ResolvedAuth::None, &[]);

        let mut valid_req =
            ApiRequest::new("Good", HttpMethod::Get, "https://example.com").expect("req");
        valid_req.add_header(KeyValueEntry::new("{{good_secret_hdr}}", "plain-val"));
        let prepared = prepare_request(&valid_req, &env, &ResolvedAuth::None).expect("prepared");
        let debug_str = format!("{prepared:?}");

        // Assert
        assert!(issues.iter().any(|i| matches!(
            i,
            ValidationIssue::InvalidHeader { name, .. } if name == "[REDACTED]"
        )));
        assert!(!format!("{issues:?}").contains("X-Secret Bad"));
        assert!(!debug_str.contains("X-Secret-Name"));
        assert!(debug_str.contains("[REDACTED]"));
    }

    #[test]
    fn literal_userinfo_url_is_marked_sensitive_and_redacted_when_invalid() {
        // Arrange
        let env = ResolvedEnvironment::default();
        let valid_req = ApiRequest::new(
            "AuthUrl",
            HttpMethod::Get,
            "https://alice:topsecret@example.com/items",
        )
        .expect("req");
        let invalid_req = ApiRequest::new(
            "BadScheme",
            HttpMethod::Get,
            "ftp://alice:topsecret@example.com/items",
        )
        .expect("req");

        // Act
        let prepared = prepare_request(&valid_req, &env, &ResolvedAuth::None).expect("prepared");
        let issues = validate_request_with_options(&invalid_req, &env, &ResolvedAuth::None, &[]);

        // Assert
        assert!(prepared.is_url_sensitive());
        assert!(!prepared.redacted_url().contains("topsecret"));
        assert!(!format!("{issues:?}").contains("topsecret"));
        assert!(issues.iter().any(|i| matches!(
            i,
            ValidationIssue::InvalidUrl { url, .. } if url == "[REDACTED]"
        )));
    }

    #[test]
    fn validate_request_rejects_invalid_multipart_file_content_type_and_redacts_secret_field_name()
    {
        // Arrange
        let mut env = ResolvedEnvironment::default();
        env.insert(
            "secret_field",
            ResolvedValue::Secret(Some(SecretText::new("super_secret_field_name"))),
        );
        let mut req =
            ApiRequest::new("Upload", HttpMethod::Post, "https://example.com/upload").expect("req");
        req.set_body(RequestBody::MultipartForm {
            fields: vec![
                MultipartField {
                    name: "{{secret_field}}".to_owned(),
                    value: MultipartFieldValue::File {
                        path: "/nonexistent/does-not-matter.txt".to_owned(),
                        content_type: Some("text/plain\r\nX-Injected: evil".to_owned()),
                    },
                    enabled: true,
                },
                MultipartField {
                    name: "{{secret_field}}".to_owned(),
                    value: MultipartFieldValue::File {
                        path: "/nonexistent/missing-upload-file.txt".to_owned(),
                        content_type: None,
                    },
                    enabled: true,
                },
            ],
        });

        // Act
        let issues = validate_request_with_options(&req, &env, &ResolvedAuth::None, &[]);

        // Assert
        let rendered = format!("{issues:?}");
        assert!(
            issues.iter().any(|i| matches!(
                i,
                ValidationIssue::InvalidBodyFormat { reason, .. }
                    if reason.contains("invalid Content-Type header value")
                        && reason.contains("[REDACTED]")
            )),
            "expected pre-flight Content-Type rejection, got: {rendered}"
        );
        assert!(
            issues.iter().any(|i| matches!(
                i,
                ValidationIssue::InvalidBodyFormat { reason, .. }
                    if reason.contains("failed to read file") && reason.contains("[REDACTED]")
            )),
            "expected redacted missing-file error, got: {rendered}"
        );
        assert!(!rendered.contains("super_secret_field_name"));
    }

    #[test]
    fn malformed_xml_body_with_secret_does_not_echo_secret_fragments() {
        // Arrange
        let mut env = ResolvedEnvironment::default();
        env.insert(
            "xml_secret",
            ResolvedValue::Secret(Some(SecretText::new("my-xml-secret-token"))),
        );
        let mut req =
            ApiRequest::new("BadXml", HttpMethod::Post, "https://example.com/xml").expect("req");
        req.set_body(RequestBody::Text {
            content: "<root><token>{{xml_secret}}</broken>".to_owned(),
            content_type: Some("application/xml".to_owned()),
        });

        // Act
        let issues = validate_request_with_options(&req, &env, &ResolvedAuth::None, &[]);

        // Assert
        let rendered = format!("{issues:?}");
        assert!(!rendered.contains("my-xml-secret-token"));
        assert!(issues.iter().any(|i| matches!(
            i,
            ValidationIssue::InvalidBodyFormat { reason, .. }
                if reason == "XML body containing secret values is not well-formed"
        )));
    }
}
