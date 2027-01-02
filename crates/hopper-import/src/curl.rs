//! cURL command parser and secret-redacted `Copy as cURL` exporter.

use std::fmt;

use hopper_core::{
    ApiKeyLocation, ApiRequest, AuthConfig, AuthValue, HttpMethod, KeyValueEntry, MultipartField,
    MultipartFieldValue, OptionValue, RequestBody, RequestOptionsOverrides, SecretText,
};
use url::Url;

use crate::ImportError;

/// Result of parsing a POSIX `curl` command into a Hopper [`ApiRequest`].
///
/// Any literal Bearer token or Basic password found in the command is never stored in
/// plaintext inside [`Self::request`]; instead it is held in zeroizing [`Self::extracted_secret_auth`]
/// so callers with an unlocked vault can encrypt it before persistence.
pub struct ParsedCurlRequest {
    pub request: ApiRequest,
    pub extracted_secret_auth: Option<SecretText>,
    pub warnings: Vec<String>,
}

impl fmt::Debug for ParsedCurlRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ParsedCurlRequest")
            .field("request", &self.request)
            .field(
                "extracted_secret_auth",
                &self.extracted_secret_auth.as_ref().map(|_| "[REDACTED]"),
            )
            .field("warnings", &self.warnings)
            .finish()
    }
}

/// Parses a `curl` command string into a Hopper [`ApiRequest`] plus any extracted secret credential.
pub fn parse_curl(command: &str) -> Result<ParsedCurlRequest, ImportError> {
    let trimmed = command.trim();
    if trimmed.is_empty() {
        return Err(ImportError::EmptyInput);
    }

    let mut tokens = tokenize_shell(trimmed)?;
    if tokens.first().is_some_and(|t| t == "$") {
        tokens.remove(0);
    }
    if tokens.is_empty() {
        return Err(ImportError::EmptyInput);
    }

    let cmd = tokens[0].to_ascii_lowercase();
    if cmd != "curl" && cmd != "curl.exe" {
        return Err(ImportError::InvalidCurl(format!(
            "command must start with 'curl' (found '{}')",
            tokens[0]
        )));
    }

    let mut method_explicit: Option<HttpMethod> = None;
    let mut url_raw: Option<String> = None;
    let mut headers: Vec<KeyValueEntry> = Vec::new();
    let mut data_parts: Vec<String> = Vec::new();
    let mut form_fields: Vec<MultipartField> = Vec::new();
    let mut urlencoded_fields: Vec<KeyValueEntry> = Vec::new();
    let mut is_json_flag = false;
    let mut force_get = false;
    let mut auth = AuthConfig::Inherit;
    let mut extracted_secret_auth: Option<SecretText> = None;
    let mut options = RequestOptionsOverrides::default();
    let mut warnings: Vec<String> = Vec::new();

    let mut i = 1;
    while i < tokens.len() {
        let tok = &tokens[i];
        let (flag, inline_val) = split_curl_flag(tok);

        match flag {
            "-X" | "--request" => {
                let val = take_arg(inline_val, &tokens, &mut i, flag)?;
                method_explicit = Some(parse_http_method(&val));
            }
            "-H" | "--header" => {
                let raw_hdr = take_arg(inline_val, &tokens, &mut i, flag)?;
                apply_curl_header(
                    &raw_hdr,
                    &mut auth,
                    &mut extracted_secret_auth,
                    &mut headers,
                    &mut warnings,
                );
            }
            "-d" | "--data" | "--data-raw" | "--data-binary" | "--data-ascii" => {
                let val = take_arg(inline_val, &tokens, &mut i, flag)?;
                data_parts.push(val);
            }
            "--json" => {
                let val = take_arg(inline_val, &tokens, &mut i, flag)?;
                data_parts.push(val);
                is_json_flag = true;
            }
            "-G" | "--get" => {
                force_get = true;
            }
            "-u" | "--user" => {
                let raw_creds = take_arg(inline_val, &tokens, &mut i, flag)?;
                apply_basic_creds(
                    &raw_creds,
                    &mut auth,
                    &mut extracted_secret_auth,
                    &mut warnings,
                );
            }
            "-A" | "--user-agent" => {
                let ua = take_arg(inline_val, &tokens, &mut i, flag)?;
                headers.push(KeyValueEntry::new("User-Agent", ua));
            }
            "-k" | "--insecure" => {
                options.verify_tls = Some(OptionValue::Literal(false));
            }
            "-L" | "--location" => {
                options.follow_redirects = Some(OptionValue::Literal(true));
            }
            "-m" | "--max-time" => {
                let secs_raw = take_arg(inline_val, &tokens, &mut i, flag)?;
                apply_max_time_option(&secs_raw, &mut options, &mut warnings);
            }
            "-F" | "--form" => {
                let val = take_arg(inline_val, &tokens, &mut i, flag)?;
                form_fields.push(parse_curl_form_field(&val));
            }
            "--data-urlencode" => {
                let val = take_arg(inline_val, &tokens, &mut i, flag)?;
                let (k, v) = val.split_once('=').unwrap_or(("", &val));
                urlencoded_fields.push(KeyValueEntry::new(k, v));
            }
            "--url" => {
                let u = take_arg(inline_val, &tokens, &mut i, flag)?;
                url_raw = Some(u);
            }
            "--compressed" | "-s" | "--silent" | "-S" | "--show-error" | "-i" | "--include"
            | "-v" | "--verbose" | "--http1.1" | "--http2" => {}
            "-b" | "--cookie" | "-c" | "--cookie-jar" | "-U" | "--proxy-user" | "-x"
            | "--proxy" | "-o" | "--output" | "-e" | "--referer" | "-E" | "--cert" | "--key"
            | "--cacert" | "--resolve" | "--connect-timeout" => {
                // Consume the option's argument without echoing it (it may contain credentials,
                // cookies, proxy passwords, or private key paths).
                if inline_val.is_none() && i + 1 < tokens.len() {
                    i += 1;
                }
                warnings.push(format!(
                    "Ignored unsupported cURL option '{flag}' (argument omitted)."
                ));
            }
            other if other.starts_with("--") => {
                if inline_val.is_none()
                    && let Some(next) = tokens.get(i + 1)
                    && !next.starts_with('-')
                    && !looks_like_url(next)
                {
                    i += 1;
                }
                warnings.push(format!("Ignored unsupported cURL option '{flag}'"));
            }
            other if other.starts_with('-') && other.len() > 2 => {
                apply_bundled_short_flags(other, &mut options, &mut force_get, &mut warnings);
            }
            other if other.starts_with('-') => {
                warnings.push(format!("Ignored unsupported cURL option '{other}'"));
            }
            positional => {
                if url_raw.is_none() {
                    url_raw = Some(positional.to_owned());
                } else {
                    warnings.push(format!("Ignored extra argument '{positional}'"));
                }
            }
        }
        i += 1;
    }

    let raw_url = url_raw.ok_or_else(|| {
        ImportError::InvalidCurl("no target URL found in cURL command".to_owned())
    })?;

    // Extract URL userinfo (never store plaintext user:pass@ in URL) and split query parameters.
    let (clean_url, mut query_params) = split_url_userinfo_and_query(
        &raw_url,
        &mut auth,
        &mut extracted_secret_auth,
        &mut warnings,
    );

    let (body, method) = if force_get {
        append_force_get_params(&data_parts, urlencoded_fields, &mut query_params);
        (RequestBody::None, HttpMethod::Get)
    } else {
        let body = build_curl_body(
            is_json_flag,
            data_parts,
            form_fields,
            urlencoded_fields,
            &mut headers,
        );
        let default_method = if matches!(body, RequestBody::None) {
            HttpMethod::Get
        } else {
            HttpMethod::Post
        };
        (body, method_explicit.unwrap_or(default_method))
    };

    let req_name = derive_request_name(&method, &clean_url);
    let mut request = ApiRequest::new(req_name, method, clean_url)?;
    request.set_query_params(query_params);
    request.set_headers(headers);
    request.set_body(body);
    request.set_auth(auth);
    request.set_request_options(options);

    Ok(ParsedCurlRequest {
        request,
        extracted_secret_auth,
        warnings,
    })
}

/// Splits `--flag=value` or attached value-taking short flags (e.g. `-XPOST`, `-uuser:pass`)
/// into `(flag, Some(value))` so spaced and attached forms work uniformly.
fn split_curl_flag(tok: &str) -> (&str, Option<&str>) {
    if tok.starts_with("--") {
        match tok.split_once('=') {
            Some((f, v)) => (f, Some(v)),
            None => (tok, None),
        }
    } else if tok.starts_with('-')
        && tok.len() > 2
        && matches!(
            tok.as_bytes()[1],
            b'X' | b'H'
                | b'd'
                | b'u'
                | b'A'
                | b'm'
                | b'F'
                | b'b'
                | b'c'
                | b'U'
                | b'x'
                | b'o'
                | b'e'
                | b'E'
        )
    {
        (&tok[..2], Some(&tok[2..]))
    } else {
        (tok, None)
    }
}

fn apply_curl_header(
    raw_hdr: &str,
    auth: &mut AuthConfig,
    extracted_secret_auth: &mut Option<SecretText>,
    headers: &mut Vec<KeyValueEntry>,
    warnings: &mut Vec<String>,
) {
    let Some((name, val)) = raw_hdr.split_once(':') else {
        warnings.push(format!("Skipped malformed header '{raw_hdr}'"));
        return;
    };
    let name = name.trim();
    let val = val.trim();
    if name.eq_ignore_ascii_case("authorization") {
        handle_authorization_header(val, auth, extracted_secret_auth, headers, warnings);
    } else if !name.is_empty() {
        if is_sensitive_header_name(name) && !is_pure_template_value(val) {
            let placeholder = sanitize_placeholder_key(name);
            headers.push(KeyValueEntry::new(name, format!("{{{{{placeholder}}}}}")));
            warnings.push(format!(
                "Replaced literal sensitive header '{name}' with '{{{{{placeholder}}}}}' to avoid storing plaintext credentials."
            ));
        } else {
            headers.push(KeyValueEntry::new(name, val));
        }
    }
}

fn apply_max_time_option(
    secs_raw: &str,
    options: &mut RequestOptionsOverrides,
    warnings: &mut Vec<String>,
) {
    if let Ok(secs) = secs_raw.parse::<f64>()
        && secs > 0.0
    {
        options.timeout_ms = Some(OptionValue::Literal((secs * 1000.0).round() as u64));
    } else {
        warnings.push(format!("Ignored invalid --max-time value '{secs_raw}'"));
    }
}

fn parse_curl_form_field(val: &str) -> MultipartField {
    let (name, rest) = val.split_once('=').unwrap_or((val, ""));
    if let Some(file_spec) = rest.strip_prefix('@') {
        let (path, ct) = file_spec
            .split_once(";type=")
            .map(|(p, t)| (p, Some(t.to_owned())))
            .unwrap_or((file_spec, None));
        MultipartField::file(name, path, ct)
    } else {
        MultipartField::text(name, rest)
    }
}

fn apply_bundled_short_flags(
    other: &str,
    options: &mut RequestOptionsOverrides,
    force_get: &mut bool,
    warnings: &mut Vec<String>,
) {
    for ch in other.chars().skip(1) {
        match ch {
            'k' => options.verify_tls = Some(OptionValue::Literal(false)),
            'L' => options.follow_redirects = Some(OptionValue::Literal(true)),
            'G' => *force_get = true,
            's' | 'S' | 'i' | 'v' => {}
            _ => warnings.push(format!("Ignored short flag '-{ch}' in '{other}'")),
        }
    }
}

/// `-G` moves `-d` / `--data-urlencode` entries into query params.
fn append_force_get_params(
    data_parts: &[String],
    urlencoded_fields: Vec<KeyValueEntry>,
    query_params: &mut Vec<KeyValueEntry>,
) {
    for part in data_parts {
        for pair in part.split('&') {
            if pair.is_empty() {
                continue;
            }
            let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
            query_params.push(KeyValueEntry::new(k, v));
        }
    }
    query_params.extend(urlencoded_fields);
}

fn build_curl_body(
    is_json_flag: bool,
    data_parts: Vec<String>,
    form_fields: Vec<MultipartField>,
    urlencoded_fields: Vec<KeyValueEntry>,
    headers: &mut Vec<KeyValueEntry>,
) -> RequestBody {
    if !form_fields.is_empty() {
        return RequestBody::MultipartForm {
            fields: form_fields,
        };
    }
    if !urlencoded_fields.is_empty() {
        return RequestBody::FormUrlEncoded {
            fields: urlencoded_fields,
        };
    }
    if data_parts.is_empty() {
        return RequestBody::None;
    }
    let combined = data_parts.join("&");
    let existing_ct = headers
        .iter()
        .find(|h| h.name.eq_ignore_ascii_case("content-type"))
        .map(|h| h.value.clone());
    let inferred_ct = if let Some(ct) = existing_ct {
        Some(ct)
    } else if is_json_flag || looks_like_json(&combined) {
        Some("application/json".to_owned())
    } else {
        Some("application/x-www-form-urlencoded".to_owned())
    };
    if is_json_flag
        && !headers
            .iter()
            .any(|h| h.name.eq_ignore_ascii_case("accept"))
    {
        headers.push(KeyValueEntry::new("Accept", "application/json"));
    }
    RequestBody::Text {
        content: combined,
        content_type: inferred_ct,
    }
}

/// Target shell quoting style for [`export_request_as_curl_for_shell`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CurlShell {
    /// POSIX `sh` / `bash` / `zsh` (`curl` with single-quote `'\''` escaping).
    #[default]
    Posix,
    /// PowerShell (`curl.exe` to bypass `Invoke-WebRequest` alias, with `''` single-quote escaping).
    PowerShell,
    /// Windows `cmd.exe` interactive prompt (`curl.exe` with double-quote `\"` escaping).
    Cmd,
}

impl CurlShell {
    /// Human-readable label for UI shell selectors.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Posix => "POSIX (bash/zsh)",
            Self::PowerShell => "PowerShell (curl.exe)",
            Self::Cmd => "Windows cmd",
        }
    }
}

/// Exports an [`ApiRequest`] as a copy-pasteable POSIX `curl` command with all secret
/// credentials strictly redacted (never exposing plaintext secrets).
#[must_use]
pub fn export_request_as_curl(
    request: &ApiRequest,
    effective_auth: &AuthConfig,
    effective_options: &RequestOptionsOverrides,
) -> String {
    export_request_as_curl_for_shell(request, effective_auth, effective_options, CurlShell::Posix)
}

/// Exports an [`ApiRequest`] formatted for `shell` (`Posix`, `PowerShell`, or `Cmd`) with all
/// secret credentials strictly redacted.
#[must_use]
pub fn export_request_as_curl_for_shell(
    request: &ApiRequest,
    effective_auth: &AuthConfig,
    effective_options: &RequestOptionsOverrides,
    shell: CurlShell,
) -> String {
    let bin = match shell {
        CurlShell::Posix => "curl",
        CurlShell::PowerShell | CurlShell::Cmd => "curl.exe",
    };
    let mut parts: Vec<String> = vec![bin.to_owned()];

    let has_body = !matches!(request.body(), RequestBody::None);
    if !matches!(request.method(), HttpMethod::Get) || has_body {
        parts.push("-X".to_owned());
        parts.push(shell_quote(request.method().as_str(), shell));
    }

    append_curl_options(effective_options, &mut parts);
    let (has_explicit_auth_header, has_explicit_ct) =
        append_curl_headers(request.headers(), shell, &mut parts);

    let mut extra_query: Vec<(String, String)> = Vec::new();
    append_curl_auth(
        request.headers(),
        effective_auth,
        has_explicit_auth_header,
        shell,
        &mut parts,
        &mut extra_query,
    );
    append_curl_body(request.body(), has_explicit_ct, shell, &mut parts);

    let final_url = build_curl_export_url(request.url(), request.query_params(), extra_query);
    parts.push(shell_quote(&final_url, shell));

    parts.join(" ")
}

fn append_curl_options(effective_options: &RequestOptionsOverrides, parts: &mut Vec<String>) {
    if matches!(
        effective_options.verify_tls,
        Some(OptionValue::Literal(false))
    ) {
        parts.push("-k".to_owned());
    }
    if matches!(
        effective_options.follow_redirects,
        Some(OptionValue::Literal(true))
    ) {
        parts.push("-L".to_owned());
    }
    if let Some(OptionValue::Literal(ms)) = effective_options.timeout_ms
        && ms > 0
    {
        let secs = (ms as f64) / 1000.0;
        parts.push("--max-time".to_owned());
        if ms % 1000 == 0 {
            parts.push((ms / 1000).to_string());
        } else {
            parts.push(format!("{secs:.2}"));
        }
    }
}

fn append_curl_headers(
    headers: &[KeyValueEntry],
    shell: CurlShell,
    parts: &mut Vec<String>,
) -> (bool, bool) {
    let mut has_explicit_auth_header = false;
    let mut has_explicit_ct = false;
    for header in headers {
        if !header.enabled || header.name.trim().is_empty() {
            continue;
        }
        if header.name.eq_ignore_ascii_case("authorization") {
            has_explicit_auth_header = true;
        }
        if header.name.eq_ignore_ascii_case("content-type") {
            has_explicit_ct = true;
        }
        let safe_val = if is_sensitive_header_name(&header.name) {
            let is_safe_template = if header.name.eq_ignore_ascii_case("authorization") {
                is_pure_template_or_scheme_template(&header.value)
            } else {
                is_pure_template_value(&header.value)
            };
            if is_safe_template {
                header.value.clone()
            } else {
                "[REDACTED]".to_owned()
            }
        } else {
            header.value.clone()
        };
        parts.push("-H".to_owned());
        parts.push(shell_quote(&format!("{}: {safe_val}", header.name), shell));
    }
    (has_explicit_auth_header, has_explicit_ct)
}

/// Applies effective auth, strictly redacted unless value is already a `{{template}}`.
fn append_curl_auth(
    headers: &[KeyValueEntry],
    effective_auth: &AuthConfig,
    has_explicit_auth_header: bool,
    shell: CurlShell,
    parts: &mut Vec<String>,
    extra_query: &mut Vec<(String, String)>,
) {
    match effective_auth {
        AuthConfig::Inherit | AuthConfig::None => {}
        AuthConfig::Bearer { token } => {
            if !has_explicit_auth_header {
                let safe_tok = redacted_auth_value(token);
                parts.push("-H".to_owned());
                parts.push(shell_quote(
                    &format!("Authorization: Bearer {safe_tok}"),
                    shell,
                ));
            }
        }
        AuthConfig::Basic { username, password } => {
            if !has_explicit_auth_header {
                let safe_pw = redacted_auth_value(password);
                parts.push("-u".to_owned());
                parts.push(shell_quote(&format!("{username}:{safe_pw}"), shell));
            }
        }
        AuthConfig::ApiKey {
            key,
            value,
            location,
            prefix,
        } => {
            let safe_val = redacted_auth_value(value);
            match location {
                ApiKeyLocation::Header => {
                    let exists = headers
                        .iter()
                        .any(|h| h.enabled && h.name.eq_ignore_ascii_case(key));
                    if !exists && !key.trim().is_empty() {
                        let header_value =
                            match prefix.as_deref().map(str::trim).filter(|p| !p.is_empty()) {
                                Some(p) => format!("{p} {safe_val}"),
                                None => safe_val,
                            };
                        parts.push("-H".to_owned());
                        parts.push(shell_quote(&format!("{key}: {header_value}"), shell));
                    }
                }
                ApiKeyLocation::Query => {
                    if !key.trim().is_empty() {
                        extra_query.push((key.clone(), safe_val));
                    }
                }
            }
        }
        AuthConfig::OAuth2ClientCredentials(_) | AuthConfig::JwtHmac(_) => {
            if !has_explicit_auth_header {
                parts.push("-H".to_owned());
                parts.push(shell_quote("Authorization: Bearer [REDACTED]", shell));
            }
        }
    }
}

fn append_curl_body(
    body: &RequestBody,
    has_explicit_ct: bool,
    shell: CurlShell,
    parts: &mut Vec<String>,
) {
    match body {
        RequestBody::None => {}
        RequestBody::Text {
            content,
            content_type,
        } => {
            if !has_explicit_ct
                && let Some(ct) = content_type
                && !ct.trim().is_empty()
            {
                parts.push("-H".to_owned());
                parts.push(shell_quote(&format!("Content-Type: {ct}"), shell));
            }
            parts.push("--data-raw".to_owned());
            parts.push(shell_quote(content, shell));
        }
        RequestBody::FormUrlEncoded { fields } => {
            for field in fields.iter().filter(|f| f.enabled) {
                if field.name.trim().is_empty() && field.value.is_empty() {
                    continue;
                }
                parts.push("--data-urlencode".to_owned());
                parts.push(shell_quote(
                    &format!("{}={}", field.name, field.value),
                    shell,
                ));
            }
        }
        RequestBody::MultipartForm { fields } => {
            for field in fields.iter().filter(|f| f.enabled) {
                if field.name.trim().is_empty() {
                    continue;
                }
                parts.push("-F".to_owned());
                let spec = match &field.value {
                    MultipartFieldValue::Text { value } => format!("{}={value}", field.name),
                    MultipartFieldValue::File { path, content_type } => match content_type
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    {
                        Some(ct) => format!("{}=@{path};type={ct}", field.name),
                        None => format!("{}=@{path}", field.name),
                    },
                };
                parts.push(shell_quote(&spec, shell));
            }
        }
    }
}

fn build_curl_export_url(
    raw_url: &str,
    query_params: &[KeyValueEntry],
    extra_query: Vec<(String, String)>,
) -> String {
    let mut final_url = redact_literal_url_userinfo(raw_url);
    let enabled_params: Vec<(String, String)> = query_params
        .iter()
        .filter(|p| p.enabled && (!p.name.trim().is_empty() || !p.value.is_empty()))
        .map(|p| (p.name.clone(), p.value.clone()))
        .chain(extra_query)
        .collect();
    if !enabled_params.is_empty() {
        let mut sep = if final_url.contains('?') { '&' } else { '?' };
        for (k, v) in enabled_params {
            final_url.push(sep);
            final_url.push_str(&encode_query_component_preserving_templates(&k));
            final_url.push('=');
            final_url.push_str(&encode_query_component_preserving_templates(&v));
            sep = '&';
        }
    }
    final_url
}

fn redact_literal_url_userinfo(raw: &str) -> String {
    let Some(scheme_pos) = raw.find("://") else {
        return raw.to_owned();
    };
    let after_scheme = &raw[scheme_pos + 3..];
    let auth_end = after_scheme
        .find(['/', '?', '#'])
        .unwrap_or(after_scheme.len());
    let authority = &after_scheme[..auth_end];
    let Some(at_pos) = authority.rfind('@') else {
        return raw.to_owned();
    };
    let userinfo = &authority[..at_pos];
    let redacted_userinfo = if let Some((user, pass)) = userinfo.split_once(':') {
        let user_pure = is_pure_template_value(user);
        let pass_pure = is_pure_template_value(pass);
        match (user_pure, pass_pure) {
            (true, true) => return raw.to_owned(),
            (true, false) => format!("{user}:[REDACTED]"),
            (false, true) => format!("[REDACTED]:{pass}"),
            (false, false) => "[REDACTED]".to_owned(),
        }
    } else if is_pure_template_value(userinfo) {
        return raw.to_owned();
    } else {
        "[REDACTED]".to_owned()
    };
    let host_part = &authority[at_pos + 1..];
    let rest = &after_scheme[auth_end..];
    format!(
        "{}://{redacted_userinfo}@{host_part}{rest}",
        &raw[..scheme_pos]
    )
}

fn is_pure_template_value(value: &str) -> bool {
    if value.is_empty() {
        return false;
    }
    let mut rest = value;
    let mut saw_token = false;
    while !rest.is_empty() {
        let Some(after_open) = rest.strip_prefix("{{") else {
            return false;
        };
        let Some(close_idx) = after_open.find("}}") else {
            return false;
        };
        if after_open[..close_idx].trim().is_empty() {
            return false;
        }
        saw_token = true;
        rest = &after_open[close_idx + 2..];
    }
    saw_token
}

fn encode_query_component_preserving_templates(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(open) = rest.find("{{") {
        let prefix = &rest[..open];
        if !prefix.is_empty() {
            for chunk in url::form_urlencoded::byte_serialize(prefix.as_bytes()) {
                out.push_str(chunk);
            }
        }
        let after_open = &rest[open + 2..];
        if let Some(close) = after_open.find("}}") {
            out.push_str(&rest[open..open + 2 + close + 2]);
            rest = &after_open[close + 2..];
        } else {
            for chunk in url::form_urlencoded::byte_serialize(&rest.as_bytes()[open..]) {
                out.push_str(chunk);
            }
            return out;
        }
    }
    if !rest.is_empty() {
        for chunk in url::form_urlencoded::byte_serialize(rest.as_bytes()) {
            out.push_str(chunk);
        }
    }
    out
}

fn redacted_auth_value(value: &AuthValue) -> String {
    match value {
        AuthValue::Plain(raw) if is_pure_template_value(raw.trim()) => raw.clone(),
        AuthValue::Plain(_) | AuthValue::Secret(_) => "[REDACTED]".to_owned(),
    }
}

/// Returns `true` for a pure `{{template}}` value or an auth header of the form
/// `"<Scheme> {{template}}"` (e.g., `"Bearer {{api_token}}"`) with no literal secret suffix/prefix.
fn is_pure_template_or_scheme_template(value: &str) -> bool {
    let trimmed = value.trim();
    if is_pure_template_value(trimmed) {
        return true;
    }
    if let Some((scheme, rest)) = trimmed.split_once(' ') {
        let valid_scheme = !scheme.is_empty()
            && scheme
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'));
        return valid_scheme && is_pure_template_value(rest.trim());
    }
    false
}

fn is_sensitive_header_name(name: &str) -> bool {
    name.eq_ignore_ascii_case("authorization")
        || name.eq_ignore_ascii_case("proxy-authorization")
        || name.eq_ignore_ascii_case("cookie")
        || name.eq_ignore_ascii_case("x-api-key")
}

fn shell_quote(raw: &str, shell: CurlShell) -> String {
    match shell {
        CurlShell::Posix => {
            let escaped = raw.replace('\'', "'\\''");
            format!("'{escaped}'")
        }
        CurlShell::PowerShell => {
            let escaped = raw.replace('\'', "''");
            format!("'{escaped}'")
        }
        CurlShell::Cmd => {
            // In interactive `cmd.exe`, doubling `%` corrupts percent-encoded URLs (`%20` -> `%%20`),
            // so we only strip newlines and escape double quotes for the command line.
            let escaped = raw
                .replace('\r', "")
                .replace('\n', " ")
                .replace('"', "\\\"");
            format!("\"{escaped}\"")
        }
    }
}

fn parse_http_method(raw: &str) -> HttpMethod {
    match raw.trim().to_ascii_uppercase().as_str() {
        "GET" => HttpMethod::Get,
        "POST" => HttpMethod::Post,
        "PUT" => HttpMethod::Put,
        "PATCH" => HttpMethod::Patch,
        "DELETE" => HttpMethod::Delete,
        "HEAD" => HttpMethod::Head,
        "OPTIONS" => HttpMethod::Options,
        other => HttpMethod::Custom(other.to_owned()),
    }
}

fn handle_authorization_header(
    val: &str,
    auth: &mut AuthConfig,
    extracted_secret_auth: &mut Option<SecretText>,
    headers: &mut Vec<KeyValueEntry>,
    warnings: &mut Vec<String>,
) {
    if let Some((scheme, rest)) = val.split_once(' ')
        && scheme.eq_ignore_ascii_case("bearer")
    {
        let token = rest.trim();
        if is_pure_template_value(token) {
            *auth = AuthConfig::Bearer {
                token: AuthValue::Plain(token.to_owned()),
            };
        } else {
            if !token.is_empty() {
                *extracted_secret_auth = Some(SecretText::new(token));
                warnings.push(
                    "Detected Bearer token in cURL; stored securely as a secret (not plaintext)."
                        .to_owned(),
                );
            }
            *auth = AuthConfig::Bearer {
                token: AuthValue::Secret(None),
            };
        }
        return;
    }

    // Non-Bearer Authorization header (e.g. custom scheme): keep template or strip literal secret.
    if is_pure_template_or_scheme_template(val) {
        headers.push(KeyValueEntry::new("Authorization", val));
    } else {
        headers.push(KeyValueEntry::new("Authorization", "{{auth_header}}"));
        warnings.push(
            "Replaced literal Authorization header with '{{auth_header}}' to avoid storing plaintext credentials."
                .to_owned(),
        );
    }
}

fn take_arg(
    inline: Option<&str>,
    tokens: &[String],
    idx: &mut usize,
    flag: &str,
) -> Result<String, ImportError> {
    if let Some(val) = inline {
        return Ok(val.to_owned());
    }
    *idx += 1;
    tokens
        .get(*idx)
        .cloned()
        .ok_or_else(|| ImportError::InvalidCurl(format!("missing argument after '{flag}'")))
}

fn apply_basic_creds(
    raw_creds: &str,
    auth: &mut AuthConfig,
    extracted_secret_auth: &mut Option<SecretText>,
    warnings: &mut Vec<String>,
) {
    let (user, pass) = match raw_creds.split_once(':') {
        Some((u, p)) => (u.to_owned(), p.to_owned()),
        None => (raw_creds.to_owned(), String::new()),
    };
    if is_pure_template_value(pass.trim()) {
        *auth = AuthConfig::Basic {
            username: user,
            password: AuthValue::Plain(pass),
        };
    } else {
        if !pass.is_empty() {
            *extracted_secret_auth = Some(SecretText::new(pass));
            warnings.push(
                "Detected Basic auth password in cURL; stored securely as a secret (not plaintext)."
                    .to_owned(),
            );
        }
        *auth = AuthConfig::Basic {
            username: user,
            password: AuthValue::Secret(None),
        };
    }
}

fn sanitize_placeholder_key(header_name: &str) -> String {
    let key: String = header_name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '_'
            }
        })
        .collect();
    let trimmed = key.trim_matches('_');
    if trimmed.is_empty() {
        "secret_header".to_owned()
    } else {
        trimmed.to_owned()
    }
}

fn looks_like_url(s: &str) -> bool {
    s.starts_with("http://") || s.starts_with("https://") || s.starts_with("{{")
}

fn looks_like_json(s: &str) -> bool {
    let t = s.trim();
    (t.starts_with('{') && t.ends_with('}')) || (t.starts_with('[') && t.ends_with(']'))
}

fn split_url_userinfo_and_query(
    raw: &str,
    auth: &mut AuthConfig,
    extracted_secret_auth: &mut Option<SecretText>,
    warnings: &mut Vec<String>,
) -> (String, Vec<KeyValueEntry>) {
    if raw.contains("{{") {
        return (raw.to_owned(), Vec::new());
    }
    let Ok(mut parsed) = Url::parse(raw) else {
        return (raw.to_owned(), Vec::new());
    };

    if !parsed.username().is_empty() || parsed.password().is_some() {
        let user = parsed.username().to_owned();
        let pass = parsed.password().unwrap_or("").to_owned();
        let _ = parsed.set_username("");
        let _ = parsed.set_password(None);
        if matches!(auth, AuthConfig::Inherit) {
            let combined = if pass.is_empty() {
                user
            } else {
                format!("{user}:{pass}")
            };
            apply_basic_creds(&combined, auth, extracted_secret_auth, warnings);
        } else {
            warnings.push(
                "Stripped URL userinfo credentials to avoid storing plaintext secrets in URL."
                    .to_owned(),
            );
        }
    }

    let params: Vec<KeyValueEntry> = parsed
        .query_pairs()
        .map(|(k, v)| KeyValueEntry::new(k.into_owned(), v.into_owned()))
        .collect();
    if !params.is_empty() {
        parsed.set_query(None);
    }
    (parsed.to_string(), params)
}

fn derive_request_name(method: &HttpMethod, url: &str) -> String {
    let m = method.as_str();
    if let Ok(parsed) = Url::parse(url) {
        let path = parsed.path();
        if !path.is_empty() && path != "/" {
            return format!("{m} {path}");
        }
        if let Some(host) = parsed.host_str() {
            return format!("{m} {host}");
        }
    }
    format!("{m} Imported Request")
}

/// Tokenizes a POSIX shell command supporting line continuations, single quotes, double quotes,
/// and backslash escapes.
fn tokenize_shell(input: &str) -> Result<Vec<String>, ImportError> {
    // Strip backslash-newline line continuations first.
    let normalized = input.replace("\\\r\n", " ").replace("\\\n", " ");
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut in_token = false;
    let mut chars = normalized.chars().peekable();

    while let Some(ch) = chars.next() {
        match ch {
            '\'' => {
                in_token = true;
                let mut closed = false;
                for next in chars.by_ref() {
                    if next == '\'' {
                        closed = true;
                        break;
                    }
                    current.push(next);
                }
                if !closed {
                    return Err(ImportError::InvalidCurl(
                        "unclosed single quote in cURL command".to_owned(),
                    ));
                }
            }
            '"' => {
                in_token = true;
                let mut closed = false;
                while let Some(next) = chars.next() {
                    if next == '"' {
                        closed = true;
                        break;
                    }
                    if next == '\\' {
                        if let Some(&escaped) = chars.peek()
                            && matches!(escaped, '"' | '\\' | '$' | '`')
                        {
                            current.push(escaped);
                            chars.next();
                            continue;
                        }
                        current.push('\\');
                    } else {
                        current.push(next);
                    }
                }
                if !closed {
                    return Err(ImportError::InvalidCurl(
                        "unclosed double quote in cURL command".to_owned(),
                    ));
                }
            }
            '\\' => {
                in_token = true;
                if let Some(next) = chars.next() {
                    current.push(next);
                }
            }
            c if c.is_whitespace() => {
                if in_token {
                    tokens.push(std::mem::take(&mut current));
                    in_token = false;
                }
            }
            other => {
                in_token = true;
                current.push(other);
            }
        }
    }

    if in_token {
        tokens.push(current);
    }

    Ok(tokens)
}
