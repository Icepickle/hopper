//! Resolved HTTP/SOCKS5 proxy configuration, `NO_PROXY` matching, and system-env lookup.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use serde::{Deserialize, Serialize};
use thiserror::Error;
use url::Url;

use crate::env::ResolvedEnvironment;
use crate::execution::ValidationIssue;
use crate::model::{AuthValue, ProxyConfig};
use crate::secrets::{SecretText, SecretVault, VaultError};
use crate::service::ResolvedAuthValue;
use crate::template::expand_template;

/// Non-secret global outbound proxy mode.
///
/// Authenticated proxies belong on individual collections (`ProxyConfig::Manual`) so
/// passwords remain encrypted in [`SecretVault`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GlobalProxyMode {
    /// Connect directly by default (unless a collection configures a manual proxy).
    #[default]
    Direct,
    /// Honor standard `HTTPS_PROXY` / `HTTP_PROXY` / `ALL_PROXY` / `NO_PROXY` environment variables.
    SystemEnv,
    /// Use a non-secret manual HTTP or SOCKS5 proxy URL.
    Manual,
}

/// Global non-secret default proxy configuration used when a collection uses [`ProxyConfig::Inherit`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct GlobalProxyConfig {
    pub mode: GlobalProxyMode,
    pub manual_url: String,
    pub no_proxy: String,
}

impl GlobalProxyConfig {
    /// Validates candidate proxy settings before saving, rejecting invalid schemes in `Manual` mode
    /// and rejecting embedded `user:pass@` plaintext credentials regardless of mode.
    pub fn validate_settings(
        mode: GlobalProxyMode,
        proxy_url: &str,
        no_proxy: &str,
    ) -> Result<(), String> {
        let trimmed = proxy_url.trim();
        if trimmed.is_empty() {
            return Ok(());
        }
        if mode == GlobalProxyMode::Manual {
            ResolvedProxy::parse(trimmed, None, None, no_proxy)?;
            return Ok(());
        }
        // Even in Direct/SystemEnv mode, never allow persisting a URL containing plaintext userinfo.
        if let Ok(parsed) = Url::parse(trimmed)
            && (!parsed.username().is_empty() || parsed.password().is_some())
        {
            return Err(
                "proxy URL must not contain embedded username/password credentials; clear it or use the Collection Proxy encrypted password field"
                    .to_owned(),
            );
        }
        Ok(())
    }

    /// Resolves the global default outbound proxy for `target_scheme` (`"http"` or `"https"`).
    pub fn resolve_for_scheme(&self, target_scheme: &str) -> Result<Option<ResolvedProxy>, String> {
        match self.mode {
            GlobalProxyMode::Direct => Ok(None),
            GlobalProxyMode::SystemEnv => Ok(ResolvedProxy::from_system_env(target_scheme)),
            GlobalProxyMode::Manual => {
                if self.manual_url.trim().is_empty() {
                    return Ok(None);
                }
                ResolvedProxy::parse(&self.manual_url, None, None, &self.no_proxy).map(Some)
            }
        }
    }
}

/// Errors returned while resolving collection and global proxy configuration.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ProxyResolutionError {
    #[error(transparent)]
    Vault(#[from] VaultError),

    #[error("proxy validation failed with {} issue(s)", .0.len())]
    Validation(Vec<ValidationIssue>),

    #[error("{0}")]
    InvalidProxy(String),
}

/// Resolves a collection's [`ProxyConfig`] (`Inherit` / `Direct` / `Manual`), expanding
/// `{{env}}` templates, decrypting any encrypted proxy password via `vault`, and falling back to
/// `global_proxy` when `Inherit`.
pub async fn resolve_collection_proxy<V: SecretVault>(
    proxy: &ProxyConfig,
    env: &ResolvedEnvironment,
    vault: &V,
    global_proxy: &GlobalProxyConfig,
    target_scheme: &str,
) -> Result<Option<ResolvedProxy>, ProxyResolutionError> {
    match proxy {
        ProxyConfig::Inherit => global_proxy
            .resolve_for_scheme(target_scheme)
            .map_err(ProxyResolutionError::InvalidProxy),
        ProxyConfig::Direct => Ok(None),
        ProxyConfig::Manual {
            url,
            username,
            password,
            no_proxy,
        } => {
            let resolved_pw = match password {
                None => ResolvedAuthValue::Plain(String::new()),
                Some(AuthValue::Plain(raw)) => ResolvedAuthValue::Plain(raw.clone()),
                Some(AuthValue::Secret(Some(enc))) => {
                    ResolvedAuthValue::Secret(Some(vault.decrypt(enc).await?))
                }
                Some(AuthValue::Secret(None)) => ResolvedAuthValue::Secret(None),
            };
            resolve_manual_proxy(url, username, resolved_pw, no_proxy, env)
        }
    }
}

/// Resolves a manual proxy configuration whose password has already been resolved into
/// [`ResolvedAuthValue`] (supporting both `AuthValue` decryption and unsaved secret drafts).
pub fn resolve_manual_proxy(
    url: &str,
    username: &str,
    password: ResolvedAuthValue,
    no_proxy: &str,
    env: &ResolvedEnvironment,
) -> Result<Option<ResolvedProxy>, ProxyResolutionError> {
    let mut issues = Vec::new();
    let exp_url = expand_template(url, "proxy:url", env, &mut issues);
    let exp_user = expand_template(username, "proxy:username", env, &mut issues);
    let exp_no_proxy = expand_template(no_proxy, "proxy:no_proxy", env, &mut issues);
    if !issues.is_empty() {
        return Err(ProxyResolutionError::Validation(issues));
    }

    let resolved_pw = match password {
        ResolvedAuthValue::Plain(raw) if raw.is_empty() => None,
        ResolvedAuthValue::Plain(raw) => {
            let exp_pw = expand_template(&raw, "proxy:password", env, &mut issues);
            if !issues.is_empty() {
                return Err(ProxyResolutionError::Validation(issues));
            }
            if exp_pw.value.is_empty() {
                None
            } else {
                Some(SecretText::new(exp_pw.value.as_str()))
            }
        }
        ResolvedAuthValue::Secret(Some(secret)) => Some(secret),
        ResolvedAuthValue::Secret(None) => {
            return Err(ProxyResolutionError::Validation(vec![
                ValidationIssue::MissingSecretCredential {
                    field: "proxy:password".to_owned(),
                },
            ]));
        }
    };

    if exp_url.value.trim().is_empty() {
        return Ok(None);
    }
    let user_opt = if exp_user.value.trim().is_empty() {
        None
    } else {
        Some(exp_user.value.trim().to_owned())
    };
    ResolvedProxy::parse(&exp_url.value, user_opt, resolved_pw, &exp_no_proxy.value)
        .map(Some)
        .map_err(ProxyResolutionError::InvalidProxy)
}

/// Extracts the lowercase URL scheme (e.g., `"http"` or `"https"`) from `raw_url` using
/// [`Url::parse`] (handling leading whitespace and ignoring `://` inside query parameters),
/// with a strict RFC 3986 scheme-syntax fallback before defaulting to `"https"`.
#[must_use]
pub fn extract_url_scheme(raw_url: &str) -> String {
    let trimmed = raw_url.trim();
    if let Ok(parsed) = Url::parse(trimmed) {
        return parsed.scheme().to_ascii_lowercase();
    }
    if let Some((candidate, _)) = trimmed.split_once("://") {
        let mut chars = candidate.chars();
        if let Some(first) = chars.next()
            && first.is_ascii_alphabetic()
            && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
        {
            return candidate.to_ascii_lowercase();
        }
    }
    "https".to_owned()
}

/// Resolves the outbound proxy for an OAuth2 `token_url`: reuses `request_proxy` unless the
/// collection inherits `global_proxy` with [`GlobalProxyMode::SystemEnv`], in which case
/// `SystemEnv` is queried using `token_url`'s own scheme (`http` vs `https`).
#[must_use]
pub fn resolve_oauth2_token_proxy(
    collection_inherits_global: bool,
    global_proxy: &GlobalProxyConfig,
    request_proxy: Option<ResolvedProxy>,
    token_url: &str,
) -> Option<ResolvedProxy> {
    if collection_inherits_global && global_proxy.mode == GlobalProxyMode::SystemEnv {
        let token_scheme = extract_url_scheme(token_url);
        ResolvedProxy::from_system_env(&token_scheme)
    } else {
        request_proxy
    }
}

/// Supported outbound proxy protocols.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProxyScheme {
    Http,
    Socks5,
}

/// Validated runtime proxy target ready for [`crate::HttpExecutor`], redacting any password in `Debug`.
#[derive(Clone, PartialEq, Eq)]
pub struct ResolvedProxy {
    pub scheme: ProxyScheme,
    pub host: String,
    pub port: u16,
    pub username: Option<String>,
    pub password: Option<SecretText>,
    pub no_proxy: Vec<String>,
}

impl ResolvedProxy {
    /// Parses a proxy URL (`http://host:port` or `socks5://host:port` / `socks5h://host:port`)
    /// with optional explicit credentials and comma-separated `no_proxy` rules.
    ///
    /// Rejects URLs containing embedded `user:pass@` userinfo so plaintext credentials are never
    /// persisted in non-secret settings or collection proxy URL fields.
    pub fn parse(
        raw_url: &str,
        username: Option<String>,
        password: Option<SecretText>,
        no_proxy_csv: &str,
    ) -> Result<Self, String> {
        Self::parse_inner(raw_url, username, password, no_proxy_csv, false)
    }

    /// Parses a proxy URL while allowing embedded `user:pass@` userinfo (strictly for ephemeral
    /// OS environment variables like `HTTP_PROXY` / `HTTPS_PROXY`).
    fn parse_allowing_userinfo(raw_url: &str, no_proxy_csv: &str) -> Result<Self, String> {
        Self::parse_inner(raw_url, None, None, no_proxy_csv, true)
    }

    fn parse_inner(
        raw_url: &str,
        username: Option<String>,
        password: Option<SecretText>,
        no_proxy_csv: &str,
        allow_url_userinfo: bool,
    ) -> Result<Self, String> {
        let trimmed = raw_url.trim();
        if trimmed.is_empty() {
            return Err("proxy URL cannot be empty".to_owned());
        }
        let parsed = Url::parse(trimmed).map_err(|err| format!("invalid proxy URL: {err}"))?;
        if !allow_url_userinfo && (!parsed.username().is_empty() || parsed.password().is_some()) {
            return Err(
                "proxy URL must not contain embedded username/password credentials; use the Collection Proxy username & encrypted password fields instead"
                    .to_owned(),
            );
        }
        let (scheme, default_port) = match parsed.scheme() {
            "http" => (ProxyScheme::Http, 8080),
            "socks5" | "socks5h" => (ProxyScheme::Socks5, 1080),
            other => {
                return Err(format!(
                    "unsupported proxy scheme '{other}' (expected http:// or socks5://)"
                ));
            }
        };
        let host = match parsed.host() {
            Some(url::Host::Domain(d)) => d.to_owned(),
            Some(url::Host::Ipv4(ip)) => ip.to_string(),
            Some(url::Host::Ipv6(ip)) => ip.to_string(),
            None => return Err("proxy URL is missing a host".to_owned()),
        };
        let port = parsed.port().unwrap_or(default_port);

        let effective_user = username
            .map(|u| u.trim().to_owned())
            .filter(|u| !u.is_empty())
            .or_else(|| {
                if allow_url_userinfo && !parsed.username().is_empty() {
                    Some(percent_decode_lossy(parsed.username()))
                } else {
                    None
                }
            });
        let effective_pass = password.or_else(|| {
            if allow_url_userinfo {
                parsed
                    .password()
                    .map(|p| SecretText::new(percent_decode_lossy(p)))
            } else {
                None
            }
        });

        Ok(Self {
            scheme,
            host,
            port,
            username: effective_user,
            password: effective_pass,
            no_proxy: parse_no_proxy_list(no_proxy_csv),
        })
    }

    /// Reads standard `HTTPS_PROXY` / `HTTP_PROXY` / `ALL_PROXY` / `NO_PROXY` environment variables
    /// for a target request scheme (`"http"` or `"https"`).
    #[must_use]
    pub fn from_system_env(target_scheme: &str) -> Option<Self> {
        let proxy_var = if target_scheme.eq_ignore_ascii_case("https") {
            env_non_empty("HTTPS_PROXY")
                .or_else(|| env_non_empty("https_proxy"))
                .or_else(|| env_non_empty("ALL_PROXY"))
                .or_else(|| env_non_empty("all_proxy"))
        } else {
            env_non_empty("HTTP_PROXY")
                .or_else(|| env_non_empty("http_proxy"))
                .or_else(|| env_non_empty("ALL_PROXY"))
                .or_else(|| env_non_empty("all_proxy"))
        }?;

        let no_proxy = env_non_empty("NO_PROXY")
            .or_else(|| env_non_empty("no_proxy"))
            .unwrap_or_default();
        Self::parse_allowing_userinfo(&proxy_var, &no_proxy).ok()
    }

    /// Returns `true` if `target_host` (and optional `target_port`) matches any `no_proxy` bypass rule.
    #[must_use]
    pub fn should_bypass(&self, target_host: &str, target_port: u16) -> bool {
        let host = strip_brackets(target_host.trim()).to_ascii_lowercase();
        let target_ip = host.parse::<IpAddr>().ok();
        for rule in &self.no_proxy {
            if rule == "*" {
                return true;
            }
            if let Some(ip) = target_ip
                && cidr_contains(rule, ip)
            {
                return true;
            }
            let (rule_host, rule_port) = split_host_port(rule);
            if let Some(port) = rule_port
                && port != target_port
            {
                continue;
            }
            let suffix = strip_brackets(rule_host)
                .trim_start_matches("*.")
                .trim_start_matches('.');
            if suffix.is_empty() {
                continue;
            }
            if let (Some(t_ip), Ok(r_ip)) = (target_ip, suffix.parse::<IpAddr>())
                && t_ip == r_ip
            {
                return true;
            }
            if host == suffix
                || (host.len() > suffix.len()
                    && host.ends_with(suffix)
                    && host.as_bytes()[host.len() - suffix.len() - 1] == b'.')
            {
                return true;
            }
        }
        false
    }
}

impl fmt::Debug for ResolvedProxy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResolvedProxy")
            .field("scheme", &self.scheme)
            .field("host", &self.host)
            .field("port", &self.port)
            .field("username", &self.username)
            .field("password", &self.password.as_ref().map(|_| "[REDACTED]"))
            .field("no_proxy", &self.no_proxy)
            .finish()
    }
}

fn env_non_empty(key: &str) -> Option<String> {
    std::env::var(key)
        .ok()
        .map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty())
}

fn parse_no_proxy_list(csv: &str) -> Vec<String> {
    csv.split([',', ';', '\n'])
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect()
}

fn percent_decode_lossy(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let Ok(hex_str) = std::str::from_utf8(&bytes[i + 1..i + 3])
            && let Ok(val) = u8::from_str_radix(hex_str, 16)
        {
            out.push(val);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn strip_brackets(host: &str) -> &str {
    host.strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host)
}

fn split_host_port(rule: &str) -> (&str, Option<u16>) {
    if let Some(rest) = rule.strip_prefix('[')
        && let Some((ipv6, tail)) = rest.split_once(']')
    {
        if let Some(port_str) = tail.strip_prefix(':')
            && let Ok(port) = port_str.parse::<u16>()
        {
            return (ipv6, Some(port));
        }
        return (ipv6, None);
    }
    if let Some((h, p)) = rule.rsplit_once(':')
        && !h.contains(':')
        && let Ok(port) = p.parse::<u16>()
    {
        return (h, Some(port));
    }
    (rule, None)
}

fn cidr_contains(rule: &str, target: IpAddr) -> bool {
    let Some((net_str, prefix_str)) = rule.split_once('/') else {
        return false;
    };
    let Ok(prefix) = prefix_str.parse::<u32>() else {
        return false;
    };
    let Ok(net_ip) = strip_brackets(net_str).parse::<IpAddr>() else {
        return false;
    };
    match (net_ip, target) {
        (IpAddr::V4(net), IpAddr::V4(ip)) => ipv4_in_cidr(net, ip, prefix),
        (IpAddr::V6(net), IpAddr::V6(ip)) => ipv6_in_cidr(net, ip, prefix),
        _ => false,
    }
}

fn ipv4_in_cidr(net: Ipv4Addr, ip: Ipv4Addr, prefix: u32) -> bool {
    if prefix > 32 {
        return false;
    }
    if prefix == 0 {
        return true;
    }
    let mask = !0u32 << (32 - prefix);
    (u32::from(net) & mask) == (u32::from(ip) & mask)
}

fn ipv6_in_cidr(net: Ipv6Addr, ip: Ipv6Addr, prefix: u32) -> bool {
    if prefix > 128 {
        return false;
    }
    if prefix == 0 {
        return true;
    }
    let mask = !0u128 << (128 - prefix);
    (u128::from(net) & mask) == (u128::from(ip) & mask)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::env::ResolvedValue;

    #[test]
    fn global_proxy_validate_rejects_embedded_userinfo_in_every_mode() {
        // Arrange
        let url_with_creds = "http://alice:pw@proxy.local:8080";

        // Act & Assert
        for mode in [
            GlobalProxyMode::Manual,
            GlobalProxyMode::Direct,
            GlobalProxyMode::SystemEnv,
        ] {
            let err = GlobalProxyConfig::validate_settings(mode, url_with_creds, "")
                .expect_err("embedded credentials must be rejected");
            assert!(err.contains("embedded username/password"));
        }
        assert!(
            GlobalProxyConfig::validate_settings(
                GlobalProxyMode::Manual,
                "socks5://proxy.local:1080",
                "localhost",
            )
            .is_ok()
        );
    }

    #[test]
    fn resolve_manual_proxy_expands_templates_and_flags_missing_secret() {
        // Arrange
        let mut env = ResolvedEnvironment::default();
        env.insert(
            "proxy_host",
            ResolvedValue::Plain(Some("proxy.corp:8443".to_owned())),
        );
        env.insert(
            "proxy_user",
            ResolvedValue::Plain(Some("svc-user".to_owned())),
        );

        // Act
        let resolved = resolve_manual_proxy(
            "http://{{proxy_host}}",
            "{{proxy_user}}",
            ResolvedAuthValue::Secret(Some(SecretText::new("pw-123"))),
            "localhost,10.0.0.0/8",
            &env,
        )
        .expect("resolve manual proxy")
        .expect("non-empty proxy");
        let missing_err = resolve_manual_proxy(
            "http://{{proxy_host}}",
            "{{proxy_user}}",
            ResolvedAuthValue::Secret(None),
            "",
            &env,
        )
        .expect_err("unset secret password must fail validation");

        // Assert
        assert_eq!(resolved.host, "proxy.corp");
        assert_eq!(resolved.port, 8443);
        assert_eq!(resolved.username.as_deref(), Some("svc-user"));
        assert_eq!(
            resolved.password.as_ref().map(|p| p.expose()),
            Some("pw-123")
        );
        assert!(matches!(missing_err, ProxyResolutionError::Validation(_)));
    }

    #[test]
    fn extract_url_scheme_handles_whitespace_query_urls_and_invalid_prefixes() {
        // Arrange & Act & Assert
        assert_eq!(extract_url_scheme(" https://api.example.com/v1"), "https");
        assert_eq!(
            extract_url_scheme("HTTP://internal.local:8080/health"),
            "http"
        );
        assert_eq!(
            extract_url_scheme("https://internal.local/cb?next=http://example.com"),
            "https"
        );
        assert_eq!(
            extract_url_scheme("[SECRET]/callback?next=http://example.com"),
            "https"
        );
        assert_eq!(extract_url_scheme("http://{{missing_host}}/path"), "http");
    }
}
