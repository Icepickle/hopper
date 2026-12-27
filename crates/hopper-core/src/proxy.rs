//! Resolved HTTP/SOCKS5 proxy configuration, `NO_PROXY` matching, and system-env lookup.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use url::Url;

use crate::secrets::SecretText;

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
