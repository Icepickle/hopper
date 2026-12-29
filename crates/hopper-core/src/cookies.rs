//! Zeroizing in-memory RFC 6265 Cookie Jar isolated per [`CollectionId`].
//!
//! Cookies are session secrets and are never persisted to disk; they are wiped on vault lock,
//! workspace switch, collection deletion, or explicit clear.

use std::collections::HashMap;
use std::fmt;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use url::Url;

use crate::model::CollectionId;
use crate::secrets::SecretText;

/// Maximum number of cookies retained in memory per collection (oldest entries are evicted first).
pub const MAX_COOKIES_PER_COLLECTION: usize = 256;

/// Maximum byte length (`name.len() + value.len()`) allowed for a single cookie (RFC 6265 §6.1).
pub const MAX_COOKIE_BYTES_PER_COOKIE: usize = 4096;

/// Maximum total cookie bytes (`name.len() + value.len()`) retained per collection (oldest evicted first).
pub const MAX_COOKIE_BYTES_PER_COLLECTION: usize = 64 * 1024;

#[derive(Clone)]
struct CookieEntry {
    name: String,
    value: SecretText,
    domain: String,
    host_only: bool,
    path: String,
    secure: bool,
    expires_at: Option<SystemTime>,
}

impl fmt::Debug for CookieEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CookieEntry")
            .field("name", &self.name)
            .field("value", &"[REDACTED]")
            .field("domain", &self.domain)
            .field("host_only", &self.host_only)
            .field("path", &self.path)
            .field("secure", &self.secure)
            .finish()
    }
}

impl CookieEntry {
    fn byte_len(&self) -> usize {
        self.name.len().saturating_add(self.value.expose().len())
    }

    fn is_expired(&self, now: SystemTime) -> bool {
        self.expires_at.is_some_and(|exp| now >= exp)
    }

    fn matches(&self, url: &Url, now: SystemTime) -> bool {
        if self.is_expired(now) {
            return false;
        }
        if self.secure && url.scheme() != "https" {
            return false;
        }
        let Some(host) = url
            .host_str()
            .map(|h| h.trim_end_matches('.').to_ascii_lowercase())
        else {
            return false;
        };
        let domain_ok = if self.host_only {
            host == self.domain
        } else {
            host == self.domain
                || (host.len() > self.domain.len()
                    && host.ends_with(&self.domain)
                    && host.as_bytes()[host.len() - self.domain.len() - 1] == b'.')
        };
        if !domain_ok {
            return false;
        }

        let req_path = url.path();
        if req_path == self.path {
            return true;
        }
        if req_path.starts_with(&self.path) {
            return self.path.ends_with('/')
                || req_path.as_bytes().get(self.path.len()) == Some(&b'/');
        }
        false
    }
}

/// Opaque generation token captured before a network call so stale responses cannot repopulate
/// a [`CookieJar`] after [`CookieJar::clear_all`] or [`CookieJar::clear_collection`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CookieJarEpoch {
    global: u64,
    collection: u64,
}

#[derive(Debug, Default)]
struct CookieJarState {
    global_epoch: u64,
    collection_epochs: HashMap<CollectionId, u64>,
    buckets: HashMap<CollectionId, Vec<CookieEntry>>,
}

/// Thread-safe, in-memory-only Cookie Jar isolated per [`CollectionId`].
#[derive(Debug, Default, Clone)]
pub struct CookieJar {
    state: Arc<Mutex<CookieJarState>>,
}

impl CookieJar {
    /// Creates an empty in-memory cookie jar.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Captures the current generation epoch for `collection_id` (both global and per-collection).
    #[must_use]
    pub fn epoch(&self, collection_id: CollectionId) -> CookieJarEpoch {
        self.state
            .lock()
            .map(|guard| CookieJarEpoch {
                global: guard.global_epoch,
                collection: guard
                    .collection_epochs
                    .get(&collection_id)
                    .copied()
                    .unwrap_or(0),
            })
            .unwrap_or(CookieJarEpoch {
                global: 0,
                collection: 0,
            })
    }

    /// Parses and stores all `Set-Cookie` headers from a response for `collection_id`.
    pub fn store_from_response(
        &self,
        collection_id: CollectionId,
        request_url: &str,
        response_headers: &[(String, String)],
    ) {
        self.store_inner(None, collection_id, request_url, response_headers);
    }

    /// Parses and stores `Set-Cookie` headers only if the jar's epoch for `collection_id` still
    /// matches `expected_epoch` (returns `false` and discards cookies if cleared mid-flight).
    pub fn store_from_response_if_epoch(
        &self,
        expected_epoch: CookieJarEpoch,
        collection_id: CollectionId,
        request_url: &str,
        response_headers: &[(String, String)],
    ) -> bool {
        self.store_inner(
            Some(expected_epoch),
            collection_id,
            request_url,
            response_headers,
        )
    }

    fn store_inner(
        &self,
        expected_epoch: Option<CookieJarEpoch>,
        collection_id: CollectionId,
        request_url: &str,
        response_headers: &[(String, String)],
    ) -> bool {
        let Ok(url) = Url::parse(request_url) else {
            return false;
        };
        let Some(req_host) = url.host_str().map(str::to_ascii_lowercase) else {
            return false;
        };
        let default_path = default_cookie_path(url.path());
        let now = SystemTime::now();

        let Ok(mut guard) = self.state.lock() else {
            return false;
        };
        if let Some(expected) = expected_epoch {
            let current_col = guard
                .collection_epochs
                .get(&collection_id)
                .copied()
                .unwrap_or(0);
            if guard.global_epoch != expected.global || current_col != expected.collection {
                return false;
            }
        }
        let list = guard.buckets.entry(collection_id).or_default();

        for (hdr_name, hdr_val) in response_headers {
            if !hdr_name.eq_ignore_ascii_case("set-cookie") {
                continue;
            }
            let Some(cookie) = parse_set_cookie(hdr_val, &req_host, &default_path, now) else {
                continue;
            };

            // Replace any existing cookie with the same (name, domain, path).
            list.retain(|existing| {
                !(existing.name == cookie.name
                    && existing.domain == cookie.domain
                    && existing.path == cookie.path)
            });

            if !cookie.is_expired(now) {
                list.push(cookie);
            }
        }
        list.retain(|c| !c.is_expired(now));
        if list.len() > MAX_COOKIES_PER_COLLECTION {
            let excess = list.len() - MAX_COOKIES_PER_COLLECTION;
            list.drain(..excess);
        }
        let mut total_bytes: usize = list.iter().map(CookieEntry::byte_len).sum();
        while total_bytes > MAX_COOKIE_BYTES_PER_COLLECTION && !list.is_empty() {
            let removed = list.remove(0);
            total_bytes = total_bytes.saturating_sub(removed.byte_len());
        }
        true
    }

    /// Builds a `Cookie` header value (`"a=1; b=2"`) for `request_url` inside `collection_id`.
    #[must_use]
    pub fn cookie_header_for(
        &self,
        collection_id: CollectionId,
        request_url: &str,
    ) -> Option<SecretText> {
        let url = Url::parse(request_url).ok()?;
        let now = SystemTime::now();
        let mut guard = self.state.lock().ok()?;
        let list = guard.buckets.get_mut(&collection_id)?;
        list.retain(|c| !c.is_expired(now));

        let mut matching: Vec<&CookieEntry> =
            list.iter().filter(|c| c.matches(&url, now)).collect();
        if matching.is_empty() {
            return None;
        }
        // RFC 6265 §5.4: more specific (longer) paths come first.
        matching.sort_by_key(|a| std::cmp::Reverse(a.path.len()));

        let mut joined = String::new();
        for (idx, c) in matching.iter().enumerate() {
            if idx > 0 {
                joined.push_str("; ");
            }
            joined.push_str(&c.name);
            joined.push('=');
            joined.push_str(c.value.expose());
        }
        Some(SecretText::new(joined))
    }

    /// Returns `true` if at least one live (non-expired) cookie matches `request_url` inside
    /// `collection_id`, without exposing cookie material.
    #[must_use]
    pub fn has_cookies_for(&self, collection_id: CollectionId, request_url: &str) -> bool {
        let Ok(url) = Url::parse(request_url) else {
            return false;
        };
        let now = SystemTime::now();
        let Ok(mut guard) = self.state.lock() else {
            return false;
        };
        let Some(list) = guard.buckets.get_mut(&collection_id) else {
            return false;
        };
        list.retain(|c| !c.is_expired(now));
        list.iter().any(|c| c.matches(&url, now))
    }

    /// Returns the number of live (non-expired) cookies stored for `collection_id`.
    #[must_use]
    pub fn count_for_collection(&self, collection_id: CollectionId) -> usize {
        let now = SystemTime::now();
        self.state
            .lock()
            .ok()
            .and_then(|mut guard| {
                let list = guard.buckets.get_mut(&collection_id)?;
                list.retain(|c| !c.is_expired(now));
                Some(list.len())
            })
            .unwrap_or(0)
    }

    /// Clears all cookies belonging to `collection_id` and advances its collection epoch.
    pub fn clear_collection(&self, collection_id: CollectionId) {
        if let Ok(mut guard) = self.state.lock() {
            let entry = guard.collection_epochs.entry(collection_id).or_insert(0);
            *entry = entry.wrapping_add(1);
            guard.buckets.remove(&collection_id);
        }
    }

    /// Clears and drops (zeroizing) every cookie across all collections and advances global epoch.
    pub fn clear_all(&self) {
        if let Ok(mut guard) = self.state.lock() {
            guard.global_epoch = guard.global_epoch.wrapping_add(1);
            guard.collection_epochs.clear();
            guard.buckets.clear();
        }
    }
}

fn is_ip_literal(host: &str) -> bool {
    let bare = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host);
    bare.parse::<IpAddr>().is_ok()
}

fn default_cookie_path(req_path: &str) -> String {
    if !req_path.starts_with('/') {
        return "/".to_owned();
    }
    match req_path.rfind('/') {
        Some(0) | None => "/".to_owned(),
        Some(pos) => req_path[..pos].to_owned(),
    }
}

fn parse_set_cookie(
    raw: &str,
    req_host: &str,
    default_path: &str,
    now: SystemTime,
) -> Option<CookieEntry> {
    let mut parts = raw.split(';');
    let first = parts.next()?.trim();
    let (name, value) = first.split_once('=')?;
    let name = name.trim();
    let value_trimmed = value.trim();
    if name.is_empty()
        || name.len().saturating_add(value_trimmed.len()) > MAX_COOKIE_BYTES_PER_COOKIE
    {
        return None;
    }

    let req_host_norm = req_host.trim_end_matches('.');
    let mut domain = req_host_norm.to_owned();
    let mut host_only = true;
    let mut path = default_path.to_owned();
    let mut secure = false;
    let mut max_age_expires: Option<SystemTime> = None;
    let mut date_expires: Option<SystemTime> = None;

    for attr in parts {
        let trimmed = attr.trim();
        if trimmed.is_empty() {
            continue;
        }
        let (k, v) = trimmed
            .split_once('=')
            .map(|(k, v)| (k.trim(), Some(v.trim())))
            .unwrap_or((trimmed, None));

        if k.eq_ignore_ascii_case("secure") {
            secure = true;
        } else if k.eq_ignore_ascii_case("domain")
            && let Some(dom) = v
        {
            if dom.is_empty() {
                // RFC 6265 §5.2.3: ignore empty Domain attribute (keep host-only).
                continue;
            }
            let norm = dom.trim_matches('.').to_ascii_lowercase();
            // Reject `Domain=` on IP-literal hosts (RFC 6265 §5.1.3) and bare single-label TLDs
            // (e.g., `Domain=com` or `Domain=com.`), and prevent cross-site cookie injection.
            if is_ip_literal(req_host_norm) || !norm.contains('.') {
                return None;
            }
            if !norm.is_empty()
                && (req_host_norm == norm
                    || (req_host_norm.len() > norm.len()
                        && req_host_norm.ends_with(&norm)
                        && req_host_norm.as_bytes()[req_host_norm.len() - norm.len() - 1] == b'.'))
            {
                domain = norm;
                host_only = false;
            } else {
                return None;
            }
        } else if k.eq_ignore_ascii_case("path")
            && let Some(p) = v
            && p.starts_with('/')
        {
            path = p.to_owned();
        } else if k.eq_ignore_ascii_case("max-age")
            && let Some(secs_str) = v
            && let Ok(secs) = secs_str.parse::<i64>()
        {
            max_age_expires = if secs <= 0 {
                Some(SystemTime::UNIX_EPOCH)
            } else {
                now.checked_add(Duration::from_secs(secs as u64))
            };
        } else if k.eq_ignore_ascii_case("expires")
            && let Some(date_str) = v
            && let Some(parsed) = parse_http_date(date_str)
        {
            date_expires = Some(parsed);
        }
    }

    // RFC 6265 §5.3: Max-Age takes precedence over Expires when both are present.
    let expires_at = max_age_expires.or(date_expires);

    Some(CookieEntry {
        name: name.to_owned(),
        value: SecretText::new(value_trimmed),
        domain,
        host_only,
        path,
        secure,
        expires_at,
    })
}

/// Parses HTTP-date formats defined by RFC 9110 §5.6.7 (IMF-fixdate, RFC 850, and `asctime`).
fn parse_http_date(raw: &str) -> Option<SystemTime> {
    let trimmed = raw.trim();
    // Format 1: IMF-fixdate ("Thu, 01 Jan 1970 00:00:00 GMT")
    // Format 2: RFC 850 ("Sunday, 06-Nov-94 08:49:37 GMT")
    if let Some((_, rest)) = trimmed.split_once(',') {
        let tokens: Vec<&str> = rest.split_whitespace().collect();
        if tokens.len() >= 4
            && let (Ok(day), Some(month), Ok(year), Some((h, m, s))) = (
                tokens[0].parse::<u32>(),
                parse_month(tokens[1]),
                tokens[2].parse::<i64>(),
                parse_hms(tokens[3]),
            )
        {
            return date_to_system_time(year, month, day, h, m, s);
        }
        if tokens.len() >= 2 {
            let date_parts: Vec<&str> = tokens[0].split('-').collect();
            if date_parts.len() == 3
                && let (Ok(day), Some(month), Ok(mut year), Some((h, m, s))) = (
                    date_parts[0].parse::<u32>(),
                    parse_month(date_parts[1]),
                    date_parts[2].parse::<i64>(),
                    parse_hms(tokens[1]),
                )
            {
                if year < 100 {
                    year += if year >= 70 { 1900 } else { 2000 };
                }
                return date_to_system_time(year, month, day, h, m, s);
            }
        }
        return None;
    }

    // Format 3: ANSI C asctime() — "Sun Nov  6 08:49:37 1994"
    let tokens: Vec<&str> = trimmed.split_whitespace().collect();
    if tokens.len() == 5
        && let (Some(month), Ok(day), Some((h, m, s)), Ok(year)) = (
            parse_month(tokens[1]),
            tokens[2].parse::<u32>(),
            parse_hms(tokens[3]),
            tokens[4].parse::<i64>(),
        )
    {
        return date_to_system_time(year, month, day, h, m, s);
    }

    None
}

fn parse_month(m: &str) -> Option<u32> {
    match m.to_ascii_lowercase().as_str() {
        "jan" => Some(1),
        "feb" => Some(2),
        "mar" => Some(3),
        "apr" => Some(4),
        "may" => Some(5),
        "jun" => Some(6),
        "jul" => Some(7),
        "aug" => Some(8),
        "sep" => Some(9),
        "oct" => Some(10),
        "nov" => Some(11),
        "dec" => Some(12),
        _ => None,
    }
}

fn parse_hms(raw: &str) -> Option<(u32, u32, u32)> {
    let mut parts = raw.split(':');
    let h: u32 = parts.next()?.parse().ok()?;
    let m: u32 = parts.next()?.parse().ok()?;
    let s: u32 = parts.next()?.parse().ok()?;
    if parts.next().is_some() || h > 23 || m > 59 || s > 60 {
        return None;
    }
    Some((h, m, s.min(59)))
}

/// Converts a UTC Gregorian date/time to [`SystemTime`] (clamping pre-1970 dates to `UNIX_EPOCH`).
fn date_to_system_time(
    year: i64,
    month: u32,
    day: u32,
    hour: u32,
    minute: u32,
    second: u32,
) -> Option<SystemTime> {
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    // Howard Hinnant's civil-to-days algorithm (days since 1970-01-01).
    let y = year - i64::from(month <= 2);
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let m_adj = i64::from(month) + if month > 2 { -3 } else { 9 };
    let doy = (153 * m_adj + 2) / 5 + i64::from(day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;

    let secs = days
        .checked_mul(86_400)?
        .checked_add(i64::from(hour) * 3_600 + i64::from(minute) * 60 + i64::from(second))?;
    if secs <= 0 {
        Some(SystemTime::UNIX_EPOCH)
    } else {
        SystemTime::UNIX_EPOCH.checked_add(Duration::from_secs(secs as u64))
    }
}
