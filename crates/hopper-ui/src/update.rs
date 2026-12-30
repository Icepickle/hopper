//! Opt-in, user-triggered release update check against GitHub Releases.
//!
//! Hopper never checks for updates automatically at startup; [`check_latest_release`] is only
//! invoked when the user explicitly clicks "Check for Updates".

use std::cmp::Ordering;

use hopper_core::{
    ApiRequest, HttpExecutor, HttpMethod, KeyValueEntry, OptionValue, RequestOptionsOverrides,
    ResolvedAuth, ResolvedEnvironment, ResolvedProxy, prepare_request_with_options,
};
use serde::Deserialize;

/// Current Hopper package version compiled into this binary.
///
/// Release builds may override `CARGO_PKG_VERSION` at compile time via `HOPPER_VERSION`
/// (e.g., `0.1.3` stripped from a Git tag `v0.1.3`).
pub const CURRENT_VERSION: &str = match option_env!("HOPPER_VERSION") {
    Some(version) if !version.is_empty() => version,
    _ => env!("CARGO_PKG_VERSION"),
};

/// Public GitHub Releases page URL shown as fallback or manual link.
pub const GITHUB_RELEASES_PAGE_URL: &str = "https://github.com/Icepickle/hopper/releases";

/// GitHub REST API endpoint queried only when the user manually clicks "Check for Updates".
pub const GITHUB_LATEST_RELEASE_API_URL: &str =
    "https://api.github.com/repos/Icepickle/hopper/releases/latest";

const ALLOWED_RELEASE_URL_PREFIX: &str = "https://github.com/Icepickle/hopper/releases";

/// Outcome of a manual GitHub Releases check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpdateCheckStatus {
    /// A newer semantic version tag is published on GitHub Releases.
    UpdateAvailable {
        current_version: String,
        latest_tag: String,
        release_name: Option<String>,
        release_url: String,
    },
    /// The running binary matches or is newer than the latest published release.
    UpToDate {
        current_version: String,
        latest_tag: String,
        release_url: String,
    },
    /// No stable release has been published yet (GitHub returned 404).
    NoReleasesYet {
        current_version: String,
        releases_url: String,
    },
}

#[derive(Debug, Deserialize)]
struct GitHubReleasePayload {
    tag_name: String,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    html_url: Option<String>,
}

/// Queries GitHub Releases once via `executor` (using the user's configured `proxy`, if any) and
/// compares the published release tag against [`CURRENT_VERSION`].
pub async fn check_latest_release<E: HttpExecutor>(
    executor: &E,
    proxy: Option<ResolvedProxy>,
) -> Result<UpdateCheckStatus, String> {
    let mut request = ApiRequest::new(
        "Check Updates",
        HttpMethod::Get,
        GITHUB_LATEST_RELEASE_API_URL,
    )
    .map_err(|err| format!("Failed to construct update request: {err}"))?;
    request.add_header(KeyValueEntry::new("Accept", "application/vnd.github+json"));
    request.add_header(KeyValueEntry::new("X-GitHub-Api-Version", "2022-11-28"));
    request.add_header(KeyValueEntry::new(
        "User-Agent",
        format!("Hopper/{CURRENT_VERSION}"),
    ));

    let opts = RequestOptionsOverrides {
        timeout_ms: Some(OptionValue::Literal(10_000)),
        verify_tls: Some(OptionValue::Literal(true)),
        follow_redirects: Some(OptionValue::Literal(true)),
        max_redirects: Some(OptionValue::Literal(5)),
    };
    let env = ResolvedEnvironment::default();
    let mut prepared = prepare_request_with_options(&request, &env, &ResolvedAuth::None, &[&opts])
        .map_err(|issues| format!("Update request validation failed: {issues:?}"))?;
    prepared.set_proxy(proxy);

    let response = executor
        .execute(&prepared)
        .await
        .map_err(|err| format!("Could not reach GitHub Releases: {err}"))?;

    if response
        .redirect_chain
        .iter()
        .any(|hop| !hop.to_url.starts_with("https://"))
    {
        return Err("Refused non-HTTPS redirect during update check.".to_owned());
    }

    parse_github_latest_release(CURRENT_VERSION, response.status, &response.body)
}

/// Parses a GitHub `/releases/latest` HTTP response and compares it against `current_version`.
pub fn parse_github_latest_release(
    current_version: &str,
    status: u16,
    body: &[u8],
) -> Result<UpdateCheckStatus, String> {
    if status == 404 {
        return Ok(UpdateCheckStatus::NoReleasesYet {
            current_version: current_version.to_owned(),
            releases_url: GITHUB_RELEASES_PAGE_URL.to_owned(),
        });
    }
    if status == 403 || status == 429 {
        return Err(
            "GitHub API rate limit reached. Try again later or open the Releases page manually."
                .to_owned(),
        );
    }
    if !(200..300).contains(&status) {
        return Err(format!("GitHub Releases returned HTTP {status}."));
    }

    let payload: GitHubReleasePayload = serde_json::from_slice(body)
        .map_err(|err| format!("Failed to parse GitHub Releases response: {err}"))?;
    let latest_tag = payload.tag_name.trim().to_owned();
    if latest_tag.is_empty() {
        return Err("GitHub Releases response had an empty tag_name.".to_owned());
    }

    let release_url = sanitize_release_url(payload.html_url.as_deref());
    let release_name = payload
        .name
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());

    if is_newer_version(current_version, &latest_tag)? {
        Ok(UpdateCheckStatus::UpdateAvailable {
            current_version: current_version.to_owned(),
            latest_tag,
            release_name,
            release_url,
        })
    } else {
        Ok(UpdateCheckStatus::UpToDate {
            current_version: current_version.to_owned(),
            latest_tag,
            release_url,
        })
    }
}

/// Opens a validated Hopper GitHub release URL in the operating system's default browser without
/// invoking a shell.
pub fn open_release_url_in_browser(raw_url: &str) -> Result<(), String> {
    let parsed = url::Url::parse(raw_url).map_err(|err| format!("Invalid release URL: {err}"))?;
    if parsed.scheme() != "https" || !parsed.as_str().starts_with(ALLOWED_RELEASE_URL_PREFIX) {
        return Err(
            "Refused to open unexpected release URL outside Hopper's repository.".to_owned(),
        );
    }
    let url_str = parsed.as_str();

    #[cfg(target_os = "linux")]
    let spawn_res = std::process::Command::new("xdg-open").arg(url_str).spawn();

    #[cfg(target_os = "windows")]
    let spawn_res = std::process::Command::new("rundll32")
        .args(["url.dll,FileProtocolHandler", url_str])
        .spawn();

    #[cfg(target_os = "macos")]
    let spawn_res = std::process::Command::new("open").arg(url_str).spawn();

    #[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
    let spawn_res: std::io::Result<std::process::Child> = Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "unsupported platform",
    ));

    #[cfg(unix)]
    {
        let mut child = spawn_res.map_err(|err| {
            format!("Could not launch default browser ({err}). Use Copy Link instead.")
        })?;
        // Reap the launcher helper in the background so it does not remain a <defunct> zombie.
        std::thread::spawn(move || {
            let _ = child.wait();
        });
        Ok(())
    }

    #[cfg(not(unix))]
    {
        spawn_res.map(|_| ()).map_err(|err| {
            format!("Could not launch default browser ({err}). Use Copy Link instead.")
        })
    }
}

fn sanitize_release_url(candidate: Option<&str>) -> String {
    let Some(raw) = candidate.map(str::trim).filter(|s| !s.is_empty()) else {
        return GITHUB_RELEASES_PAGE_URL.to_owned();
    };
    match url::Url::parse(raw) {
        Ok(parsed)
            if parsed.scheme() == "https"
                && parsed.as_str().starts_with(ALLOWED_RELEASE_URL_PREFIX) =>
        {
            parsed.into()
        }
        _ => GITHUB_RELEASES_PAGE_URL.to_owned(),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedSemver {
    major: u64,
    minor: u64,
    patch: u64,
    pre: Option<String>,
}

impl Ord for ParsedSemver {
    fn cmp(&self, other: &Self) -> Ordering {
        (self.major, self.minor, self.patch)
            .cmp(&(other.major, other.minor, other.patch))
            .then_with(|| match (&self.pre, &other.pre) {
                (None, None) => Ordering::Equal,
                (None, Some(_)) => Ordering::Greater, // 0.2.0 > 0.2.0-alpha.1
                (Some(_), None) => Ordering::Less,
                (Some(a), Some(b)) => compare_prerelease(a, b),
            })
    }
}

/// Compares SemVer 2.0.0 §11.4 dot-separated pre-release identifiers:
/// numeric identifiers compare numerically and have lower precedence than alphanumeric ones,
/// and shorter identifier lists have lower precedence when all preceding identifiers match.
fn compare_prerelease(a: &str, b: &str) -> Ordering {
    let mut ia = a.split('.');
    let mut ib = b.split('.');
    loop {
        match (ia.next(), ib.next()) {
            (None, None) => return Ordering::Equal,
            (None, Some(_)) => return Ordering::Less,
            (Some(_), None) => return Ordering::Greater,
            (Some(sa), Some(sb)) => {
                let ord = match (sa.parse::<u64>(), sb.parse::<u64>()) {
                    (Ok(na), Ok(nb)) => na.cmp(&nb),
                    (Ok(_), Err(_)) => Ordering::Less,
                    (Err(_), Ok(_)) => Ordering::Greater,
                    (Err(_), Err(_)) => sa.cmp(sb),
                };
                if ord != Ordering::Equal {
                    return ord;
                }
            }
        }
    }
}

impl PartialOrd for ParsedSemver {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

fn parse_semver_tag(raw: &str) -> Result<ParsedSemver, String> {
    let trimmed = raw.trim();
    let without_v = trimmed
        .strip_prefix('v')
        .or_else(|| trimmed.strip_prefix('V'))
        .unwrap_or(trimmed);
    let without_build = without_v.split('+').next().unwrap_or(without_v);
    let (core, pre) = match without_build.split_once('-') {
        Some((c, p)) if !p.is_empty() => (c, Some(p.to_owned())),
        _ => (without_build, None),
    };
    let mut parts = core.split('.');
    let major = parts
        .next()
        .and_then(|s| s.parse::<u64>().ok())
        .ok_or_else(|| format!("Unsupported version tag '{raw}'"))?;
    let minor = parts
        .next()
        .and_then(|s| s.parse::<u64>().ok())
        .ok_or_else(|| format!("Unsupported version tag '{raw}'"))?;
    let patch = parts
        .next()
        .and_then(|s| s.parse::<u64>().ok())
        .ok_or_else(|| format!("Unsupported version tag '{raw}'"))?;
    if parts.next().is_some() {
        return Err(format!("Unsupported version tag '{raw}'"));
    }
    Ok(ParsedSemver {
        major,
        minor,
        patch,
        pre,
    })
}

/// Returns `true` when `candidate` represents a strictly newer semantic version than `current`.
pub fn is_newer_version(current: &str, candidate: &str) -> Result<bool, String> {
    let cur = parse_semver_tag(current)?;
    let cand = parse_semver_tag(candidate)?;
    Ok(cand > cur)
}

#[cfg(test)]
mod tests {
    use hopper_core::{HttpResponse, MockHttpExecutor, ResponseTimings};

    use super::*;

    #[test]
    fn is_newer_version_compares_semver_tags_and_prereleases() {
        // Arrange & Act & Assert
        assert!(is_newer_version("0.1.0", "v0.1.1").expect("patch bump"));
        assert!(is_newer_version("0.1.1", "v0.2.0").expect("minor bump"));
        assert!(is_newer_version("0.9.9", "v1.0.0").expect("major bump"));
        assert!(is_newer_version("0.2.0-alpha.1", "v0.2.0").expect("stable beats prerelease"));
        assert!(
            is_newer_version("0.2.0-alpha.2", "v0.2.0-alpha.10")
                .expect("numeric prerelease ordering")
        );
        assert!(is_newer_version("0.2.0-rc.9", "v0.2.0-rc.10").expect("rc numeric ordering"));
        assert!(is_newer_version("0.2.0-1", "v0.2.0-alpha").expect("numeric < alphanumeric"));
        assert!(is_newer_version("0.2.0-alpha", "v0.2.0-alpha.1").expect("shorter < longer"));
        assert!(!is_newer_version("0.2.0", "v0.2.0").expect("equal"));
        assert!(!is_newer_version("0.2.0", "v0.1.9").expect("older"));
        assert!(!is_newer_version("0.2.0", "v0.2.0-rc.1").expect("prerelease older than stable"));
        assert!(!is_newer_version("0.2.0-alpha.10", "v0.2.0-alpha.2").expect("10 > 2"));
        assert!(is_newer_version("0.1.0", "not-a-version").is_err());
    }

    #[test]
    fn parse_github_latest_release_handles_update_uptodate_404_and_untrusted_url() {
        // Arrange
        let newer_json = br#"{
            "tag_name": "v0.2.0",
            "name": "Hopper v0.2.0",
            "html_url": "https://github.com/Icepickle/hopper/releases/tag/v0.2.0"
        }"#;
        let evil_url_json = br#"{
            "tag_name": "v0.2.0",
            "html_url": "https://evil.example.com/phishing"
        }"#;

        // Act
        let update = parse_github_latest_release("0.1.0", 200, newer_json).expect("update");
        let up_to_date = parse_github_latest_release("0.2.0", 200, newer_json).expect("up to date");
        let no_release = parse_github_latest_release("0.1.0", 404, b"{}").expect("404");
        let rate_limited = parse_github_latest_release("0.1.0", 403, b"{}");
        let sanitized =
            parse_github_latest_release("0.1.0", 200, evil_url_json).expect("sanitized");

        // Assert
        assert_eq!(
            update,
            UpdateCheckStatus::UpdateAvailable {
                current_version: "0.1.0".to_owned(),
                latest_tag: "v0.2.0".to_owned(),
                release_name: Some("Hopper v0.2.0".to_owned()),
                release_url: "https://github.com/Icepickle/hopper/releases/tag/v0.2.0".to_owned(),
            }
        );
        assert!(matches!(up_to_date, UpdateCheckStatus::UpToDate { .. }));
        assert!(matches!(
            no_release,
            UpdateCheckStatus::NoReleasesYet { .. }
        ));
        assert!(rate_limited.is_err());
        assert_eq!(
            sanitized,
            UpdateCheckStatus::UpdateAvailable {
                current_version: "0.1.0".to_owned(),
                latest_tag: "v0.2.0".to_owned(),
                release_name: None,
                release_url: GITHUB_RELEASES_PAGE_URL.to_owned(),
            }
        );
    }

    #[tokio::test]
    async fn check_latest_release_queries_github_endpoint_via_http_executor() {
        // Arrange
        let mock = MockHttpExecutor::new();
        mock.push_response(Ok(HttpResponse {
            status: 200,
            headers: vec![("content-type".to_owned(), "application/json".to_owned())],
            body: br#"{"tag_name":"v9.9.9","html_url":"https://github.com/Icepickle/hopper/releases/tag/v9.9.9"}"#.to_vec(),
            timings: ResponseTimings::default(),
            remote_addr: None,
            protocol: Some("HTTP/2".to_owned()),
            tls_info: None,
            redirect_chain: Vec::new(),
            decoded_content_encoding: None,
            wire_body_len: None,
        }));

        // Act
        let status = check_latest_release(&mock, None)
            .await
            .expect("update check should succeed");
        let recorded = mock.recorded_requests();

        // Assert
        assert_eq!(recorded.len(), 1);
        assert_eq!(recorded[0].url(), GITHUB_LATEST_RELEASE_API_URL);
        assert!(matches!(
            status,
            UpdateCheckStatus::UpdateAvailable { latest_tag, .. } if latest_tag == "v9.9.9"
        ));
    }

    #[tokio::test]
    async fn check_latest_release_rejects_https_to_http_redirect_downgrade() {
        // Arrange
        let mock = MockHttpExecutor::new();
        mock.push_response(Ok(HttpResponse {
            status: 200,
            headers: vec![("content-type".to_owned(), "application/json".to_owned())],
            body: br#"{"tag_name":"v9.9.9","html_url":"https://github.com/Icepickle/hopper/releases/tag/v9.9.9"}"#.to_vec(),
            timings: ResponseTimings::default(),
            remote_addr: None,
            protocol: Some("HTTP/1.1".to_owned()),
            tls_info: None,
            redirect_chain: vec![hopper_core::RedirectHop {
                status: 302,
                from_url: GITHUB_LATEST_RELEASE_API_URL.to_owned(),
                to_url: "http://insecure.example.com/latest".to_owned(),
                timings: ResponseTimings::default(),
            }],
            decoded_content_encoding: None,
            wire_body_len: None,
        }));

        // Act
        let err = check_latest_release(&mock, None)
            .await
            .expect_err("non-HTTPS redirect must be rejected");

        // Assert
        assert!(err.contains("non-HTTPS redirect"), "got: {err}");
    }
}
