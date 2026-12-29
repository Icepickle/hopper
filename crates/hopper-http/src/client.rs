//! Hyper-based [`hopper_core::HttpExecutor`] with per-phase timing telemetry and RFC 9110 redirects.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Instant;

use bytes::Bytes;
use hopper_core::{
    HttpError, HttpExecutionOptions, HttpExecutor, HttpMethod, HttpResponse, PreparedBody,
    PreparedHeader, PreparedHttpRequest, ProxyScheme, RedirectHop, ResolvedProxy, ResponseTimings,
    TlsInfo,
};
use http::header::{HeaderName, HeaderValue};
use http::{Method, Request, Uri, Version};
use http_body_util::{BodyExt as _, Full};
use hyper_util::rt::{TokioExecutor, TokioIo};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_rustls::rustls::ClientConfig;
use tokio_rustls::rustls::pki_types::ServerName;
use url::Url;

use crate::decompress::{
    DEFAULT_ACCEPT_ENCODING, MAX_DECOMPRESSED_BODY_BYTES, decompress_response_body_with_limit,
};
use crate::proxy::{
    connect_proxy_tcp, establish_http_connect_tunnel, establish_socks5_tunnel,
    proxy_basic_auth_header,
};
use crate::tls::{build_insecure_client_config, build_verified_client_config, extract_tls_info};

/// Real HTTP/1.1 & HTTP/2 executor implementing [`HttpExecutor`] over `hyper` + `tokio-rustls`.
#[derive(Debug, Clone)]
pub struct HyperHttpExecutor {
    verified_tls: Arc<ClientConfig>,
    insecure_tls: Arc<ClientConfig>,
    max_decompressed_bytes: usize,
    max_wire_body_bytes: usize,
}

impl HyperHttpExecutor {
    /// Initializes a new [`HyperHttpExecutor`], loading OS root certificates once.
    pub fn new() -> Result<Self, HttpError> {
        Ok(Self {
            verified_tls: build_verified_client_config()?,
            insecure_tls: build_insecure_client_config()?,
            max_decompressed_bytes: MAX_DECOMPRESSED_BODY_BYTES,
            max_wire_body_bytes: MAX_DECOMPRESSED_BODY_BYTES,
        })
    }

    /// Overrides the maximum decompressed response body size (in bytes) enforced against
    /// compressed responses (`gzip`, `deflate`, `br`).
    #[must_use]
    pub const fn with_max_decompressed_bytes(mut self, max_bytes: usize) -> Self {
        self.max_decompressed_bytes = max_bytes;
        self
    }

    /// Overrides the maximum raw wire response body size (in bytes) buffered into RAM before
    /// decompression.
    #[must_use]
    pub const fn with_max_wire_body_bytes(mut self, max_bytes: usize) -> Self {
        self.max_wire_body_bytes = max_bytes;
        self
    }

    async fn execute_with_redirects(
        &self,
        request: &PreparedHttpRequest,
    ) -> Result<HttpResponse, HttpError> {
        let options = *request.options();
        let proxy = request.proxy();
        let cookie_jar = request.cookie_jar();
        let cookie_jar_epoch = cookie_jar.map(|(col_id, jar)| jar.epoch(col_id));
        let overall_start = Instant::now();

        let mut current_url = Url::parse(request.url())
            .map_err(|err| HttpError::Transport(format!("invalid prepared URL: {err}")))?;
        let mut current_redacted_url = request.redacted_url().to_owned();
        let current_url_sensitive = request.is_url_sensitive();
        let (host_has_secret, path_has_secret) = classify_redacted_segments(&current_redacted_url);
        let mut current_method = request.method().clone();
        let mut current_headers: Vec<PreparedHeader> = request.headers().to_vec();
        let mut current_body: Option<Vec<u8>> =
            request.body().map(PreparedBody::bytes).map(<[u8]>::to_vec);
        let mut redirect_chain = Vec::new();

        loop {
            let mut hop_headers_owned;
            let hop_headers: &[PreparedHeader] = if let Some((col_id, jar)) = cookie_jar
                && !current_headers
                    .iter()
                    .any(|h| h.name().eq_ignore_ascii_case("cookie"))
                && let Some(cookie_header) = jar.cookie_header_for(col_id, current_url.as_str())
            {
                hop_headers_owned = current_headers.clone();
                hop_headers_owned.push(PreparedHeader::new("Cookie", cookie_header.expose(), true));
                &hop_headers_owned
            } else {
                &current_headers
            };

            let hop = self
                .execute_single_hop(
                    &current_method,
                    &current_url,
                    hop_headers,
                    current_body.as_deref(),
                    options,
                    proxy,
                    host_has_secret,
                )
                .await?;

            // Capture Set-Cookie on every hop (including 3xx redirects) using the real hop URL,
            // discarding stale responses if the jar was cleared/locked while the request ran.
            if let (Some((col_id, jar)), Some(epoch)) = (cookie_jar, cookie_jar_epoch) {
                jar.store_from_response_if_epoch(epoch, col_id, current_url.as_str(), &hop.headers);
            }

            if options.follow_redirects
                && is_redirect_status(hop.status)
                && let Some(location) = find_header_ignore_case(&hop.headers, "location")
            {
                if redirect_chain.len() >= options.max_redirects {
                    return Err(HttpError::TooManyRedirects {
                        max: options.max_redirects,
                    });
                }

                let next_url = current_url.join(location).map_err(|err| {
                    HttpError::InvalidResponse(format!("invalid redirect Location header: {err}"))
                })?;
                if !matches!(next_url.scheme(), "http" | "https") {
                    return Err(HttpError::InvalidResponse(format!(
                        "unsupported redirect scheme '{}'",
                        next_url.scheme()
                    )));
                }

                // RFC 9110: strip Authorization, Cookie, Host, and sensitive headers on
                // cross-origin redirects or https -> http downgrades.
                if is_cross_origin_or_downgrade(&current_url, &next_url) {
                    current_headers.retain(|header| {
                        !header.is_sensitive()
                            && !is_sensitive_redirect_header(header.name())
                            && !header.name().eq_ignore_ascii_case("host")
                    });
                }

                // RFC 9110 §15.4.4: 303 switches non-HEAD methods to GET; 301/302 switch POST to GET.
                let switch_to_get = (hop.status == 303
                    && !matches!(current_method, HttpMethod::Head))
                    || (matches!(hop.status, 301 | 302)
                        && matches!(current_method, HttpMethod::Post));
                if switch_to_get {
                    current_method = HttpMethod::Get;
                    current_body = None;
                    current_headers.retain(|header| {
                        !header.name().eq_ignore_ascii_case("content-type")
                            && !header.name().eq_ignore_ascii_case("content-length")
                    });
                }

                let next_redacted_url = sanitize_redirect_target_url(
                    &current_url,
                    &next_url,
                    current_url_sensitive,
                    host_has_secret,
                    path_has_secret,
                );
                redirect_chain.push(RedirectHop {
                    status: hop.status,
                    from_url: current_redacted_url,
                    to_url: next_redacted_url.clone(),
                    timings: hop.timings,
                });
                current_url = next_url;
                current_redacted_url = next_redacted_url;
                continue;
            }

            let mut final_timings = hop.timings;
            final_timings.total = overall_start.elapsed();

            return Ok(HttpResponse {
                status: hop.status,
                protocol: Some(hop.protocol),
                headers: hop.headers,
                body: hop.body,
                remote_addr: hop.remote_addr,
                tls_info: hop.tls_info,
                redirect_chain,
                timings: final_timings,
                decoded_content_encoding: hop.decoded_content_encoding,
                wire_body_len: hop.wire_body_len,
            });
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn execute_single_hop(
        &self,
        method: &HttpMethod,
        url: &Url,
        headers: &[PreparedHeader],
        body: Option<&[u8]>,
        options: HttpExecutionOptions,
        proxy: Option<&ResolvedProxy>,
        host_has_secret: bool,
    ) -> Result<HopOutcome, HttpError> {
        let hop_start = Instant::now();
        let host_header = url
            .host_str()
            .ok_or_else(|| HttpError::Transport("URL has no host".to_owned()))?;
        let connect_host = unbracketed_host(url)
            .ok_or_else(|| HttpError::Transport("URL has no host".to_owned()))?;
        let display_host = if host_has_secret {
            "[REDACTED]"
        } else {
            connect_host.as_str()
        };
        let port = url
            .port_or_known_default()
            .ok_or_else(|| HttpError::Transport("URL has no port".to_owned()))?;

        let active_proxy = proxy.filter(|p| !p.should_bypass(&connect_host, port));

        // Phase 1 & 2: DNS + TCP (direct or via HTTP/SOCKS5 proxy)
        let (tcp_stream, dns_elapsed, tcp_elapsed, http_proxy_plain_mode) =
            if let Some(p) = active_proxy {
                let tcp_start = Instant::now();
                let raw_stream = connect_proxy_tcp(p).await?;
                let (tunneled, plain_http_proxy) = match p.scheme {
                    ProxyScheme::Socks5 => (
                        establish_socks5_tunnel(raw_stream, p, &connect_host, port).await?,
                        false,
                    ),
                    ProxyScheme::Http if url.scheme() == "https" => (
                        establish_http_connect_tunnel(
                            raw_stream,
                            p,
                            &connect_host,
                            port,
                            host_has_secret,
                        )
                        .await?,
                        false,
                    ),
                    ProxyScheme::Http => (raw_stream, true),
                };
                (
                    tunneled,
                    std::time::Duration::ZERO,
                    tcp_start.elapsed(),
                    plain_http_proxy,
                )
            } else {
                let dns_start = Instant::now();
                let addrs: Vec<SocketAddr> = tokio::net::lookup_host((connect_host.as_str(), port))
                    .await
                    .map_err(|err| {
                        HttpError::Transport(format!(
                            "DNS lookup failed for '{display_host}:{port}': {err}"
                        ))
                    })?
                    .collect();
                let dns_elapsed = dns_start.elapsed();

                let tcp_start = Instant::now();
                let tcp_stream = connect_with_fallback(&addrs, display_host, port).await?;
                (tcp_stream, dns_elapsed, tcp_start.elapsed(), false)
            };
        let remote_addr = tcp_stream.peer_addr().ok().map(|addr| addr.to_string());

        // Phase 3: Optional TLS handshake + Phase 4/5 HTTP exchange
        let (
            status,
            protocol,
            resp_headers,
            resp_body,
            decoded_content_encoding,
            wire_body_len,
            tls_handshake,
            tls_info,
            ttfb,
            download,
        ) = if url.scheme() == "https" {
            let tls_cfg = if options.verify_tls {
                Arc::clone(&self.verified_tls)
            } else {
                Arc::clone(&self.insecure_tls)
            };
            let server_name = ServerName::try_from(connect_host.clone()).map_err(|err| {
                HttpError::Transport(format!("invalid TLS server name '{display_host}': {err}"))
            })?;

            let tls_start = Instant::now();
            let tls_stream = TlsConnector::from(tls_cfg)
                .connect(server_name, tcp_stream)
                .await
                .map_err(|err| {
                    HttpError::Transport(format!(
                        "TLS handshake failed for '{display_host}:{port}': {err}"
                    ))
                })?;
            let tls_elapsed = tls_start.elapsed();

            let info = extract_tls_info(tls_stream.get_ref().1);
            let use_h2 = info.alpn_protocol.as_deref() == Some("h2");
            let exchange = send_hyper_request(
                tls_stream,
                use_h2,
                false,
                None,
                method,
                url,
                host_header,
                port,
                headers,
                body,
                options.follow_redirects,
                self.max_wire_body_bytes,
                self.max_decompressed_bytes,
            )
            .await?;

            (
                exchange.status,
                exchange.protocol,
                exchange.headers,
                exchange.body,
                exchange.decoded_content_encoding,
                exchange.wire_body_len,
                Some(tls_elapsed),
                Some(info),
                exchange.ttfb,
                exchange.download,
            )
        } else {
            let proxy_auth = if http_proxy_plain_mode {
                active_proxy.and_then(proxy_basic_auth_header)
            } else {
                None
            };
            let exchange = send_hyper_request(
                tcp_stream,
                false,
                http_proxy_plain_mode,
                proxy_auth.as_deref().map(String::as_str),
                method,
                url,
                host_header,
                port,
                headers,
                body,
                options.follow_redirects,
                self.max_wire_body_bytes,
                self.max_decompressed_bytes,
            )
            .await?;

            (
                exchange.status,
                exchange.protocol,
                exchange.headers,
                exchange.body,
                exchange.decoded_content_encoding,
                exchange.wire_body_len,
                None,
                None,
                exchange.ttfb,
                exchange.download,
            )
        };

        Ok(HopOutcome {
            status,
            protocol,
            headers: resp_headers,
            body: resp_body,
            decoded_content_encoding,
            wire_body_len,
            remote_addr,
            tls_info,
            timings: ResponseTimings {
                dns: Some(dns_elapsed),
                tcp_connect: Some(tcp_elapsed),
                tls_handshake,
                ttfb: Some(ttfb),
                download: Some(download),
                total: hop_start.elapsed(),
            },
        })
    }
}

impl HttpExecutor for HyperHttpExecutor {
    async fn execute(&self, request: &PreparedHttpRequest) -> Result<HttpResponse, HttpError> {
        tokio::time::timeout(
            request.options().timeout,
            self.execute_with_redirects(request),
        )
        .await
        .map_err(|_| HttpError::Timeout)?
    }
}

struct HopOutcome {
    status: u16,
    protocol: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
    decoded_content_encoding: Option<String>,
    wire_body_len: Option<usize>,
    remote_addr: Option<String>,
    tls_info: Option<TlsInfo>,
    timings: ResponseTimings,
}

struct ExchangeResult {
    status: u16,
    protocol: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
    decoded_content_encoding: Option<String>,
    wire_body_len: Option<usize>,
    ttfb: std::time::Duration,
    download: std::time::Duration,
}

#[allow(clippy::too_many_arguments)]
async fn send_hyper_request<S>(
    stream: S,
    use_h2: bool,
    use_absolute_uri: bool,
    proxy_auth_header: Option<&str>,
    method: &HttpMethod,
    url: &Url,
    host: &str,
    port: u16,
    headers: &[PreparedHeader],
    body: Option<&[u8]>,
    follow_redirects: bool,
    max_wire_body_bytes: usize,
    max_decompressed_bytes: usize,
) -> Result<ExchangeResult, HttpError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let req = build_http_request(
        use_h2,
        use_absolute_uri,
        proxy_auth_header,
        method,
        url,
        host,
        port,
        headers,
        body,
    )?;
    let io = TokioIo::new(stream);

    let ttfb_start = Instant::now();
    let response = if use_h2 {
        let (mut sender, conn) = hyper::client::conn::http2::handshake(TokioExecutor::new(), io)
            .await
            .map_err(|err| HttpError::Transport(format!("HTTP/2 handshake failed: {err}")))?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        sender
            .send_request(req)
            .await
            .map_err(|err| HttpError::Transport(format!("HTTP/2 request failed: {err}")))?
    } else {
        let (mut sender, conn) = hyper::client::conn::http1::handshake(io)
            .await
            .map_err(|err| HttpError::Transport(format!("HTTP/1.1 handshake failed: {err}")))?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        sender
            .send_request(req)
            .await
            .map_err(|err| HttpError::Transport(format!("HTTP/1.1 request failed: {err}")))?
    };
    let ttfb = ttfb_start.elapsed();

    let status = response.status().as_u16();
    let protocol = format_http_version(response.version());
    let resp_headers: Vec<(String, String)> = response
        .headers()
        .iter()
        .map(|(name, val)| {
            (
                name.as_str().to_owned(),
                String::from_utf8_lossy(val.as_bytes()).into_owned(),
            )
        })
        .collect();

    let will_follow_redirect = follow_redirects
        && is_redirect_status(status)
        && find_header_ignore_case(&resp_headers, "location").is_some();

    let download_start = Instant::now();
    let (body, decoded_content_encoding, wire_body_len) = if matches!(method, HttpMethod::Head)
        || will_follow_redirect
    {
        // Skip buffering discarded redirect or HEAD bodies to prevent unnecessary RAM spikes.
        drop(response);
        (Vec::new(), None, None)
    } else {
        let raw_body = read_body_bounded(response.into_body(), max_wire_body_bytes).await?;
        let decoded =
            decompress_response_body_with_limit(&resp_headers, raw_body, max_decompressed_bytes)?;
        (decoded.body, decoded.decoded_encoding, decoded.wire_len)
    };
    let download = download_start.elapsed();

    Ok(ExchangeResult {
        status,
        protocol,
        headers: resp_headers,
        body,
        decoded_content_encoding,
        wire_body_len,
        ttfb,
        download,
    })
}

#[allow(clippy::too_many_arguments)]
fn build_http_request(
    use_h2: bool,
    use_absolute_uri: bool,
    proxy_auth_header: Option<&str>,
    method: &HttpMethod,
    url: &Url,
    host: &str,
    port: u16,
    headers: &[PreparedHeader],
    body: Option<&[u8]>,
) -> Result<Request<Full<Bytes>>, HttpError> {
    let hyper_method = convert_method(method)?;
    let uri_str = if use_h2 || use_absolute_uri {
        let mut abs_url = url.clone();
        abs_url.set_fragment(None);
        // RFC 9110 §4.2.4 / RFC 9113 §8.3.1: never transmit userinfo inside :authority or proxy URI.
        let _ = abs_url.set_username("");
        let _ = abs_url.set_password(None);
        abs_url.to_string()
    } else {
        match url.query() {
            Some(q) => format!("{}?{q}", url.path()),
            None => url.path().to_owned(),
        }
    };
    let uri: Uri = uri_str
        .parse()
        .map_err(|err| HttpError::Transport(format!("invalid request URI: {err}")))?;

    let mut builder = Request::builder().method(hyper_method).uri(uri);

    let has_host_header = headers
        .iter()
        .any(|h| h.name().eq_ignore_ascii_case("host"));
    if !use_h2 && !has_host_header {
        let is_default_port =
            (url.scheme() == "http" && port == 80) || (url.scheme() == "https" && port == 443);
        let host_value = if is_default_port {
            host.to_owned()
        } else {
            format!("{host}:{port}")
        };
        builder = builder.header(http::header::HOST, host_value);
    }

    for header in headers {
        if use_h2 && is_forbidden_h2_header(header.name()) {
            continue;
        }
        let name = HeaderName::from_bytes(header.name().as_bytes())
            .map_err(|err| HttpError::Transport(format!("invalid header name: {err}")))?;
        let value = HeaderValue::from_bytes(header.value().as_bytes())
            .map_err(|err| HttpError::Transport(format!("invalid header value: {err}")))?;
        builder = builder.header(name, value);
    }

    if let Some(proxy_auth) = proxy_auth_header
        && !headers
            .iter()
            .any(|h| h.name().eq_ignore_ascii_case("proxy-authorization"))
    {
        builder = builder.header(http::header::PROXY_AUTHORIZATION, proxy_auth);
    }

    let has_accept_encoding = headers
        .iter()
        .any(|h| h.name().eq_ignore_ascii_case("accept-encoding"));
    if !has_accept_encoding {
        builder = builder.header(http::header::ACCEPT_ENCODING, DEFAULT_ACCEPT_ENCODING);
    }

    let payload = match body {
        Some(bytes) => Full::new(Bytes::copy_from_slice(bytes)),
        None => Full::new(Bytes::new()),
    };

    builder
        .body(payload)
        .map_err(|err| HttpError::Transport(format!("failed building HTTP request: {err}")))
}

async fn read_body_bounded(
    mut incoming: hyper::body::Incoming,
    max_bytes: usize,
) -> Result<Vec<u8>, HttpError> {
    let mut out = Vec::new();
    while let Some(frame_res) = incoming.frame().await {
        let frame = frame_res.map_err(|err| {
            HttpError::InvalidResponse(format!("failed reading response body: {err}"))
        })?;
        if let Some(chunk) = frame.data_ref() {
            let new_len = out.len().saturating_add(chunk.len());
            if new_len > max_bytes {
                return Err(HttpError::InvalidResponse(format!(
                    "response body exceeded wire size limit of {max_bytes} bytes"
                )));
            }
            out.extend_from_slice(chunk);
        }
    }
    Ok(out)
}

fn unbracketed_host(url: &Url) -> Option<String> {
    match url.host()? {
        url::Host::Domain(domain) => Some(domain.to_owned()),
        url::Host::Ipv4(ip) => Some(ip.to_string()),
        url::Host::Ipv6(ip) => Some(ip.to_string()),
    }
}

async fn connect_with_fallback(
    addrs: &[SocketAddr],
    host: &str,
    port: u16,
) -> Result<TcpStream, HttpError> {
    if addrs.is_empty() {
        return Err(HttpError::Transport(format!(
            "no addresses resolved for '{host}:{port}'"
        )));
    }
    let mut last_err: Option<String> = None;
    let multi = addrs.len() > 1;
    for &addr in addrs {
        if multi {
            match tokio::time::timeout(std::time::Duration::from_secs(3), TcpStream::connect(addr))
                .await
            {
                Ok(Ok(stream)) => return Ok(stream),
                Ok(Err(err)) => last_err = Some(err.to_string()),
                Err(_) => last_err = Some("per-address TCP connect timed out".to_owned()),
            }
        } else {
            match TcpStream::connect(addr).await {
                Ok(stream) => return Ok(stream),
                Err(err) => last_err = Some(err.to_string()),
            }
        }
    }
    Err(HttpError::Transport(format!(
        "TCP connect failed for '{host}:{port}': {}",
        last_err.unwrap_or_else(|| "no reachable address".to_owned())
    )))
}

/// Determines whether the host or path portion of a redacted URL contains `[REDACTED]`.
fn classify_redacted_segments(redacted_url: &str) -> (bool, bool) {
    let Some((_, rest)) = redacted_url.split_once("://") else {
        return (false, redacted_url.contains("[REDACTED]"));
    };
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    let host_part = match authority.rfind('@') {
        Some(idx) => &authority[idx + 1..],
        None => authority,
    };
    let after_authority = &rest[authority_end..];
    let path_end = after_authority
        .find(['?', '#'])
        .unwrap_or(after_authority.len());
    let path_part = &after_authority[..path_end];

    (
        host_part.contains("[REDACTED]"),
        path_part.contains("[REDACTED]"),
    )
}

/// Sanitizes redirect target URLs recorded in redirect telemetry so URL userinfo, sensitive
/// hosts, sensitive paths, and sensitive query strings never leak into `Debug`, UI traces, or logs.
fn sanitize_redirect_target_url(
    from_url: &Url,
    next_url: &Url,
    request_url_sensitive: bool,
    host_has_secret: bool,
    path_has_secret: bool,
) -> String {
    let mut sanitized = next_url.clone();
    let redacted_userinfo = !sanitized.username().is_empty() || sanitized.password().is_some();
    if !sanitized.username().is_empty() {
        let _ = sanitized.set_username("[REDACTED]");
    }
    if sanitized.password().is_some() {
        let _ = sanitized.set_password(Some("[REDACTED]"));
    }

    let redact_query = request_url_sensitive && sanitized.query().is_some();
    if redact_query {
        sanitized.set_query(None);
    }

    let redact_path = path_has_secret && sanitized.path() != "/";
    if redact_path {
        sanitized.set_path("/[REDACTED]");
    }

    let mut rendered = sanitized.to_string();
    if redacted_userinfo {
        rendered = rendered.replace("%5BREDACTED%5D", "[REDACTED]");
    }
    if redact_path {
        rendered = rendered.replace("/%5BREDACTED%5D", "/[REDACTED]");
    }
    if host_has_secret
        && next_url.host_str() == from_url.host_str()
        && let Some(host) = next_url.host_str()
        && let Some((scheme, rest)) = rendered.split_once("://")
    {
        let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        let (authority, tail) = rest.split_at(authority_end);
        let replaced_authority = if let Some(at_idx) = authority.rfind('@') {
            let (userinfo_and_at, host_and_port) = authority.split_at(at_idx + 1);
            format!(
                "{userinfo_and_at}{}",
                host_and_port.replacen(host, "[REDACTED]", 1)
            )
        } else {
            authority.replacen(host, "[REDACTED]", 1)
        };
        rendered = format!("{scheme}://{replaced_authority}{tail}");
    }
    if redact_query {
        if let Some((head, frag)) = rendered.split_once('#') {
            rendered = format!("{head}?[REDACTED]#{frag}");
        } else {
            rendered.push_str("?[REDACTED]");
        }
    }
    rendered
}

/// RFC 9113 §8.2.2 forbids connection-specific headers on HTTP/2; `Host` is superseded by `:authority`.
fn is_forbidden_h2_header(name: &str) -> bool {
    name.eq_ignore_ascii_case("connection")
        || name.eq_ignore_ascii_case("keep-alive")
        || name.eq_ignore_ascii_case("proxy-connection")
        || name.eq_ignore_ascii_case("transfer-encoding")
        || name.eq_ignore_ascii_case("upgrade")
        || name.eq_ignore_ascii_case("host")
}

fn convert_method(method: &HttpMethod) -> Result<Method, HttpError> {
    let raw = method.as_str();
    Method::from_bytes(raw.as_bytes())
        .map_err(|err| HttpError::Transport(format!("invalid HTTP method '{raw}': {err}")))
}

fn format_http_version(version: Version) -> String {
    match version {
        Version::HTTP_09 => "HTTP/0.9".to_owned(),
        Version::HTTP_10 => "HTTP/1.0".to_owned(),
        Version::HTTP_11 => "HTTP/1.1".to_owned(),
        Version::HTTP_2 => "HTTP/2".to_owned(),
        Version::HTTP_3 => "HTTP/3".to_owned(),
        other => format!("{other:?}"),
    }
}

const fn is_redirect_status(status: u16) -> bool {
    matches!(status, 301 | 302 | 303 | 307 | 308)
}

fn find_header_ignore_case<'a>(headers: &'a [(String, String)], target: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(target))
        .map(|(_, v)| v.as_str())
}

fn is_cross_origin_or_downgrade(from: &Url, to: &Url) -> bool {
    let same_origin = from.scheme() == to.scheme()
        && from.host_str() == to.host_str()
        && from.port_or_known_default() == to.port_or_known_default();
    let downgraded = from.scheme() == "https" && to.scheme() != "https";
    !same_origin || downgraded
}

fn is_sensitive_redirect_header(name: &str) -> bool {
    name.eq_ignore_ascii_case("authorization")
        || name.eq_ignore_ascii_case("proxy-authorization")
        || name.eq_ignore_ascii_case("cookie")
}

#[cfg(test)]
mod tests {
    use tokio::net::TcpListener;

    use super::*;

    #[tokio::test]
    async fn unbracketed_host_and_multi_address_fallback_work_cleanly() {
        // Arrange
        let ipv6_url = Url::parse("http://[::1]:8080/ping").expect("valid ipv6 url");
        let dead_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let dead_addr = dead_listener.local_addr().expect("dead addr");
        drop(dead_listener);

        let live_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind live");
        let live_addr = live_listener.local_addr().expect("live addr");
        tokio::spawn(async move {
            let _ = live_listener.accept().await;
        });

        // Act
        let host = unbracketed_host(&ipv6_url).expect("unbracketed host");
        let tls_name = ServerName::try_from(host.clone());
        let stream = connect_with_fallback(&[dead_addr, live_addr], "localhost", live_addr.port())
            .await
            .expect("fallback should connect to second address");

        // Assert
        assert_eq!(host, "::1");
        assert!(tls_name.is_ok());
        assert_eq!(stream.peer_addr().expect("peer"), live_addr);
    }

    #[test]
    fn sanitize_redirect_target_url_redacts_secret_host_without_mangling_userinfo() {
        // Arrange
        let from = Url::parse("https://u:p@ed.internal/start").expect("from");
        let next = Url::parse("https://u:p@ed.internal/next?token=secret").expect("next");

        // Act
        let rendered = sanitize_redirect_target_url(&from, &next, true, true, false);

        // Assert
        assert_eq!(
            rendered,
            "https://[REDACTED]:[REDACTED]@[REDACTED]/next?[REDACTED]"
        );
        assert!(!rendered.contains("ed.internal"));
        assert!(!rendered.contains("token=secret"));
    }

    #[tokio::test]
    async fn connect_with_fallback_uses_redacted_display_host_on_failure() {
        // Arrange
        let dead_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let dead_addr = dead_listener.local_addr().expect("dead addr");
        drop(dead_listener);

        // Act
        let err = connect_with_fallback(&[dead_addr], "[REDACTED]", dead_addr.port())
            .await
            .expect_err("connect should fail");

        // Assert
        let msg = err.to_string();
        assert!(msg.contains("[REDACTED]"), "got: {msg}");
    }
}
