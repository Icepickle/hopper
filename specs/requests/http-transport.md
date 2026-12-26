# Feature: Hyper HTTP/HTTPS Transport Executor

**Area:** requests  
**Status:** Active

## Context

`HyperHttpExecutor` in `hopper-http` implements `hopper_core::HttpExecutor` using `hyper` + `tokio-rustls` with a custom timed connection pipeline. It measures per-phase timings (`dns`, `tcp_connect`, `tls_handshake`, `ttfb`, `download`, `total`), captures protocol/TLS/remote-address telemetry, enforces request timeouts, and follows RFC 9110 redirect rules including cross-origin sensitive-header stripping.

## Scenarios

### HTTP-001: Executes HTTP requests and reports status, headers, body, protocol, remote address, and phase timings

- **Given** a local loopback HTTP server echoing method, headers, query params, and JSON body
- **When** `HyperHttpExecutor::execute` sends a `POST` request prepared by `hopper-core`
- **Then** the response contains status `200`, echoed headers and body, `protocol = "HTTP/1.1"`, a populated `remote_addr`, and `dns`, `tcp_connect`, `ttfb`, `download`, and `total` timings (`tls_handshake = None`)

### HTTP-002: Redirects are not followed by default and follow up to max_redirects when enabled

- **Given** a loopback HTTP server returning a `302` redirect chain (`hop1 -> hop2 -> final`)
- **When** executed with default options (`follow_redirects = false`), with `follow_redirects = true, max_redirects = 3`, and with `follow_redirects = true, max_redirects = 1`
- **Then** default returns `302` with an empty `redirect_chain`; `max_redirects = 3` follows to `200` and records 2 `RedirectHop`s; and `max_redirects = 1` returns `Err(HttpError::TooManyRedirects { max: 1 })`

### HTTP-003: Cross-origin redirects strip Authorization, Cookie, and sensitive headers per RFC 9110

- **Given** two loopback HTTP servers on distinct ports (distinct origins) where server A returns `302` pointing to server B, and a request carrying `Authorization`, `Cookie`, a sensitive custom header, and a non-sensitive `X-Trace` header
- **When** `HyperHttpExecutor::execute` follows the redirect to server B
- **Then** server B receives `X-Trace` but does NOT receive `Authorization`, `Cookie`, or the sensitive custom header

### HTTP-004: Request timeout aborts slow servers with HttpError::Timeout

- **Given** a loopback HTTP server that delays responding beyond the configured timeout (`100ms`)
- **When** `HyperHttpExecutor::execute` runs with `timeout = 100ms`
- **Then** execution returns `Err(HttpError::Timeout)`

### HTTP-005: HTTPS verifies certificates by default and allows self-signed certs with TLS telemetry when verify_tls is false

- **Given** a local loopback HTTPS server presenting a self-signed certificate
- **When** `HyperHttpExecutor::execute` runs with `verify_tls = true` and then with `verify_tls = false`
- **Then** `verify_tls = true` fails with `Err(HttpError::Transport(_))`, while `verify_tls = false` succeeds with status `200`, `timings.tls_handshake.is_some()`, and populated `tls_info` (protocol version and cipher suite)

### HTTP-006: IPv6 literal hosts unbracket cleanly and TCP connect falls back across multiple resolved addresses

- **Given** an IPv6 literal URL (`http://[::1]:8080/ping`) and a multi-address candidate list where the first address refuses connections while the second is a live loopback server
- **When** extracting the connect host and connecting with fallback
- **Then** the unbracketed host is `"::1"` (suitable for DNS and TLS `ServerName`) and TCP connect succeeds against the second reachable address

### HTTP-007: Redirect traces redact sensitive URL query and path segments and HTTP/2 strips fragments and hop-by-hop headers

- **Given** redirecting requests carrying (a) an `ApiKeyLocation::Query` secret and (b) a `{{webhook_secret}}` in the URL path without a query string, plus an HTTP/2 request with a `#fragment` URI and RFC 9113 forbidden headers (`Connection`, `Transfer-Encoding`, `Host`)
- **When** the redirects execute and the HTTP/2 request is constructed
- **Then** the recorded `RedirectHop`s (`from_url` and `to_url`) and `HttpResponse` `Debug` output never contain the plaintext query or path secrets (redacting them with `[REDACTED]`), and the HTTP/2 `http::Request` omits `#fragment` and forbidden hop-by-hop/`Host` headers

### HTTP-008: HTTP/2 ALPN negotiation executes end-to-end and 303 HEAD cross-origin redirects preserve HEAD and strip Host

- **Given** a loopback HTTPS server advertising ALPN `h2` and two loopback HTTP servers where origin returns `303` to target for a `HEAD` request carrying an explicit `Host` header
- **When** `HyperHttpExecutor::execute` sends the HTTPS request (with `#fragment` and a `Connection` header) and the redirecting `HEAD` request
- **Then** the HTTPS request negotiates `HTTP/2` with `alpn_protocol = Some("h2")` and returns `200`, while the `303` cross-origin redirect preserves `HEAD` and replaces the stale `Host` header with the target origin's host

### HTTP-009: Automatically advertises Accept-Encoding and decompresses gzip, deflate, and brotli bodies with a size-limit guard

- **Given** a loopback HTTP server returning JSON payloads encoded with `Content-Encoding: gzip`, `deflate`, and `br`
- **When** `HyperHttpExecutor::execute` sends requests without an explicit `Accept-Encoding` header and when a compressed payload exceeds the decompression byte limit
- **Then** Hopper sends `Accept-Encoding: gzip, deflate, br`, transparently decompresses `gzip`, `deflate`, and `br` bodies, preserves raw server-sent response headers untouched while recording `decoded_content_encoding` and `wire_body_len` on `HttpResponse`, and rejects payloads exceeding the decompression limit with `HttpError::InvalidResponse`

### HTTP-010: Executes requests through authenticated HTTP and SOCKS5 proxies and honors NO_PROXY bypass

- **Given** a loopback target HTTP server, a loopback HTTP forward proxy expecting `Proxy-Authorization: Basic`, and a loopback RFC 1928/1929 authenticated SOCKS5 proxy
- **When** `HyperHttpExecutor::execute` sends requests configured with the HTTP proxy, the SOCKS5 proxy, and a `no_proxy` bypass rule matching the target
- **Then** the HTTP proxy receives the absolute-form URI and `Proxy-Authorization` header, the SOCKS5 proxy authenticates and tunnels to the target server, and `no_proxy` connects directly without touching the proxy
