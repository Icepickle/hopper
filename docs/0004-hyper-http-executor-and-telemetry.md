# ADR-0004: `hopper-http` (`hyper` + `tokio-rustls`), Per-Phase Telemetry, and Cascading Request Options

**Status:** Accepted  
**Date:** 2026-12-23

## Context

Hopper needs a real cross-platform HTTP/1.1 & HTTP/2 execution adapter implementing `hopper-core`'s `HttpExecutor` port, with detailed lifecycle telemetry (DNS, TCP connect, TLS handshake, TTFB, body download, protocol, remote address, TLS metadata, and redirect chain) and strict RFC 9110 redirect security.

## Decisions

### 1. `hyper` + Custom Timing Connector (`tokio-rustls` + `rustls-native-certs`)

- `hopper-http` builds directly on `hyper 1.x` + `hyper-util` (`TokioIo`, `TokioExecutor`) + `tokio-rustls` (`ring` provider, TLS 1.2 & 1.3) + `rustls-native-certs` (Linux and Windows OS certificate stores).
- Measuring DNS (`tokio::net::lookup_host`), TCP connect (`TcpStream::connect`), TLS handshake (`TlsConnector::connect`), TTFB (`send_request`), and body download (`BodyExt::collect`) directly gives accurate per-phase `ResponseTimings` without losing visibility behind a high-level client wrapper.
- Using `ring` (`Apache-2.0 AND ISC`) and `rustls-native-certs` (`Apache-2.0 OR ISC OR MIT`) avoids both `webpki-roots` (`CDLA-Permissive-2.0`) and `aws-lc-rs`'s CMake/NASM build toolchain on Windows while staying strictly within Hopper's license policy.

### 2. Cascading & Environment-Templated `HttpExecutionOptions`

- Defaults: `timeout = 30s`, `follow_redirects = false`, `max_redirects = 3`, `verify_tls = true`.
- `Collection`, `Folder`, and `ApiRequest` each carry `request_options: RequestOptionsOverrides` whose fields use `OptionValue<T>` (`Literal(T)` or `Template(String)` such as `"{{?verify_tls}}"`).
- During `prepare_request`, options cascade (`Defaults` → `Collection` → `Root Folder` → ... → `Target Folder` → `ApiRequest`). Optional templates that expand to `""` inherit from the parent/default; invalid expanded values (e.g., `"maybe"` for `verify_tls` or `0` for `timeout_ms`) surface as `ValidationIssue::InvalidOption`.

### 3. RFC 9110 Redirect Handling & Header Stripping

- Redirects (`301`, `302`, `303`, `307`, `308`) are followed only when `options.follow_redirects` is `true`, up to `options.max_redirects` (exceeding returns `HttpError::TooManyRedirects`).
- Every redirect records a `RedirectHop` (`status`, `from_url`, `to_url`, `timings`).
- `303` (and `301`/`302` for `POST`) switches the method to `GET` and drops body/`Content-Type`; `307`/`308` preserves method and body.
- Crossing origin `(scheme, host, port)` or downgrading `https` → `http` strips `Authorization`, `Proxy-Authorization`, `Cookie`, and any `PreparedHeader::is_sensitive()` header before following.

## Consequences

- **Positive:** Full curl-like lifecycle visibility for debugging, UI timelines, and AI/CLI workflows; environment-steerable TLS verification (`Dev` local servers vs. `Prod` strict TLS); strict secret hygiene across redirects.
- **Follow-ups completed:** Automatic bounded `gzip`/`deflate`/`br` response decompression, HTTP/SOCKS5 proxy tunneling (with `NO_PROXY` and encrypted auth), per-collection in-memory RFC 6265 Cookie Jar across redirects, and bounded streaming response reads have since been layered cleanly onto `HyperHttpExecutor`. Connection pooling remains opt-in future work (planned alongside `hopper-cli`).
