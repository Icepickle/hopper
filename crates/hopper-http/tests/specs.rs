//! Black-box integration tests validating `specs/requests/http-transport.md`.

use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use hopper_core::{
    ApiRequest, Collection, EnvironmentEntry, HttpError, HttpExecutor, HttpMethod,
    InMemorySecretVault, KeyValueEntry, OptionValue, RequestBody, RequestOptionsOverrides,
    ResolvedAuth, ResolvedEnvironment, ResolvedProxy, SecretVault, prepare_request,
    resolve_environment_for_collection,
};
use http::Response;
use http_body_util::{BodyExt as _, Full};
use hyper::Request;
use hyper::body::Incoming;
use hyper::server::conn::http1 as server_http1;
use hyper::server::conn::http2 as server_http2;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;
use tokio_rustls::rustls::ServerConfig;
use tokio_rustls::rustls::crypto::CryptoProvider;
use tokio_rustls::rustls::pki_types::pem::PemObject as _;
use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer};

use hopper_http::HyperHttpExecutor;

#[allow(deprecated)]
fn ring_provider() -> Arc<CryptoProvider> {
    Arc::new(tokio_rustls::rustls::crypto::ring::default_provider())
}

// Non-secret self-signed test fixture for loopback `localhost` / `127.0.0.1` only.
const TEST_CERT_PEM: &str = "\
-----BEGIN CERTIFICATE-----
MIIDJzCCAg+gAwIBAgIUDawc/3kIp0KKmumbALgXAMhhEXowDQYJKoZIhvcNAQEL
BQAwFDESMBAGA1UEAwwJbG9jYWxob3N0MCAXDTI2MTIyMzIzMzQyNVoYDzIwNTEw
ODE0MjMzNDI1WjAUMRIwEAYDVQQDDAlsb2NhbGhvc3QwggEiMA0GCSqGSIb3DQEB
AQUAA4IBDwAwggEKAoIBAQCHFhQADpRq++ul1szRx6y/z29QUzZxaV9hJX2n2gLv
K+hsdPbls7E7XG/gI+ovdelNiXggSHM/VG4/0KjCODWoUzm7HC/FfDjnld4oCiTM
cDlGOBS/AUNcfEFSYJ3lJEJ2GW7iLwVmCFXQnBGy17WPWys++58Ogf7H5YL5jD/5
9wMq7hZI2BC5SR+0uiBAI9HGwKJzN0KvZB/vhjjckh2SNx8klEFNKfQ1DBjxXpCu
h5XCTNSmARIT2nxr3j8cEhw0aCsNYdPhuz2qEXStj7jxLf34XOsMP5DcCFg/ZZ7I
DNlQsdfQWo7TI8x+QWyAEIlHJW4/Opl+bxErPkMpttBNAgMBAAGjbzBtMB0GA1Ud
DgQWBBSxNNp3+HgSOftgw8Wk2g/RxA5bzjAfBgNVHSMEGDAWgBSxNNp3+HgSOftg
w8Wk2g/RxA5bzjAPBgNVHRMBAf8EBTADAQH/MBoGA1UdEQQTMBGCCWxvY2FsaG9z
dIcEfwAAATANBgkqhkiG9w0BAQsFAAOCAQEAXXcqD92C1arg3m5erQKyO6xf6e45
ujCLzLFMN+ceYo8x5MztAXPpHJGxi3+R/QtC3Xc3/PVxUphVk9LjCjmiu7R+bsug
49N/0uTqUOKeDn/5oIpW5bzOBPqfLZF60X9fIUYcqxGX8Ppo35cL3cC5Aga7gBWw
uTAeIjALJJ2T4Q7GydmoIyA5avEYfaW0GoZL31bzH8QcEcGhfOOr8snFm7/VVVP+
XOFIp1wZTv4AvXYl/g3KeGDSx/QiEdEAodAcdi8Zy6fmsd1FvOGXoctV3HnXzieL
ESVmNGyf9TwE9mDIPrbMxw2TNyvTOsIsYvpjWfWZBXHhabTAFKYuHQdLlA==
-----END CERTIFICATE-----";

const TEST_KEY_PEM: &str = "\
-----BEGIN PRIVATE KEY-----
MIIEvAIBADANBgkqhkiG9w0BAQEFAASCBKYwggSiAgEAAoIBAQCHFhQADpRq++ul
1szRx6y/z29QUzZxaV9hJX2n2gLvK+hsdPbls7E7XG/gI+ovdelNiXggSHM/VG4/
0KjCODWoUzm7HC/FfDjnld4oCiTMcDlGOBS/AUNcfEFSYJ3lJEJ2GW7iLwVmCFXQ
nBGy17WPWys++58Ogf7H5YL5jD/59wMq7hZI2BC5SR+0uiBAI9HGwKJzN0KvZB/v
hjjckh2SNx8klEFNKfQ1DBjxXpCuh5XCTNSmARIT2nxr3j8cEhw0aCsNYdPhuz2q
EXStj7jxLf34XOsMP5DcCFg/ZZ7IDNlQsdfQWo7TI8x+QWyAEIlHJW4/Opl+bxEr
PkMpttBNAgMBAAECggEAIYJfibgUJwnA5c2H104B0z7grPtHWRC7gTysk/OnoK6y
pBzLliViBIikk+Q01nsYWYyNSOzP8di+1IOtKSiKXuvuOTT/wKxU7VWm2yXRBQmd
m4aT1uG4VPvZtFaVNF8vQV6DvAXQAAR3TR054rRRrHMAIkqGpTGoAuwy9jZNNHMu
ii0b/GqthdT+nyWWlRJIXy9/abFqrVCa8ZLLltenNwiBAJI3tHo6jPybiJ8tqm3Q
OIzUjBHgd2deg6gE9xQNeYqqmm4y0JXS6uTvR/GLJg35EFlQR7Bdfk5i9+f8ZxDW
3DLDQW8obSw0N5KDwYPRLjuXRv6educa05jNDPrYvQKBgQC6g5zgpj1MOREx4r8B
VAFP7hua6Nu5UGQ7YQHuzxo4ZnGAOw7h5LGDFHnhkXs+fj5oEEawRNL2wkVyUgHg
lcfUhprTv0KljjrdwZUqitSWQGlUFBOvok/RwzDiAslABNXpqKXmbUoXBwJVnLf8
y+KHxkJ9GKM6Qrn3dIaOzLCMZwKBgQC5aaQ5uJvGvqG16nrlj6uQCvFcnmwIoJjv
NvOSOiORmzPdiX3vi7akcYpBfw5SXjZl0/VGhVQkpvspEzkP+gfhtRM1XmRCbD7s
A6LBxJ0SqpPko5NP5pSBT4yAY5XkrL1euEmuFLdXfrVOsrGOAC6HwxtC3miMe2k8
QHKAcuINKwKBgDzluBUJcj4u69RT6nVujjcg0VaU7RjmjLNuiwkECdWcbTanEcbj
uqnHx7vEmm7fHVUw60OmVRNIfxBCgmZnwSU9BdRZQFN5yvKYwDFxvtOIGFvhakQQ
ROuCRbWlnzwN2CJAdFp2GJjIKxT05IXftAkMzKy3nKPrIXkQTNbXMlXFAoGARE29
mSIACQxLKGgUFCOEMVFGrzcRV3BKRr24pyLR3Z8OUUuIYEnY4+WL6Cr1TLS2V3bp
Aay2XbZCClSxjcgvRR/ezqdSSgH0gB+qwrU6pBjA2NbFuwaXqLd0bAvDuXVFYfKD
+iRZklr0UeSUclpwycS/czfZzf7curyHMfige/cCgYB35lUJ01NSwvNZNISevStT
ow81CW1eF4mVZu3TFXu7cqNopt+8p429cckeX00WPbnWb6JZmBLWHoVTsn1REHrD
Vs6l36WfS2kGOVQ+8W54spmKkr3OGzMk7s7OPxXStorINh/FqbA4d/PuBs1gwOwz
zIrXvRVTLp6Y6nvKTUXyGQ==
-----END PRIVATE KEY-----";

async fn spawn_http_server<F, Fut>(handler: F) -> SocketAddr
where
    F: Fn(Request<Incoming>) -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = Response<Full<Bytes>>> + Send + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback");
    let addr = listener.local_addr().expect("local addr");
    let handler = Arc::new(handler);

    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let handler = Arc::clone(&handler);
            tokio::spawn(async move {
                let io = TokioIo::new(stream);
                let svc = service_fn(move |req| {
                    let handler = Arc::clone(&handler);
                    async move { Ok::<_, Infallible>(handler(req).await) }
                });
                let _ = server_http1::Builder::new().serve_connection(io, svc).await;
            });
        }
    });

    addr
}

async fn spawn_https_server() -> SocketAddr {
    let cert = CertificateDer::from_pem_slice(TEST_CERT_PEM.as_bytes()).expect("parse cert");
    let key = PrivateKeyDer::from_pem_slice(TEST_KEY_PEM.as_bytes()).expect("parse key");
    let server_cfg = ServerConfig::builder_with_provider(ring_provider())
        .with_safe_default_protocol_versions()
        .expect("tls versions")
        .with_no_client_auth()
        .with_single_cert(vec![cert], key)
        .expect("server cert");
    let acceptor = TlsAcceptor::from(Arc::new(server_cfg));

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind tls loopback");
    let addr = listener.local_addr().expect("local addr");

    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                if let Ok(tls_stream) = acceptor.accept(stream).await {
                    let io = TokioIo::new(tls_stream);
                    let svc = service_fn(|_req: Request<Incoming>| async move {
                        Ok::<_, Infallible>(
                            Response::builder()
                                .status(200)
                                .header("x-tls-ok", "yes")
                                .body(Full::new(Bytes::from_static(b"secure-pong")))
                                .expect("build response"),
                        )
                    });
                    let _ = server_http1::Builder::new().serve_connection(io, svc).await;
                }
            });
        }
    });

    addr
}

async fn spawn_h2_https_server() -> SocketAddr {
    let cert = CertificateDer::from_pem_slice(TEST_CERT_PEM.as_bytes()).expect("parse cert");
    let key = PrivateKeyDer::from_pem_slice(TEST_KEY_PEM.as_bytes()).expect("parse key");
    let mut server_cfg = ServerConfig::builder_with_provider(ring_provider())
        .with_safe_default_protocol_versions()
        .expect("tls versions")
        .with_no_client_auth()
        .with_single_cert(vec![cert], key)
        .expect("server cert");
    server_cfg.alpn_protocols = vec![b"h2".to_vec()];
    let acceptor = TlsAcceptor::from(Arc::new(server_cfg));

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind h2 loopback");
    let addr = listener.local_addr().expect("local addr");

    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                if let Ok(tls_stream) = acceptor.accept(stream).await {
                    let io = TokioIo::new(tls_stream);
                    let svc = service_fn(|req: Request<Incoming>| async move {
                        let path = req.uri().path().to_owned();
                        let uri = req.uri().to_string();
                        let has_conn = req.headers().contains_key("connection");
                        let has_te = req.headers().contains_key("transfer-encoding");
                        let custom = req
                            .headers()
                            .get("x-custom")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("")
                            .to_owned();
                        Ok::<_, Infallible>(
                            Response::builder()
                                .status(200)
                                .header("x-h2-path", path)
                                .header("x-h2-uri", uri)
                                .header("x-seen-connection", has_conn.to_string())
                                .header("x-seen-te", has_te.to_string())
                                .header("x-seen-custom", custom)
                                .body(Full::new(Bytes::from_static(b"h2-ok")))
                                .expect("build h2 response"),
                        )
                    });
                    let _ = server_http2::Builder::new(TokioExecutor::new())
                        .serve_connection(io, svc)
                        .await;
                }
            });
        }
    });

    addr
}

/// Validates `specs/requests/http-transport.md` (HTTP-001).
#[tokio::test]
async fn http_001_executes_request_and_records_phase_timings() {
    // Arrange
    let addr = spawn_http_server(|req| async move {
        let method = req.method().to_string();
        let uri = req.uri().to_string();
        let custom = req
            .headers()
            .get("x-client")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_owned();
        let body = req
            .into_body()
            .collect()
            .await
            .expect("collect body")
            .to_bytes();
        let body_str = String::from_utf8_lossy(&body);
        let payload = format!("{method}|{uri}|{custom}|{body_str}");
        Response::builder()
            .status(200)
            .header("content-type", "text/plain")
            .body(Full::new(Bytes::from(payload)))
            .expect("build response")
    })
    .await;

    let mut request = ApiRequest::new("Echo", HttpMethod::Post, format!("http://{addr}/echo"))
        .expect("valid request");
    request.add_query_param(KeyValueEntry::new("q", "rust"));
    request.add_header(KeyValueEntry::new("X-Client", "hopper"));
    request.set_body(RequestBody::Text {
        content: r#"{"hello":"world"}"#.to_owned(),
        content_type: Some("application/json".to_owned()),
    });

    let prepared = prepare_request(
        &request,
        &ResolvedEnvironment::default(),
        &ResolvedAuth::None,
    )
    .expect("prepare request");
    let executor = HyperHttpExecutor::new().expect("create executor");

    // Act
    let response = executor.execute(&prepared).await.expect("execute request");

    // Assert
    assert_eq!(response.status, 200);
    assert_eq!(response.protocol.as_deref(), Some("HTTP/1.1"));
    assert_eq!(
        response.remote_addr.as_deref(),
        Some(addr.to_string().as_str())
    );
    assert!(response.tls_info.is_none());
    assert!(response.redirect_chain.is_empty());
    assert!(response.timings.dns.is_some());
    assert!(response.timings.tcp_connect.is_some());
    assert!(response.timings.tls_handshake.is_none());
    assert!(response.timings.ttfb.is_some());
    assert!(response.timings.download.is_some());
    assert_eq!(
        response.text().expect("utf8 body"),
        r#"POST|/echo?q=rust|hopper|{"hello":"world"}"#
    );
}

/// Validates `specs/requests/http-transport.md` (HTTP-002).
#[tokio::test]
async fn http_002_redirect_policy_and_hop_recording() {
    // Arrange
    let addr = spawn_http_server(|req| async move {
        match req.uri().path() {
            "/hop1" => Response::builder()
                .status(302)
                .header("location", "/hop2")
                .body(Full::new(Bytes::new()))
                .expect("hop1"),
            "/hop2" => Response::builder()
                .status(302)
                .header("location", "/final")
                .body(Full::new(Bytes::new()))
                .expect("hop2"),
            "/final" => Response::builder()
                .status(200)
                .body(Full::new(Bytes::from_static(b"arrived")))
                .expect("final"),
            _ => Response::builder()
                .status(404)
                .body(Full::new(Bytes::new()))
                .expect("404"),
        }
    })
    .await;

    let executor = HyperHttpExecutor::new().expect("create executor");
    let env = ResolvedEnvironment::default();

    let default_req = ApiRequest::new(
        "No Redirect",
        HttpMethod::Get,
        format!("http://{addr}/hop1"),
    )
    .expect("valid request");

    let mut follow_req = ApiRequest::new("Follow", HttpMethod::Get, format!("http://{addr}/hop1"))
        .expect("valid request");
    follow_req.set_request_options(RequestOptionsOverrides {
        follow_redirects: Some(OptionValue::Literal(true)),
        max_redirects: Some(OptionValue::Literal(3)),
        ..RequestOptionsOverrides::default()
    });

    let mut capped_req = ApiRequest::new("Capped", HttpMethod::Get, format!("http://{addr}/hop1"))
        .expect("valid request");
    capped_req.set_request_options(RequestOptionsOverrides {
        follow_redirects: Some(OptionValue::Literal(true)),
        max_redirects: Some(OptionValue::Literal(1)),
        ..RequestOptionsOverrides::default()
    });

    // Act
    let default_resp = executor
        .execute(&prepare_request(&default_req, &env, &ResolvedAuth::None).expect("prep"))
        .await
        .expect("default request");
    let follow_resp = executor
        .execute(&prepare_request(&follow_req, &env, &ResolvedAuth::None).expect("prep"))
        .await
        .expect("follow request");
    let capped_err = executor
        .execute(&prepare_request(&capped_req, &env, &ResolvedAuth::None).expect("prep"))
        .await
        .unwrap_err();

    // Assert
    assert_eq!(default_resp.status, 302);
    assert!(default_resp.redirect_chain.is_empty());

    assert_eq!(follow_resp.status, 200);
    assert_eq!(follow_resp.text().expect("utf8"), "arrived");
    assert_eq!(follow_resp.redirect_chain.len(), 2);
    assert_eq!(follow_resp.redirect_chain[0].status, 302);
    assert!(follow_resp.redirect_chain[0].to_url.ends_with("/hop2"));
    assert!(follow_resp.redirect_chain[1].to_url.ends_with("/final"));

    assert_eq!(capped_err, HttpError::TooManyRedirects { max: 1 });
}

/// Validates `specs/requests/http-transport.md` (HTTP-003).
#[tokio::test]
async fn http_003_cross_origin_redirect_strips_sensitive_headers() {
    // Arrange
    let seen_headers: Arc<Mutex<Vec<(String, String)>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_clone = Arc::clone(&seen_headers);

    let target_addr = spawn_http_server(move |req| {
        let seen_clone = Arc::clone(&seen_clone);
        async move {
            let collected: Vec<(String, String)> = req
                .headers()
                .iter()
                .map(|(k, v)| (k.as_str().to_owned(), v.to_str().unwrap_or("").to_owned()))
                .collect();
            *seen_clone.lock().expect("lock seen") = collected;
            Response::builder()
                .status(200)
                .body(Full::new(Bytes::from_static(b"ok")))
                .expect("target")
        }
    })
    .await;

    let origin_addr = spawn_http_server(move |_req| async move {
        Response::builder()
            .status(302)
            .header("location", format!("http://{target_addr}/dest"))
            .body(Full::new(Bytes::new()))
            .expect("redirect")
    })
    .await;

    let vault = InMemorySecretVault::new();
    vault
        .initialize("master-pass")
        .await
        .expect("init test vault");
    let enc = vault.encrypt("secret-hdr-val").await.expect("encrypt");

    let mut collection = Collection::new("Redirect Sec").expect("valid collection");
    collection.upsert_base_environment_entry(
        EnvironmentEntry::secret("custom_secret", Some(enc)).expect("valid key"),
    );
    let env = resolve_environment_for_collection(&collection, None, &vault)
        .await
        .expect("resolve env");

    let mut request = ApiRequest::new(
        "CrossOrigin",
        HttpMethod::Get,
        format!("http://{origin_addr}/start"),
    )
    .expect("valid request");
    request.add_header(KeyValueEntry::new("Authorization", "Bearer top-secret"));
    request.add_header(KeyValueEntry::new("Cookie", "session=abc123"));
    request.add_header(KeyValueEntry::new("X-Secret-Key", "{{custom_secret}}"));
    request.add_header(KeyValueEntry::new("X-Trace", "trace-42"));
    request.set_request_options(RequestOptionsOverrides {
        follow_redirects: Some(OptionValue::Literal(true)),
        ..RequestOptionsOverrides::default()
    });

    let prepared = prepare_request(&request, &env, &ResolvedAuth::None).expect("prepare");
    let executor = HyperHttpExecutor::new().expect("create executor");

    // Act
    let resp = executor.execute(&prepared).await.expect("execute redirect");
    let received = seen_headers.lock().expect("lock seen").clone();

    // Assert
    assert_eq!(resp.status, 200);
    assert!(
        received
            .iter()
            .any(|(k, v)| k.eq_ignore_ascii_case("x-trace") && v == "trace-42")
    );
    assert!(
        !received
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("authorization"))
    );
    assert!(
        !received
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("cookie"))
    );
    assert!(
        !received
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("x-secret-key"))
    );
}

/// Validates `specs/requests/http-transport.md` (HTTP-004).
#[tokio::test]
async fn http_004_timeout_returns_http_error_timeout() {
    // Arrange
    let addr = spawn_http_server(|_req| async move {
        tokio::time::sleep(Duration::from_millis(400)).await;
        Response::builder()
            .status(200)
            .body(Full::new(Bytes::from_static(b"too-late")))
            .expect("late response")
    })
    .await;

    let mut request = ApiRequest::new("Slow", HttpMethod::Get, format!("http://{addr}/slow"))
        .expect("valid request");
    request.set_request_options(RequestOptionsOverrides {
        timeout_ms: Some(OptionValue::Literal(100)),
        ..RequestOptionsOverrides::default()
    });

    let prepared = prepare_request(
        &request,
        &ResolvedEnvironment::default(),
        &ResolvedAuth::None,
    )
    .expect("prepare");
    let executor = HyperHttpExecutor::new().expect("create executor");

    // Act
    let err = executor.execute(&prepared).await.unwrap_err();

    // Assert
    assert_eq!(err, HttpError::Timeout);
}

/// Validates `specs/requests/http-transport.md` (HTTP-005).
#[tokio::test]
async fn http_005_https_verify_tls_and_handshake_telemetry() {
    // Arrange
    let addr = spawn_https_server().await;
    let executor = HyperHttpExecutor::new().expect("create executor");
    let env = ResolvedEnvironment::default();

    let strict_req = ApiRequest::new(
        "Strict TLS",
        HttpMethod::Get,
        format!("https://{addr}/ping"),
    )
    .expect("valid request");

    let mut insecure_req = ApiRequest::new(
        "Self-Signed Dev",
        HttpMethod::Get,
        format!("https://{addr}/ping"),
    )
    .expect("valid request");
    insecure_req.set_request_options(RequestOptionsOverrides {
        verify_tls: Some(OptionValue::Literal(false)),
        ..RequestOptionsOverrides::default()
    });

    // Act
    let strict_err = executor
        .execute(&prepare_request(&strict_req, &env, &ResolvedAuth::None).expect("prep"))
        .await
        .unwrap_err();
    let insecure_resp = executor
        .execute(&prepare_request(&insecure_req, &env, &ResolvedAuth::None).expect("prep"))
        .await
        .expect("self-signed succeeds when verify_tls=false");

    // Assert
    assert!(matches!(strict_err, HttpError::Transport(_)));
    assert_eq!(insecure_resp.status, 200);
    assert_eq!(insecure_resp.text().expect("utf8"), "secure-pong");
    assert!(insecure_resp.timings.tls_handshake.is_some());
    let tls_info = insecure_resp.tls_info.expect("tls_info present");
    assert!(!tls_info.protocol_version.is_empty());
    assert!(!tls_info.cipher_suite.is_empty());
}

/// Validates `specs/requests/http-transport.md` (HTTP-006).
#[tokio::test]
async fn http_006_ipv6_literal_host_and_multi_address_fallback() {
    // Arrange: IPv6 loopback server (and localhost dual-stack check)
    let executor = HyperHttpExecutor::new().expect("create executor");
    if let Ok(v6_listener) = TcpListener::bind("[::1]:0").await {
        let v6_addr = v6_listener.local_addr().expect("v6 addr");
        tokio::spawn(async move {
            if let Ok((stream, _)) = v6_listener.accept().await {
                let io = TokioIo::new(stream);
                let svc = service_fn(|_req: Request<Incoming>| async move {
                    Ok::<_, Infallible>(
                        Response::builder()
                            .status(200)
                            .body(Full::new(Bytes::from_static(b"ipv6-ok")))
                            .expect("ok"),
                    )
                });
                let _ = server_http1::Builder::new().serve_connection(io, svc).await;
            }
        });

        let req = ApiRequest::new(
            "IPv6 Literal",
            HttpMethod::Get,
            format!("http://[::1]:{}/ping", v6_addr.port()),
        )
        .expect("valid ipv6 url");
        let prepared = prepare_request(&req, &ResolvedEnvironment::default(), &ResolvedAuth::None)
            .expect("prepare ipv6");

        // Act
        let resp = executor.execute(&prepared).await.expect("execute ipv6");

        // Assert
        assert_eq!(resp.status, 200);
        assert_eq!(resp.text().expect("utf8"), "ipv6-ok");
    }

    // Also verify localhost connects cleanly via IPv4 even if `localhost` resolves ::1 first.
    let v4_addr = spawn_http_server(|_req| async move {
        Response::builder()
            .status(200)
            .body(Full::new(Bytes::from_static(b"fallback-ok")))
            .expect("ok")
    })
    .await;
    let localhost_req = ApiRequest::new(
        "LocalhostFallback",
        HttpMethod::Get,
        format!("http://localhost:{}/ping", v4_addr.port()),
    )
    .expect("valid localhost url");
    let localhost_prepared = prepare_request(
        &localhost_req,
        &ResolvedEnvironment::default(),
        &ResolvedAuth::None,
    )
    .expect("prepare localhost");
    let localhost_resp = executor
        .execute(&localhost_prepared)
        .await
        .expect("localhost fallback");
    assert_eq!(localhost_resp.status, 200);
    assert_eq!(localhost_resp.text().expect("utf8"), "fallback-ok");
}

/// Validates `specs/requests/http-transport.md` (HTTP-007).
#[tokio::test]
async fn http_007_redirect_trace_redacts_secrets_and_h2_sanitizes_uri_and_headers() {
    // Arrange
    let target_addr = spawn_http_server(|_req| async move {
        Response::builder()
            .status(200)
            .body(Full::new(Bytes::from_static(b"done")))
            .expect("ok response")
    })
    .await;
    let origin_addr = spawn_http_server(move |_req| async move {
        Response::builder()
            .status(302)
            .header("location", format!("http://{target_addr}/final?echo=1"))
            .body(Full::new(Bytes::new()))
            .expect("redirect response")
    })
    .await;

    let mut req = ApiRequest::new(
        "QuerySecretRedirect",
        HttpMethod::Get,
        format!("http://{origin_addr}/start"),
    )
    .expect("valid request");
    req.set_request_options(RequestOptionsOverrides {
        follow_redirects: Some(OptionValue::Literal(true)),
        ..RequestOptionsOverrides::default()
    });
    let auth = ResolvedAuth::ApiKey {
        key: "api_key".to_owned(),
        value: hopper_core::ResolvedAuthValue::Secret(Some(hopper_core::SecretText::new(
            "ultra-secret-query-key",
        ))),
        location: hopper_core::ApiKeyLocation::Query,
        prefix: None,
    };
    let prepared =
        prepare_request(&req, &ResolvedEnvironment::default(), &auth).expect("prepare request");
    let executor = HyperHttpExecutor::new().expect("create executor");

    // Also test a secret in the URL path without any query string.
    let path_origin_addr = spawn_http_server(|req| async move {
        let next_path = format!("{}/confirmed", req.uri().path());
        Response::builder()
            .status(302)
            .header("location", next_path)
            .body(Full::new(Bytes::new()))
            .expect("path redirect response")
    })
    .await;
    let path_target_addr = spawn_http_server(|req| async move {
        if req.uri().path().ends_with("/confirmed") {
            Response::builder()
                .status(200)
                .body(Full::new(Bytes::from_static(b"hook-ok")))
                .expect("confirmed")
        } else {
            let next_path = format!("{}/confirmed", req.uri().path());
            Response::builder()
                .status(302)
                .header("location", next_path)
                .body(Full::new(Bytes::new()))
                .expect("redirect")
        }
    })
    .await;
    let _ = path_origin_addr;
    let vault = InMemorySecretVault::new();
    vault.initialize("master-pass").await.expect("init vault");
    let enc_hook = vault
        .encrypt("slack-webhook-secret-999")
        .await
        .expect("encrypt hook");
    let mut path_col = Collection::new("Hooks").expect("valid col");
    path_col.upsert_base_environment_entry(
        EnvironmentEntry::secret("webhook_secret", Some(enc_hook)).expect("valid key"),
    );
    let path_env = resolve_environment_for_collection(&path_col, None, &vault)
        .await
        .expect("resolve path env");
    let mut path_req = ApiRequest::new(
        "PathSecretRedirect",
        HttpMethod::Get,
        format!("http://{path_target_addr}/services/{{{{webhook_secret}}}}"),
    )
    .expect("valid path req");
    path_req.set_request_options(RequestOptionsOverrides {
        follow_redirects: Some(OptionValue::Literal(true)),
        ..RequestOptionsOverrides::default()
    });
    let path_prepared =
        prepare_request(&path_req, &path_env, &ResolvedAuth::None).expect("prepare path req");

    // Also exercise HTTP/2 fragment & hop-by-hop header stripping end-to-end against real H2 TLS.
    let h2_addr = spawn_h2_https_server().await;
    let mut h2_req = ApiRequest::new(
        "H2Sanitize",
        HttpMethod::Get,
        format!("https://{h2_addr}/v1/items?a=1#section"),
    )
    .expect("valid h2 url");
    h2_req.add_header(KeyValueEntry::new("Connection", "keep-alive"));
    h2_req.add_header(KeyValueEntry::new("Transfer-Encoding", "chunked"));
    h2_req.add_header(KeyValueEntry::new("Host", "override.example"));
    h2_req.add_header(KeyValueEntry::new("X-Custom", "kept"));
    h2_req.set_request_options(RequestOptionsOverrides {
        verify_tls: Some(OptionValue::Literal(false)),
        ..RequestOptionsOverrides::default()
    });
    let h2_prepared = prepare_request(
        &h2_req,
        &ResolvedEnvironment::default(),
        &ResolvedAuth::None,
    )
    .expect("prepare h2");

    // Act
    let resp = executor.execute(&prepared).await.expect("execute redirect");
    let resp_debug = format!("{resp:?}");
    let path_resp = executor
        .execute(&path_prepared)
        .await
        .expect("execute path redirect");
    let path_resp_debug = format!("{path_resp:?}");
    let h2_resp = executor.execute(&h2_prepared).await.expect("execute h2");

    // Assert
    assert_eq!(resp.redirect_chain.len(), 1);
    assert!(
        !resp.redirect_chain[0]
            .from_url
            .contains("ultra-secret-query-key")
    );
    assert!(
        resp.redirect_chain[0]
            .from_url
            .contains("api_key=[REDACTED]")
    );
    assert!(!resp_debug.contains("ultra-secret-query-key"));

    assert_eq!(path_resp.status, 200);
    assert_eq!(path_resp.redirect_chain.len(), 1);
    assert!(
        !path_resp.redirect_chain[0]
            .from_url
            .contains("slack-webhook-secret-999")
    );
    assert!(
        !path_resp.redirect_chain[0]
            .to_url
            .contains("slack-webhook-secret-999")
    );
    assert!(
        path_resp.redirect_chain[0]
            .from_url
            .ends_with("/services/[REDACTED]")
    );
    assert!(path_resp.redirect_chain[0].to_url.ends_with("/[REDACTED]"));
    assert!(!path_resp_debug.contains("slack-webhook-secret-999"));

    assert_eq!(h2_resp.status, 200);
    assert_eq!(h2_resp.protocol.as_deref(), Some("HTTP/2"));
    let seen_uri = h2_resp
        .headers
        .iter()
        .find(|(k, _)| k == "x-h2-uri")
        .map(|(_, v)| v.as_str());
    assert!(seen_uri.is_some_and(|u| u.contains("/v1/items?a=1") && !u.contains("#section")));
    assert!(
        h2_resp
            .headers
            .iter()
            .any(|(k, v)| k == "x-seen-connection" && v == "false")
    );
    assert!(
        h2_resp
            .headers
            .iter()
            .any(|(k, v)| k == "x-seen-te" && v == "false")
    );
    assert!(
        h2_resp
            .headers
            .iter()
            .any(|(k, v)| k == "x-seen-custom" && v == "kept")
    );
}

/// Validates `specs/requests/http-transport.md` (HTTP-008).
#[tokio::test]
async fn http_008_http2_alpn_and_303_head_cross_origin_host_redirect() {
    // Arrange: HTTP/2 TLS server
    let h2_addr = spawn_h2_https_server().await;
    let executor = HyperHttpExecutor::new().expect("create executor");
    let mut h2_req = ApiRequest::new(
        "H2 Ping",
        HttpMethod::Get,
        format!("https://{h2_addr}/v2/status#frag"),
    )
    .expect("valid h2 req");
    h2_req.add_header(KeyValueEntry::new("Connection", "keep-alive"));
    h2_req.set_request_options(RequestOptionsOverrides {
        verify_tls: Some(OptionValue::Literal(false)),
        ..RequestOptionsOverrides::default()
    });

    // Arrange: cross-origin 303 redirect on HEAD with explicit Host header
    type TargetCapture = Arc<Mutex<Option<(String, Option<String>)>>>;
    let seen_target: TargetCapture = Arc::new(Mutex::new(None));
    let seen_clone = Arc::clone(&seen_target);
    let target_addr = spawn_http_server(move |req| {
        let seen_clone = Arc::clone(&seen_clone);
        async move {
            let method = req.method().to_string();
            let host = req
                .headers()
                .get("host")
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned);
            *seen_clone.lock().expect("lock target") = Some((method, host));
            Response::builder()
                .status(200)
                .body(Full::new(Bytes::new()))
                .expect("head response")
        }
    })
    .await;
    let origin_addr = spawn_http_server(move |_req| async move {
        Response::builder()
            .status(303)
            .header("location", format!("http://{target_addr}/final"))
            .body(Full::new(Bytes::new()))
            .expect("303 response")
    })
    .await;

    let mut head_req = ApiRequest::new(
        "Head 303",
        HttpMethod::Head,
        format!("http://{origin_addr}/start"),
    )
    .expect("valid head req");
    head_req.add_header(KeyValueEntry::new("Host", "old-origin.example.com"));
    head_req.set_request_options(RequestOptionsOverrides {
        follow_redirects: Some(OptionValue::Literal(true)),
        ..RequestOptionsOverrides::default()
    });

    // Act
    let h2_resp = executor
        .execute(
            &prepare_request(
                &h2_req,
                &ResolvedEnvironment::default(),
                &ResolvedAuth::None,
            )
            .expect("prep h2"),
        )
        .await
        .expect("h2 request succeeds");
    let head_resp = executor
        .execute(
            &prepare_request(
                &head_req,
                &ResolvedEnvironment::default(),
                &ResolvedAuth::None,
            )
            .expect("prep head"),
        )
        .await
        .expect("303 head redirect succeeds");
    let (target_method, target_host) = seen_target
        .lock()
        .expect("lock target")
        .clone()
        .expect("target received request");

    // Assert
    assert_eq!(h2_resp.status, 200);
    assert_eq!(h2_resp.protocol.as_deref(), Some("HTTP/2"));
    assert_eq!(
        h2_resp
            .tls_info
            .as_ref()
            .and_then(|t| t.alpn_protocol.as_deref()),
        Some("h2")
    );
    assert_eq!(h2_resp.text().expect("utf8"), "h2-ok");

    assert_eq!(head_resp.status, 200);
    assert_eq!(target_method, "HEAD");
    assert_eq!(
        target_host.as_deref(),
        Some(target_addr.to_string().as_str())
    );
}

/// Validates `specs/requests/http-transport.md` (HTTP-009).
#[tokio::test]
async fn http_009_auto_decompresses_gzip_deflate_and_brotli_and_guards_bombs() {
    use std::io::Write as _;

    use flate2::Compression;
    use flate2::write::{GzEncoder, ZlibEncoder};

    // Arrange
    let payload = br#"{"status":"ok","compressed":true}"#;

    let mut gz = GzEncoder::new(Vec::new(), Compression::default());
    gz.write_all(payload).expect("write gzip");
    let gzip_bytes = gz.finish().expect("finish gzip");
    let gzip_len = gzip_bytes.len();

    let mut zlib = ZlibEncoder::new(Vec::new(), Compression::default());
    zlib.write_all(payload).expect("write deflate");
    let deflate_bytes = zlib.finish().expect("finish deflate");

    // RFC 7932 §9.2: uncompressed meta-blocks must have ISLAST=0, followed by an empty
    // ISLAST=1 + ISLASTEMPTY=1 (`0x03`) terminator byte.
    // Header bits (LSB-first): WBITS=16 (0, 1 bit), ISLAST=0 (1 bit), MNIBBLES=00 (2 bits -> 16-bit MLEN-1),
    // MLEN-1 (16 bits), ISUNCOMPRESSED=1 (1 bit), 3 zero padding bits to byte boundary.
    fn brotli_uncompressed_block(data: &[u8]) -> Vec<u8> {
        let mlen_minus_1 = (data.len() - 1) as u32;
        let header_bits: u32 = (mlen_minus_1 << 4) | (1 << 20);
        let mut out = Vec::with_capacity(4 + data.len());
        out.push((header_bits & 0xFF) as u8);
        out.push(((header_bits >> 8) & 0xFF) as u8);
        out.push(((header_bits >> 16) & 0xFF) as u8);
        out.extend_from_slice(data);
        out.push(0x03);
        out
    }
    let br_bytes = brotli_uncompressed_block(payload);

    // 4 KiB gzip bomb tested against an executor configured with a 512-byte decompression cap.
    let mut bomb_enc = GzEncoder::new(Vec::new(), Compression::best());
    bomb_enc.write_all(&vec![b'A'; 4096]).expect("write bomb");
    let bomb_bytes = bomb_enc.finish().expect("finish bomb");

    let seen_accept_encoding = Arc::new(Mutex::new(None::<String>));
    let seen_clone = Arc::clone(&seen_accept_encoding);

    let addr = spawn_http_server(move |req| {
        let seen_clone = Arc::clone(&seen_clone);
        let gzip_bytes = gzip_bytes.clone();
        let deflate_bytes = deflate_bytes.clone();
        let br_bytes = br_bytes.clone();
        let bomb_bytes = bomb_bytes.clone();
        async move {
            let enc_hdr = req
                .headers()
                .get("accept-encoding")
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned);
            *seen_clone.lock().expect("lock") = enc_hdr;
            match req.uri().path() {
                "/gzip" => Response::builder()
                    .status(200)
                    .header("content-type", "application/json")
                    .header("content-encoding", "gzip")
                    .body(Full::new(Bytes::from(gzip_bytes)))
                    .unwrap(),
                "/deflate" => Response::builder()
                    .status(200)
                    .header("content-type", "application/json")
                    .header("content-encoding", "deflate")
                    .body(Full::new(Bytes::from(deflate_bytes)))
                    .unwrap(),
                "/br" => Response::builder()
                    .status(200)
                    .header("content-type", "application/json")
                    .header("content-encoding", "br")
                    .body(Full::new(Bytes::from(br_bytes)))
                    .unwrap(),
                "/bomb" => Response::builder()
                    .status(200)
                    .header("content-encoding", "gzip")
                    .body(Full::new(Bytes::from(bomb_bytes)))
                    .unwrap(),
                "/huge-plain" => Response::builder()
                    .status(200)
                    .header("content-type", "text/plain")
                    .body(Full::new(Bytes::from(vec![b'X'; 4096])))
                    .unwrap(),
                "/redirect-huge" => Response::builder()
                    .status(302)
                    .header("location", "/gzip")
                    .body(Full::new(Bytes::from(vec![b'R'; 4096])))
                    .unwrap(),
                _ => Response::builder()
                    .status(404)
                    .body(Full::new(Bytes::new()))
                    .unwrap(),
            }
        }
    })
    .await;

    let executor = HyperHttpExecutor::new().expect("executor");

    // Act
    let gz_resp = executor
        .execute(
            &prepare_request(
                &ApiRequest::new("Gzip", HttpMethod::Get, format!("http://{addr}/gzip")).unwrap(),
                &ResolvedEnvironment::default(),
                &ResolvedAuth::None,
            )
            .unwrap(),
        )
        .await
        .expect("gzip decoded");
    let deflate_resp = executor
        .execute(
            &prepare_request(
                &ApiRequest::new("Deflate", HttpMethod::Get, format!("http://{addr}/deflate"))
                    .unwrap(),
                &ResolvedEnvironment::default(),
                &ResolvedAuth::None,
            )
            .unwrap(),
        )
        .await
        .expect("deflate decoded");
    let br_resp = executor
        .execute(
            &prepare_request(
                &ApiRequest::new("Brotli", HttpMethod::Get, format!("http://{addr}/br")).unwrap(),
                &ResolvedEnvironment::default(),
                &ResolvedAuth::None,
            )
            .unwrap(),
        )
        .await
        .expect("brotli decoded");

    let bomb_executor = HyperHttpExecutor::new()
        .expect("bomb executor")
        .with_max_decompressed_bytes(512);
    let bomb_err = bomb_executor
        .execute(
            &prepare_request(
                &ApiRequest::new("Bomb", HttpMethod::Get, format!("http://{addr}/bomb")).unwrap(),
                &ResolvedEnvironment::default(),
                &ResolvedAuth::None,
            )
            .unwrap(),
        )
        .await
        .unwrap_err();

    let wire_cap_executor = HyperHttpExecutor::new()
        .expect("wire cap executor")
        .with_max_wire_body_bytes(512);
    let wire_cap_err = wire_cap_executor
        .execute(
            &prepare_request(
                &ApiRequest::new(
                    "HugePlain",
                    HttpMethod::Get,
                    format!("http://{addr}/huge-plain"),
                )
                .unwrap(),
                &ResolvedEnvironment::default(),
                &ResolvedAuth::None,
            )
            .unwrap(),
        )
        .await
        .unwrap_err();

    // Redirect 302 with oversized body succeeds when following redirects because discarded 3xx bodies are skipped
    let mut redir_req = ApiRequest::new(
        "RedirHuge",
        HttpMethod::Get,
        format!("http://{addr}/redirect-huge"),
    )
    .unwrap();
    redir_req.set_request_options(RequestOptionsOverrides {
        follow_redirects: Some(OptionValue::Literal(true)),
        ..RequestOptionsOverrides::default()
    });
    let redir_resp = wire_cap_executor
        .execute(
            &prepare_request(
                &redir_req,
                &ResolvedEnvironment::default(),
                &ResolvedAuth::None,
            )
            .unwrap(),
        )
        .await
        .expect("3xx redirect body skipped");

    // Assert
    assert!(matches!(
        wire_cap_err,
        HttpError::InvalidResponse(ref msg) if msg.contains("wire size limit")
    ));
    assert_eq!(redir_resp.status, 200);
    assert_eq!(redir_resp.body, payload);
    assert_eq!(
        seen_accept_encoding.lock().expect("lock").as_deref(),
        Some("gzip, deflate, br")
    );
    assert_eq!(gz_resp.body, payload);
    assert_eq!(gz_resp.decoded_content_encoding.as_deref(), Some("gzip"));
    assert_eq!(gz_resp.wire_body_len, Some(gzip_len));
    // Raw server-sent Content-Encoding header is preserved untouched
    assert!(
        gz_resp
            .headers
            .iter()
            .any(|(k, v)| k.eq_ignore_ascii_case("content-encoding") && v == "gzip")
    );

    assert_eq!(deflate_resp.body, payload);
    assert_eq!(br_resp.body, payload);
    assert!(matches!(
        bomb_err,
        HttpError::InvalidResponse(ref msg) if msg.contains("decompression limit")
    ));
}

/// Validates `specs/requests/http-transport.md` (HTTP-010).
#[tokio::test]
async fn http_010_connects_through_http_and_socks5_proxies_with_auth_and_no_proxy() {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::net::TcpListener;

    // Arrange: target HTTP server
    let target_addr = spawn_http_server(|req| async move {
        Response::builder()
            .status(200)
            .body(Full::new(Bytes::from(format!(
                "reached:{}",
                req.uri().path()
            ))))
            .unwrap()
    })
    .await;

    // Arrange: HTTP forward proxy verifying Proxy-Authorization header
    let http_proxy_seen = Arc::new(Mutex::new(None::<(String, Option<String>)>));
    let http_proxy_seen_clone = Arc::clone(&http_proxy_seen);
    let http_proxy_addr = spawn_http_server(move |req| {
        let seen = Arc::clone(&http_proxy_seen_clone);
        async move {
            let uri = req.uri().to_string();
            let auth = req
                .headers()
                .get("proxy-authorization")
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned);
            *seen.lock().expect("lock") = Some((uri, auth));
            Response::builder()
                .status(200)
                .body(Full::new(Bytes::from("via-http-proxy")))
                .unwrap()
        }
    })
    .await;

    // Arrange: minimal authenticated SOCKS5 proxy forwarding to `target_addr`
    let socks_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind socks5");
    let socks_addr = socks_listener.local_addr().expect("socks5 addr");
    let socks_auth_ok = Arc::new(Mutex::new(false));
    let socks_auth_clone = Arc::clone(&socks_auth_ok);
    tokio::spawn(async move {
        if let Ok((mut client, _)) = socks_listener.accept().await {
            let mut hdr = [0u8; 4];
            if client.read_exact(&mut hdr).await.is_ok() {
                let _ = client.write_all(&[0x05, 0x02]).await;
                let mut v_ulen = [0u8; 2];
                let _ = client.read_exact(&mut v_ulen).await;
                let mut u = vec![0u8; usize::from(v_ulen[1])];
                let _ = client.read_exact(&mut u).await;
                let mut plen = [0u8; 1];
                let _ = client.read_exact(&mut plen).await;
                let mut p = vec![0u8; usize::from(plen[0])];
                let _ = client.read_exact(&mut p).await;
                let ok = u == b"alice" && p == b"pw123";
                *socks_auth_clone.lock().expect("lock") = ok;
                let _ = client
                    .write_all(&[0x01, if ok { 0x00 } else { 0x01 }])
                    .await;

                let mut req = [0u8; 10];
                if ok && client.read_exact(&mut req).await.is_ok() {
                    let ip = std::net::Ipv4Addr::new(req[4], req[5], req[6], req[7]);
                    let port = u16::from_be_bytes([req[8], req[9]]);
                    if let Ok(mut upstream) = TcpStream::connect((ip, port)).await {
                        let _ = client
                            .write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
                            .await;
                        let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
                    }
                }
            }
        }
    });

    let executor = HyperHttpExecutor::new().expect("executor");

    // Act 1: HTTP proxy with Basic credentials
    let mut req_http_proxy = prepare_request(
        &ApiRequest::new(
            "ViaHttpProxy",
            HttpMethod::Get,
            "http://upstream.example/hello",
        )
        .unwrap(),
        &ResolvedEnvironment::default(),
        &ResolvedAuth::None,
    )
    .unwrap();
    req_http_proxy.set_proxy(Some(
        ResolvedProxy::parse(
            &format!("http://{http_proxy_addr}"),
            Some("bob".to_owned()),
            Some(hopper_core::SecretText::new("secret")),
            "",
        )
        .unwrap(),
    ));
    let http_proxy_resp = executor.execute(&req_http_proxy).await.expect("http proxy");

    // Act 2: SOCKS5 proxy with RFC 1929 username/password auth -> tunnels to target_addr
    let mut req_socks = prepare_request(
        &ApiRequest::new(
            "ViaSocks5",
            HttpMethod::Get,
            format!("http://{target_addr}/socks-ok"),
        )
        .unwrap(),
        &ResolvedEnvironment::default(),
        &ResolvedAuth::None,
    )
    .unwrap();
    req_socks.set_proxy(Some(
        ResolvedProxy::parse(
            &format!("socks5://{socks_addr}"),
            Some("alice".to_owned()),
            Some(hopper_core::SecretText::new("pw123")),
            "",
        )
        .unwrap(),
    ));
    let socks_resp = executor.execute(&req_socks).await.expect("socks5 proxy");

    // Act 3: NO_PROXY bypass goes direct to target_addr even with unreachable proxy
    let mut req_bypass = prepare_request(
        &ApiRequest::new(
            "Bypass",
            HttpMethod::Get,
            format!("http://{target_addr}/direct"),
        )
        .unwrap(),
        &ResolvedEnvironment::default(),
        &ResolvedAuth::None,
    )
    .unwrap();
    req_bypass.set_proxy(Some(
        ResolvedProxy::parse("http://127.0.0.1:1", None, None, "127.0.0.1").unwrap(),
    ));
    let bypass_resp = executor.execute(&req_bypass).await.expect("bypass proxy");

    // Assert
    assert_eq!(http_proxy_resp.text().unwrap(), "via-http-proxy");
    let (seen_uri, seen_auth) = http_proxy_seen
        .lock()
        .unwrap()
        .clone()
        .expect("proxy saw req");
    assert_eq!(seen_uri, "http://upstream.example/hello");
    assert_eq!(seen_auth.as_deref(), Some("Basic Ym9iOnNlY3JldA=="));

    assert!(*socks_auth_ok.lock().unwrap());
    assert_eq!(socks_resp.text().unwrap(), "reached:/socks-ok");
    assert_eq!(bypass_resp.text().unwrap(), "reached:/direct");
}

/// Verifies CookieJar captures `Set-Cookie` on 302 redirect hops using the real unredacted
/// URL and sends matching `Cookie` headers on the redirected hop while keeping `RedirectHop`
/// redacted.
#[tokio::test]
async fn cookie_jar_persists_and_sends_cookies_across_redirects() {
    // Arrange
    let addr = spawn_http_server(|req| async move {
        match req.uri().path() {
            "/login" => Response::builder()
                .status(302)
                .header("set-cookie", "sid=redir-session-42; Path=/; HttpOnly")
                .header("location", "/dashboard")
                .body(Full::new(Bytes::new()))
                .unwrap(),
            "/dashboard" => {
                let cookie = req
                    .headers()
                    .get("cookie")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .to_owned();
                Response::builder()
                    .status(200)
                    .body(Full::new(Bytes::from(format!("cookie:{cookie}"))))
                    .unwrap()
            }
            _ => Response::builder()
                .status(404)
                .body(Full::new(Bytes::new()))
                .unwrap(),
        }
    })
    .await;

    let executor = HyperHttpExecutor::new().expect("executor");
    let jar = hopper_core::CookieJar::new();
    let col_id = hopper_core::CollectionId::new();

    let mut env = ResolvedEnvironment::default();
    env.insert(
        "tok",
        hopper_core::ResolvedValue::Secret(Some(hopper_core::SecretText::new("secret-qs-val"))),
    );

    let mut req = ApiRequest::new(
        "LoginRedirect",
        HttpMethod::Post,
        format!("http://{addr}/login?token={{{{tok}}}}"),
    )
    .unwrap();
    req.set_request_options(hopper_core::RequestOptionsOverrides {
        follow_redirects: Some(hopper_core::OptionValue::Literal(true)),
        ..Default::default()
    });

    let mut prepared = prepare_request(&req, &env, &ResolvedAuth::None).unwrap();
    prepared.set_cookie_jar(Some((col_id, jar.clone())));

    // Act
    let resp = executor.execute(&prepared).await.expect("redirect login");

    // Assert
    assert_eq!(resp.status, 200);
    assert_eq!(resp.text().unwrap(), "cookie:sid=redir-session-42");
    assert_eq!(resp.redirect_chain.len(), 1);
    assert!(!resp.redirect_chain[0].from_url.contains("secret-qs-val"));
    assert_eq!(
        jar.cookie_header_for(col_id, &format!("http://{addr}/dashboard"))
            .as_ref()
            .map(hopper_core::SecretText::expose),
        Some("sid=redir-session-42")
    );
}
