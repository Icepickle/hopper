use hopper_core::*;

/// Validates `specs/requests/proxy-and-cookies.md` (NET-002).
#[test]
fn net_002_proxy_parsing_no_proxy_matching_and_debug_redaction() {
    // Arrange
    let proxy = ResolvedProxy::parse(
        "socks5://proxy.corp.local:1080",
        Some("alice".to_owned()),
        Some(SecretText::new("proxy-secret-99")),
        "localhost, 127.0.0.1, .internal.corp, *.svc.local, api.example.com:8443, [::1]:8080, 10.0.0.0/8, fc00::/7",
    )
    .expect("parse socks5 proxy");

    // Act
    let debug_str = format!("{proxy:?}");
    let embedded_err = ResolvedProxy::parse("http://user:pass@proxy.corp:8080", None, None, "")
        .expect_err("embedded URL userinfo must be rejected");

    // Assert
    assert!(embedded_err.contains("embedded username/password"));
    assert_eq!(proxy.scheme, ProxyScheme::Socks5);
    assert_eq!(proxy.host, "proxy.corp.local");
    assert_eq!(proxy.port, 1080);
    assert_eq!(proxy.username.as_deref(), Some("alice"));
    assert!(!debug_str.contains("proxy-secret-99"));

    assert!(proxy.should_bypass("localhost", 80));
    assert!(proxy.should_bypass("127.0.0.1", 8080));
    assert!(proxy.should_bypass("svc.internal.corp", 443));
    assert!(proxy.should_bypass("internal.corp", 443));
    assert!(proxy.should_bypass("api.svc.local", 443));
    assert!(proxy.should_bypass("svc.local", 443));
    assert!(proxy.should_bypass("api.example.com", 8443));
    assert!(!proxy.should_bypass("api.example.com", 443));
    assert!(proxy.should_bypass("::1", 8080));
    assert!(proxy.should_bypass("0:0:0:0:0:0:0:1", 8080));
    assert!(proxy.should_bypass("[::1]", 8080));
    assert!(!proxy.should_bypass("::1", 443));
    assert!(proxy.should_bypass("10.24.5.9", 443));
    assert!(!proxy.should_bypass("11.24.5.9", 443));
    assert!(proxy.should_bypass("fd12::1", 443));
    assert!(!proxy.should_bypass("public.example.org", 443));
}
