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

/// Validates `specs/requests/proxy-and-cookies.md` (NET-003).
#[tokio::test]
async fn net_003_layered_proxy_resolution_handles_global_direct_and_vault_manual() {
    // Arrange
    let vault = InMemorySecretVault::new();
    vault
        .initialize("proxy-master-key")
        .await
        .expect("init vault");
    let enc_pw = vault.encrypt("vault-proxy-pw").await.expect("encrypt pw");

    let mut env = ResolvedEnvironment::default();
    env.insert(
        "proxy_host",
        ResolvedValue::Plain(Some("corp-proxy.internal:8443".to_owned())),
    );
    env.insert(
        "proxy_user",
        ResolvedValue::Plain(Some("corp-svc".to_owned())),
    );

    let global_proxy = GlobalProxyConfig {
        mode: GlobalProxyMode::Manual,
        manual_url: "http://global-proxy.local:8888".to_owned(),
        no_proxy: "localhost".to_owned(),
    };
    let manual_cfg = ProxyConfig::Manual {
        url: "http://{{proxy_host}}".to_owned(),
        username: "{{proxy_user}}".to_owned(),
        password: Some(AuthValue::Secret(Some(enc_pw))),
        no_proxy: "127.0.0.1".to_owned(),
    };

    // Act
    let manual_resolved =
        resolve_collection_proxy(&manual_cfg, &env, &vault, &global_proxy, "https")
            .await
            .expect("resolve manual")
            .expect("proxy present");
    let direct_resolved =
        resolve_collection_proxy(&ProxyConfig::Direct, &env, &vault, &global_proxy, "https")
            .await
            .expect("resolve direct");
    let inherit_resolved =
        resolve_collection_proxy(&ProxyConfig::Inherit, &env, &vault, &global_proxy, "https")
            .await
            .expect("resolve inherit")
            .expect("global proxy present");

    vault.lock().await;
    let locked_err = resolve_collection_proxy(&manual_cfg, &env, &vault, &global_proxy, "https")
        .await
        .expect_err("locked vault must fail decrypt");

    // Assert
    assert_eq!(manual_resolved.host, "corp-proxy.internal");
    assert_eq!(manual_resolved.port, 8443);
    assert_eq!(manual_resolved.username.as_deref(), Some("corp-svc"));
    assert_eq!(
        manual_resolved.password.as_ref().map(|p| p.expose()),
        Some("vault-proxy-pw")
    );
    assert!(direct_resolved.is_none());
    assert_eq!(inherit_resolved.host, "global-proxy.local");
    assert_eq!(inherit_resolved.port, 8888);
    assert_eq!(locked_err, ProxyResolutionError::Vault(VaultError::Locked));
}
