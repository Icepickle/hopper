use hopper_core::*;

/// Validates `specs/requests/proxy-and-cookies.md` (NET-001).
#[test]
fn net_001_cookie_jar_isolates_collections_matches_scope_and_wipes_on_clear() {
    // Arrange
    let jar = CookieJar::new();
    let col_a = CollectionId::new();
    let col_b = CollectionId::new();

    // Act
    jar.store_from_response(
        col_a,
        "https://api.example.com/v1/login",
        &[
            (
                "Set-Cookie".to_owned(),
                "sid=secret-session-1; Path=/; Secure; HttpOnly".to_owned(),
            ),
            (
                "Set-Cookie".to_owned(),
                "prefs=dark; Domain=.example.com; Path=/v1".to_owned(),
            ),
            ("Set-Cookie".to_owned(), "legacy=v1; Path=/".to_owned()),
        ],
    );

    let https_match = jar.cookie_header_for(col_a, "https://api.example.com/v1/orders");
    let http_match = jar.cookie_header_for(col_a, "http://api.example.com/v1/orders");
    let other_col_match = jar.cookie_header_for(col_b, "https://api.example.com/v1/orders");

    // Delete sid via Max-Age=0, prefs via IMF-fixdate Expires, and legacy via RFC 850 Expires
    jar.store_from_response(
        col_a,
        "https://api.example.com/v1/logout",
        &[
            (
                "Set-Cookie".to_owned(),
                "sid=; Path=/; Max-Age=0".to_owned(),
            ),
            (
                "Set-Cookie".to_owned(),
                "prefs=; Domain=.example.com; Path=/v1; Expires=Thu, 01 Jan 1970 00:00:00 GMT"
                    .to_owned(),
            ),
            (
                "Set-Cookie".to_owned(),
                "legacy=; Path=/; Expires=Sunday, 06-Nov-94 08:49:37 GMT".to_owned(),
            ),
        ],
    );
    let after_logout = jar.cookie_header_for(col_a, "https://api.example.com/v1/orders");
    jar.clear_all();

    // Assert
    assert_eq!(
        https_match.as_ref().map(SecretText::expose),
        Some("prefs=dark; sid=secret-session-1; legacy=v1")
    );
    // Secure cookie must NOT be sent over plain HTTP
    assert_eq!(
        http_match.as_ref().map(SecretText::expose),
        Some("prefs=dark; legacy=v1")
    );
    // Collection isolation
    assert!(other_col_match.is_none());
    // Max-Age=0 and past Expires both removed their cookies
    assert!(after_logout.is_none());
    // Debug redacts values
    assert!(!format!("{jar:?}").contains("secret-session-1"));
    // Max-Age overflow (hostile i64::MAX) must never panic
    jar.store_from_response(
        col_a,
        "https://api.example.com/v1/login",
        &[(
            "Set-Cookie".to_owned(),
            format!("long_lived=ok; Path=/; Max-Age={}", i64::MAX),
        )],
    );
    assert_eq!(
        jar.cookie_header_for(col_a, "https://api.example.com/v1/orders")
            .as_ref()
            .map(SecretText::expose),
        Some("long_lived=ok")
    );

    // Reject Domain= on IP-literal hosts (RFC 6265 §5.1.3) and bare single-label TLDs
    jar.store_from_response(
        col_a,
        "http://127.0.0.1:8080/login",
        &[(
            "Set-Cookie".to_owned(),
            "ip_dom=bad; Domain=127.0.0.1; Path=/".to_owned(),
        )],
    );
    assert!(
        jar.cookie_header_for(col_a, "http://127.0.0.1:8080/")
            .is_none()
    );
    jar.store_from_response(
        col_a,
        "https://api.example.com/login",
        &[(
            "Set-Cookie".to_owned(),
            "tld=bad; Domain=com; Path=/".to_owned(),
        )],
    );
    assert!(
        !jar.cookie_header_for(col_a, "https://api.example.com/")
            .is_some_and(|c| c.expose().contains("tld=bad"))
    );

    // Cap cookies per collection to MAX_COOKIES_PER_COLLECTION
    jar.clear_collection(col_a);
    let many_headers: Vec<(String, String)> = (0..(MAX_COOKIES_PER_COLLECTION + 20))
        .map(|i| ("Set-Cookie".to_owned(), format!("c{i}=v{i}; Path=/")))
        .collect();
    jar.store_from_response(col_a, "https://api.example.com/", &many_headers);
    assert_eq!(jar.count_for_collection(col_a), MAX_COOKIES_PER_COLLECTION);

    // Reject single oversized cookies (> MAX_COOKIE_BYTES_PER_COOKIE), cap total bytes per
    // collection (MAX_COOKIE_BYTES_PER_COLLECTION), reject trailing-dot single-label TLDs, and
    // ignore empty Domain= attributes per RFC 6265 §5.2.3.
    jar.clear_collection(col_a);
    let huge_val = "x".repeat(hopper_core::MAX_COOKIE_BYTES_PER_COOKIE + 1);
    jar.store_from_response(
        col_a,
        "https://api.example.com/",
        &[("Set-Cookie".to_owned(), format!("oversized={huge_val}"))],
    );
    assert_eq!(jar.count_for_collection(col_a), 0);

    let chunk_val = "y".repeat(3000);
    let big_headers: Vec<(String, String)> = (0..30)
        .map(|i| ("Set-Cookie".to_owned(), format!("b{i}={chunk_val}; Path=/")))
        .collect();
    jar.store_from_response(col_a, "https://api.example.com/", &big_headers);
    assert!(jar.count_for_collection(col_a) < 30);
    assert!(
        jar.cookie_header_for(col_a, "https://api.example.com/")
            .expect("some cookies kept")
            .expose()
            .contains("b29=")
    );

    jar.clear_collection(col_a);
    jar.store_from_response(
        col_a,
        "https://api.example.com./",
        &[(
            "Set-Cookie".to_owned(),
            "tld_dot=bad; Domain=com.; Path=/".to_owned(),
        )],
    );
    assert_eq!(jar.count_for_collection(col_a), 0);
    jar.store_from_response(
        col_a,
        "https://api.example.com/",
        &[(
            "Set-Cookie".to_owned(),
            "empty_dom=ok; Domain=; Path=/".to_owned(),
        )],
    );
    assert_eq!(
        jar.cookie_header_for(col_a, "https://api.example.com/")
            .as_ref()
            .map(SecretText::expose),
        Some("empty_dom=ok")
    );
    assert!(
        jar.cookie_header_for(col_a, "https://sub.api.example.com/")
            .is_none()
    );

    // Trailing-dot FQDNs normalize consistently between storage and matching.
    jar.clear_collection(col_a);
    jar.store_from_response(
        col_a,
        "https://api.example.com./login",
        &[(
            "Set-Cookie".to_owned(),
            "fqdn=ok; Domain=example.com.; Path=/".to_owned(),
        )],
    );
    assert_eq!(
        jar.cookie_header_for(col_a, "https://api.example.com./v1")
            .as_ref()
            .map(SecretText::expose),
        Some("fqdn=ok")
    );

    // Epoch guard rejects stale in-flight Set-Cookie writes after clear_collection or clear_all.
    jar.clear_all();
    let epoch_before_col_clear = jar.epoch(col_a);
    jar.clear_collection(col_a);
    assert!(!jar.store_from_response_if_epoch(
        epoch_before_col_clear,
        col_a,
        "https://api.example.com/",
        &[("Set-Cookie".to_owned(), "stale=1; Path=/".to_owned())],
    ));
    assert_eq!(jar.count_for_collection(col_a), 0);

    let epoch_before_global_clear = jar.epoch(col_a);
    jar.clear_all();
    assert!(!jar.store_from_response_if_epoch(
        epoch_before_global_clear,
        col_a,
        "https://api.example.com/",
        &[("Set-Cookie".to_owned(), "stale2=1; Path=/".to_owned())],
    ));
    assert_eq!(jar.count_for_collection(col_a), 0);
}
