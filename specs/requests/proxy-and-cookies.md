# Feature: Collection Cookie Jar & Layered HTTP/SOCKS5 Proxy

**Area:** requests  
**Status:** Active

## Context

Hopper isolates session cookies in a zeroizing, in-memory-only `CookieJar` per collection (opt-in per collection, never persisted to disk, wiped on vault lock / workspace switch / clear) and supports layered HTTP/SOCKS5 proxies: non-secret global defaults in `AppConfig` (`Direct` / `SystemEnv` / `Manual`) and per-collection `ProxyConfig` overrides with vault-encrypted proxy passwords.

## Scenarios

### NET-001: In-memory Cookie Jar isolates collections, honors Domain/Path/Secure/Max-Age/Expires, redacts Debug, and wipes on clear

- **Given** a `CookieJar` and two collections (`col_a`, `col_b`) where `col_a` receives `Set-Cookie` headers with `Secure`, `Domain`, `Path`, and subsequent `Max-Age=0` and past `Expires` deletions
- **When** `store_from_response`, `cookie_header_for`, and `clear_all` execute
- **Then** `https://` requests in `col_a` receive matching cookies sorted by path specificity, `http://` requests omit `Secure` cookies, `col_b` receives zero cookies from `col_a`, `Max-Age=0` and past `Expires` remove cookies, `Debug` output redacts values, and `clear_all` empties all buckets

### NET-002: ResolvedProxy parses HTTP/SOCKS5 URLs, rejects embedded URL credentials, evaluates NO_PROXY (hosts, ports, IPv6, CIDR), and redacts passwords in Debug

- **Given** a `socks5://proxy.corp.local:1080` proxy with username, `SecretText` password, and `no_proxy` rules covering hosts, subdomains, `host:port`, bracketed IPv6 (`[::1]:8080`), and IPv4/IPv6 CIDRs (`10.0.0.0/8`, `fc00::/7`), plus a URL containing embedded `user:pass@` userinfo
- **When** `ResolvedProxy::parse` and `should_bypass` run
- **Then** embedded URL userinfo is rejected, scheme/host/port/username parse accurately, `Debug` output redacts the password, matching hosts/subdomains/ports/IPv6/CIDR entries bypass the proxy, and non-matching hosts use the proxy

### NET-003: Layered proxy resolution combines GlobalProxyConfig, Collection ProxyConfig overrides, templates, and vault passwords

- **Given** a `GlobalProxyConfig` set to `Manual` (`http://global-proxy.local:8888`) and an unlocked `SecretVault` storing an encrypted password for a collection `ProxyConfig::Manual` override using `{{proxy_host}}` and `{{proxy_user}}` templates
- **When** `resolve_collection_proxy` runs for `ProxyConfig::Manual`, `ProxyConfig::Direct`, and `ProxyConfig::Inherit`
- **Then** `Manual` expands templates and decrypts the vault password, `Direct` returns `None`, `Inherit` resolves the `GlobalProxyConfig` target, and resolving `Manual` while the vault is locked returns `ProxyResolutionError::Vault(VaultError::Locked)`
