//! Pure-Rust HTTP `CONNECT` tunnel and RFC 1928/1929 SOCKS5 proxy dialers.

use std::net::{IpAddr, SocketAddr};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use hopper_core::{HttpError, ResolvedProxy};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpStream;
use zeroize::Zeroizing;

/// Formats a `Proxy-Authorization: Basic ...` header value when credentials are present.
pub(crate) fn proxy_basic_auth_header(proxy: &ResolvedProxy) -> Option<Zeroizing<String>> {
    let user = proxy.username.as_deref()?;
    let pass = proxy
        .password
        .as_ref()
        .map(hopper_core::SecretText::expose)
        .unwrap_or("");
    let raw = Zeroizing::new(format!("{user}:{pass}"));
    let encoded = Zeroizing::new(BASE64.encode(raw.as_bytes()));
    Some(Zeroizing::new(format!("Basic {}", encoded.as_str())))
}

/// Resolves and connects to a proxy server's TCP endpoint, returning `(stream, addrs_resolved)`.
pub(crate) async fn connect_proxy_tcp(proxy: &ResolvedProxy) -> Result<TcpStream, HttpError> {
    let addrs: Vec<SocketAddr> = tokio::net::lookup_host((proxy.host.as_str(), proxy.port))
        .await
        .map_err(|err| {
            HttpError::Transport(format!(
                "proxy DNS lookup failed for '{}:{}': {err}",
                proxy.host, proxy.port
            ))
        })?
        .collect();
    if addrs.is_empty() {
        return Err(HttpError::Transport(format!(
            "no addresses resolved for proxy '{}:{}'",
            proxy.host, proxy.port
        )));
    }
    let mut last_err: Option<String> = None;
    let multi = addrs.len() > 1;
    for addr in addrs {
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
        "TCP connect to proxy '{}:{}' failed: {}",
        proxy.host,
        proxy.port,
        last_err.unwrap_or_else(|| "unknown error".to_owned())
    )))
}

/// Establishes an HTTP `CONNECT target_host:target_port HTTP/1.1` tunnel through an HTTP proxy.
pub(crate) async fn establish_http_connect_tunnel(
    mut stream: TcpStream,
    proxy: &ResolvedProxy,
    target_host: &str,
    target_port: u16,
    host_has_secret: bool,
) -> Result<TcpStream, HttpError> {
    let authority = if target_host.contains(':') {
        format!("[{target_host}]:{target_port}")
    } else {
        format!("{target_host}:{target_port}")
    };
    let display_authority = if host_has_secret {
        format!("[REDACTED]:{target_port}")
    } else {
        authority.clone()
    };

    let mut req = Zeroizing::new(format!(
        "CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\nProxy-Connection: keep-alive\r\n"
    ));
    if let Some(auth_val) = proxy_basic_auth_header(proxy) {
        req.push_str("Proxy-Authorization: ");
        req.push_str(&auth_val);
        req.push_str("\r\n");
    }
    req.push_str("\r\n");

    stream
        .write_all(req.as_bytes())
        .await
        .map_err(|err| HttpError::Transport(format!("HTTP proxy CONNECT write failed: {err}")))?;

    // Read response header block up to `\r\n\r\n` (bounded to 16 KiB).
    let mut buf = Vec::with_capacity(256);
    let mut byte = [0u8; 1];
    while buf.len() < 16 * 1024 {
        let n = stream.read(&mut byte).await.map_err(|err| {
            HttpError::Transport(format!("HTTP proxy CONNECT read failed: {err}"))
        })?;
        if n == 0 {
            return Err(HttpError::Transport(
                "HTTP proxy closed connection during CONNECT handshake".to_owned(),
            ));
        }
        buf.push(byte[0]);
        if buf.ends_with(b"\r\n\r\n") {
            break;
        }
    }
    if !buf.ends_with(b"\r\n\r\n") {
        return Err(HttpError::Transport(
            "HTTP proxy CONNECT response header exceeded 16 KiB".to_owned(),
        ));
    }

    let head = String::from_utf8_lossy(&buf);
    let status_line = head.lines().next().unwrap_or("");
    let status_code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    if !(200..300).contains(&status_code) {
        return Err(HttpError::Transport(format!(
            "HTTP proxy rejected CONNECT to '{display_authority}': {status_line}"
        )));
    }

    Ok(stream)
}

/// Performs an RFC 1928 (and RFC 1929 username/password) SOCKS5 handshake to tunnel TCP traffic
/// to `target_host:target_port`.
pub(crate) async fn establish_socks5_tunnel(
    mut stream: TcpStream,
    proxy: &ResolvedProxy,
    target_host: &str,
    target_port: u16,
) -> Result<TcpStream, HttpError> {
    let has_auth = proxy.username.is_some();
    let greeting: &[u8] = if has_auth {
        &[0x05, 0x02, 0x00, 0x02] // VER=5, 2 methods: NO AUTH (0x00), USER/PASS (0x02)
    } else {
        &[0x05, 0x01, 0x00] // VER=5, 1 method: NO AUTH (0x00)
    };
    stream
        .write_all(greeting)
        .await
        .map_err(|err| HttpError::Transport(format!("SOCKS5 greeting write failed: {err}")))?;

    let mut method_resp = [0u8; 2];
    stream
        .read_exact(&mut method_resp)
        .await
        .map_err(|err| HttpError::Transport(format!("SOCKS5 greeting read failed: {err}")))?;
    if method_resp[0] != 0x05 {
        return Err(HttpError::Transport(format!(
            "invalid SOCKS5 version byte: {}",
            method_resp[0]
        )));
    }

    match method_resp[1] {
        0x00 => {}
        0x02 => {
            let user = proxy.username.as_deref().unwrap_or("");
            let pass = proxy
                .password
                .as_ref()
                .map(hopper_core::SecretText::expose)
                .unwrap_or("");
            if user.len() > 255 || pass.len() > 255 {
                return Err(HttpError::Transport(
                    "SOCKS5 username/password exceeds 255 bytes".to_owned(),
                ));
            }
            let mut auth_msg = Zeroizing::new(Vec::with_capacity(3 + user.len() + pass.len()));
            auth_msg.push(0x01); // subnegotiation version
            auth_msg.push(user.len() as u8);
            auth_msg.extend_from_slice(user.as_bytes());
            auth_msg.push(pass.len() as u8);
            auth_msg.extend_from_slice(pass.as_bytes());
            stream
                .write_all(&auth_msg)
                .await
                .map_err(|err| HttpError::Transport(format!("SOCKS5 auth write failed: {err}")))?;

            let mut auth_resp = [0u8; 2];
            stream
                .read_exact(&mut auth_resp)
                .await
                .map_err(|err| HttpError::Transport(format!("SOCKS5 auth read failed: {err}")))?;
            if auth_resp[1] != 0x00 {
                return Err(HttpError::Transport(
                    "SOCKS5 proxy rejected username/password authentication".to_owned(),
                ));
            }
        }
        0xFF => {
            return Err(HttpError::Transport(
                "SOCKS5 proxy rejected all offered authentication methods".to_owned(),
            ));
        }
        other => {
            return Err(HttpError::Transport(format!(
                "SOCKS5 proxy selected unsupported auth method {other:#x}"
            )));
        }
    }

    // Send CONNECT request (CMD = 0x01)
    let mut connect_req = Vec::with_capacity(7 + target_host.len());
    connect_req.extend_from_slice(&[0x05, 0x01, 0x00]);
    if let Ok(ip) = target_host.parse::<IpAddr>() {
        match ip {
            IpAddr::V4(v4) => {
                connect_req.push(0x01);
                connect_req.extend_from_slice(&v4.octets());
            }
            IpAddr::V6(v6) => {
                connect_req.push(0x04);
                connect_req.extend_from_slice(&v6.octets());
            }
        }
    } else {
        let host_bytes = target_host.as_bytes();
        if host_bytes.len() > 255 {
            return Err(HttpError::Transport(
                "target host exceeds SOCKS5 255-byte domain limit".to_owned(),
            ));
        }
        connect_req.push(0x03); // Domain name (remote DNS resolution)
        connect_req.push(host_bytes.len() as u8);
        connect_req.extend_from_slice(host_bytes);
    }
    connect_req.extend_from_slice(&target_port.to_be_bytes());

    stream
        .write_all(&connect_req)
        .await
        .map_err(|err| HttpError::Transport(format!("SOCKS5 CONNECT write failed: {err}")))?;

    let mut reply_head = [0u8; 4];
    stream
        .read_exact(&mut reply_head)
        .await
        .map_err(|err| HttpError::Transport(format!("SOCKS5 CONNECT read failed: {err}")))?;
    if reply_head[0] != 0x05 {
        return Err(HttpError::Transport(
            "invalid SOCKS5 reply version".to_owned(),
        ));
    }
    if reply_head[1] != 0x00 {
        return Err(HttpError::Transport(format!(
            "SOCKS5 CONNECT failed with reply code {:#x}",
            reply_head[1]
        )));
    }

    // Drain BND.ADDR + BND.PORT cleanly.
    let addr_len = match reply_head[3] {
        0x01 => 4,
        0x04 => 16,
        0x03 => {
            let mut len_buf = [0u8; 1];
            stream.read_exact(&mut len_buf).await.map_err(|err| {
                HttpError::Transport(format!("SOCKS5 reply domain len read failed: {err}"))
            })?;
            usize::from(len_buf[0])
        }
        other => {
            return Err(HttpError::Transport(format!(
                "invalid SOCKS5 reply address type {other:#x}"
            )));
        }
    };
    let mut discard = vec![0u8; addr_len + 2];
    stream
        .read_exact(&mut discard)
        .await
        .map_err(|err| HttpError::Transport(format!("SOCKS5 reply tail read failed: {err}")))?;

    Ok(stream)
}

#[cfg(test)]
mod tests {
    use super::*;
    use hopper_core::ProxyScheme;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn establish_http_connect_tunnel_redacts_secret_target_host_on_rejection() {
        // Arrange
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("local_addr");
        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.expect("accept");
            let mut req_buf = [0u8; 512];
            let _ = sock.read(&mut req_buf).await;
            let _ = sock
                .write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
                .await;
        });

        let proxy = ResolvedProxy {
            scheme: ProxyScheme::Http,
            host: "127.0.0.1".to_owned(),
            port: addr.port(),
            username: None,
            password: None,
            no_proxy: Vec::new(),
        };
        let stream = TcpStream::connect(addr).await.expect("connect");

        // Act
        let err =
            establish_http_connect_tunnel(stream, &proxy, "secret-tenant.internal", 443, true)
                .await
                .expect_err("403 CONNECT should fail");
        server.await.expect("server join");

        // Assert
        let msg = err.to_string();
        assert!(msg.contains("[REDACTED]:443"), "got: {msg}");
        assert!(!msg.contains("secret-tenant.internal"), "got: {msg}");
    }
}
