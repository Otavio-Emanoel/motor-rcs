//! Shared `rustls` TLS client configuration (WebPKI roots + ring crypto provider)
//! and lightweight HTTP/HTTPS request helper for OAuth2 token exchange and OIDC JWKS refresh.

use std::sync::{Arc, OnceLock};
use std::time::Duration;

use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited};
use hyper::client::conn::http1;
use hyper::{Method, Request, StatusCode};
use hyper_util::rt::TokioIo;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use tokio::net::TcpStream;
use tokio_rustls::client::TlsStream;
use tokio_rustls::TlsConnector;

const MAX_HELPER_RESPONSE_BYTES: usize = 256 * 1024;

static H2_CLIENT_CONFIG: OnceLock<Arc<ClientConfig>> = OnceLock::new();
static HTTP1_CLIENT_CONFIG: OnceLock<Arc<ClientConfig>> = OnceLock::new();

fn build_base_client_config(alpn: Vec<Vec<u8>>) -> Arc<ClientConfig> {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());

    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("valid default TLS protocol versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols = alpn;
    Arc::new(cfg)
}

/// Shared TLS client configuration advertising ALPN `h2` (for Google RBM HTTP/2 gateway).
pub fn h2_client_config() -> Arc<ClientConfig> {
    Arc::clone(H2_CLIENT_CONFIG.get_or_init(|| build_base_client_config(vec![b"h2".to_vec()])))
}

/// Shared TLS client configuration advertising ALPN `http/1.1` (for OAuth2, JWKS, webhooks).
pub fn http1_client_config() -> Arc<ClientConfig> {
    Arc::clone(
        HTTP1_CLIENT_CONFIG
            .get_or_init(|| build_base_client_config(vec![b"http/1.1".to_vec()])),
    )
}

/// Converts a hostname or IP literal (with optional IPv6 brackets) into a `rustls` [`ServerName`].
pub fn server_name_for_host(host: &str) -> anyhow::Result<ServerName<'static>> {
    let clean = host
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_owned();
    ServerName::try_from(clean)
        .map_err(|_| anyhow::anyhow!("invalid TLS server name: {host:?}"))
}

/// Performs a bounded-timeout TLS handshake on an established `TcpStream`.
pub async fn connect_tls_stream(
    tcp: TcpStream,
    host: &str,
    config: Arc<ClientConfig>,
    timeout: Duration,
) -> anyhow::Result<TlsStream<TcpStream>> {
    let server_name = server_name_for_host(host)?;
    let connector = TlsConnector::from(config);
    tokio::time::timeout(timeout, connector.connect(server_name, tcp))
        .await
        .map_err(|_| anyhow::anyhow!("TLS handshake timed out for {host}"))?
        .map_err(|e| anyhow::anyhow!("TLS handshake failed for {host}: {e}"))
}

/// Parsed URL components for `http://` and `https://` requests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedHttpUrl {
    pub use_tls: bool,
    pub host: String,
    pub port: u16,
    pub path_and_query: String,
    pub host_header: String,
}

/// Parses an `http://` or `https://` URL into host, port, path/query, and `Host` header.
pub fn parse_http_url(url: &str) -> anyhow::Result<ParsedHttpUrl> {
    let trimmed = url.trim();
    let (use_tls, rest) = if let Some(r) = trimmed.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = trimmed.strip_prefix("http://") {
        (false, r)
    } else {
        anyhow::bail!("unsupported URL scheme (expected http:// or https://)");
    };

    let (authority, path_and_query) = match rest.find('/') {
        Some(idx) => (&rest[..idx], rest[idx..].to_string()),
        None => (rest, "/".to_string()),
    };
    // Strip optional userinfo if present (never log or forward it).
    let host_port = authority
        .rsplit_once('@')
        .map(|(_, hp)| hp)
        .unwrap_or(authority);

    let default_port = if use_tls { 443 } else { 80 };
    let (host, port) = if host_port.starts_with('[') {
        let close = host_port
            .find(']')
            .ok_or_else(|| anyhow::anyhow!("invalid IPv6 literal in URL"))?;
        let h = &host_port[1..close];
        let after = &host_port[close + 1..];
        let p = if let Some(ps) = after.strip_prefix(':') {
            ps.parse::<u16>()
                .map_err(|_| anyhow::anyhow!("invalid port in URL"))?
        } else if after.is_empty() {
            default_port
        } else {
            anyhow::bail!("invalid authority in URL");
        };
        (h.to_string(), p)
    } else if let Some((h, ps)) = host_port.rsplit_once(':') {
        let p = ps
            .parse::<u16>()
            .map_err(|_| anyhow::anyhow!("invalid port in URL"))?;
        (h.to_string(), p)
    } else {
        (host_port.to_string(), default_port)
    };

    if host.is_empty() || port == 0 {
        anyhow::bail!("empty host or port 0 in URL");
    }

    let is_ipv6 = host.contains(':');
    let host_header = if port == default_port {
        if is_ipv6 {
            format!("[{host}]")
        } else {
            host.clone()
        }
    } else if is_ipv6 {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };

    Ok(ParsedHttpUrl {
        use_tls,
        host,
        port,
        path_and_query,
        host_header,
    })
}

/// Executes a bounded-timeout HTTP/1.1 request over plain TCP or `rustls` TLS.
/// Response body is capped at 256 KiB.
pub async fn simple_https_request(
    method: Method,
    url: &str,
    headers: &[(&str, &str)],
    body: Bytes,
    timeout: Duration,
) -> anyhow::Result<(StatusCode, Bytes)> {
    let parsed = parse_http_url(url)?;
    tokio::time::timeout(timeout, async move {
        let tcp = TcpStream::connect((parsed.host.as_str(), parsed.port)).await?;
        let _ = tcp.set_nodelay(true);

        let mut req_builder = Request::builder()
            .method(method)
            .uri(&parsed.path_and_query)
            .header("host", &parsed.host_header)
            .header("connection", "close");
        for (k, v) in headers {
            req_builder = req_builder.header(*k, *v);
        }
        let req = req_builder.body(Full::new(body))?;

        let resp = if parsed.use_tls {
            let tls = connect_tls_stream(tcp, &parsed.host, http1_client_config(), timeout).await?;
            let (mut sender, conn) = http1::handshake(TokioIo::new(tls)).await?;
            tokio::spawn(async move {
                let _ = conn.await;
            });
            sender.send_request(req).await?
        } else {
            let (mut sender, conn) = http1::handshake(TokioIo::new(tcp)).await?;
            tokio::spawn(async move {
                let _ = conn.await;
            });
            sender.send_request(req).await?
        };

        let status = resp.status();
        let collected = Limited::new(resp.into_body(), MAX_HELPER_RESPONSE_BYTES)
            .collect()
            .await
            .map_err(|e| anyhow::anyhow!("response body error: {e}"))?;
        Ok((status, collected.to_bytes()))
    })
    .await
    .map_err(|_| anyhow::anyhow!("HTTP request timed out"))?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_shared_tls_configs_and_parses_urls() {
        let h2 = h2_client_config();
        assert_eq!(h2.alpn_protocols, vec![b"h2".to_vec()]);
        let h1 = http1_client_config();
        assert_eq!(h1.alpn_protocols, vec![b"http/1.1".to_vec()]);

        assert!(server_name_for_host("rcsbusinessmessaging.googleapis.com").is_ok());
        assert!(server_name_for_host("127.0.0.1").is_ok());
        assert!(server_name_for_host("[::1]").is_ok());

        let u = parse_http_url("https://oauth2.googleapis.com/token").unwrap();
        assert!(u.use_tls);
        assert_eq!(u.host, "oauth2.googleapis.com");
        assert_eq!(u.port, 443);
        assert_eq!(u.host_header, "oauth2.googleapis.com");
        assert_eq!(u.path_and_query, "/token");

        let u2 = parse_http_url("http://127.0.0.1:9090/jwks?v=1").unwrap();
        assert!(!u2.use_tls);
        assert_eq!(u2.host, "127.0.0.1");
        assert_eq!(u2.port, 9090);
        assert_eq!(u2.host_header, "127.0.0.1:9090");
        assert_eq!(u2.path_and_query, "/jwks?v=1");
    }
}
