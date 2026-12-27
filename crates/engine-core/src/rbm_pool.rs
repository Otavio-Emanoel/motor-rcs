//! Persistent HTTP/2 connection pool to the RBM gateway (Google RBM HTTPS/TLS or local `rbm-mock` h2c)
//! per worker thread (lock-free `RefCell`), with fresh DNS on reconnect, HTTP/2 keepalive,
//! OAuth2 Bearer injection + 401 single-refresh retry, `Retry-After` parsing, and strict RBM v1 dispatch.

use std::cell::{Cell, RefCell};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::client::conn::http2::{self, SendRequest};
use hyper::{HeaderMap, Method, Request, StatusCode};
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio_rustls::client::TlsStream;

use crate::oauth::OAuthTokenManager;
use crate::rbm_payload;
use crate::tls;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
const DISPATCH_TIMEOUT: Duration = Duration::from_secs(5);
const REVOKE_TIMEOUT: Duration = Duration::from_millis(500);
const MAX_RESP_DRAIN_BYTES: usize = 64 * 1024;

/// Target endpoint for the RBM HTTP/2 gateway (either `https://...` TLS or plaintext h2c).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RbmEndpoint {
    pub use_tls: bool,
    pub host: String,
    pub port: u16,
}

impl RbmEndpoint {
    /// Parses an endpoint string such as `"https://rcsbusinessmessaging.googleapis.com"`,
    /// `"http://127.0.0.1:8081"`, or bare `"127.0.0.1:8081"` / `"rbm-mock:8081"`.
    pub fn parse(raw: &str) -> anyhow::Result<Self> {
        let trimmed = raw.trim().trim_end_matches('/');
        if trimmed.starts_with("https://") || trimmed.starts_with("http://") {
            let parsed = tls::parse_http_url(trimmed)?;
            return Ok(Self {
                use_tls: parsed.use_tls,
                host: parsed.host,
                port: parsed.port,
            });
        }
        // Bare host:port (plaintext h2c, backward-compatible with `--rbm-addr 127.0.0.1:8081`).
        let parsed = tls::parse_http_url(&format!("http://{trimmed}"))?;
        Ok(Self {
            use_tls: false,
            host: parsed.host,
            port: parsed.port,
        })
    }

    /// Creates a plaintext h2c endpoint from an already-resolved [`SocketAddr`].
    pub fn from_socket_addr(addr: SocketAddr) -> Self {
        Self {
            use_tls: false,
            host: addr.ip().to_string(),
            port: addr.port(),
        }
    }

    /// Returns the RFC 3986 authority string (`host` or `host:port`), omitting default ports.
    pub fn authority(&self) -> String {
        let default_port = if self.use_tls { 443 } else { 80 };
        let is_ipv6 = self.host.contains(':');
        if self.port == default_port {
            if is_ipv6 {
                format!("[{}]", self.host)
            } else {
                self.host.clone()
            }
        } else if is_ipv6 {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }

    /// Formats the request URI for HTTP/2: full `https://authority/path` when TLS is enabled,
    /// or origin-form `/path` for local plaintext h2c endpoints.
    #[cfg(test)]
    fn request_uri(&self, path_and_query: &str) -> String {
        if self.use_tls {
            format!("https://{}{}", self.authority(), path_and_query)
        } else {
            path_and_query.to_string()
        }
    }

    /// Builds a dispatch URI directly into a single pre-sized String (1 alloc instead of 4).
    fn build_dispatch_uri(&self, msisdn: &str, msg_id: &str) -> String {
        let mut out = String::with_capacity(
            (if self.use_tls { self.host.len() + 16 } else { 0 })
                + 38
                + msisdn.len()
                + msg_id.len(),
        );
        if self.use_tls {
            out.push_str("https://");
            out.push_str(&self.authority());
        }
        out.push_str("/v1/phones/");
        push_encoded_path_segment(&mut out, msisdn);
        out.push_str("/agentMessages?messageId=");
        push_encoded_query_value(&mut out, msg_id);
        out
    }

    /// Builds a revoke URI directly into a single pre-sized String.
    fn build_revoke_uri(&self, msisdn: &str, msg_id: &str) -> String {
        let mut out = String::with_capacity(
            (if self.use_tls { self.host.len() + 16 } else { 0 })
                + 28
                + msisdn.len()
                + msg_id.len(),
        );
        if self.use_tls {
            out.push_str("https://");
            out.push_str(&self.authority());
        }
        out.push_str("/v1/phones/");
        push_encoded_path_segment(&mut out, msisdn);
        out.push_str("/agentMessages/");
        push_encoded_path_segment(&mut out, msg_id);
        out
    }
}

/// Outcome of an RBM HTTP/2 dispatch attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RbmOutcome {
    /// Upstream accepted the message (2xx or 409 Conflict for an already-accepted `messageId`).
    Accepted,
    /// Recipient does not support RCS (404 / 422); trigger channel fallback immediately.
    NoRcs,
    /// Non-retryable 4xx client/auth/payload rejection; fail immediately without DLQ retry.
    PermanentError(u16),
    /// Transient throttling or server error (408 / 429 / 5xx); retry with backoff / `Retry-After`.
    RetryableError {
        status: u16,
        retry_after_secs: Option<u64>,
    },
}

enum MaybeTlsStream {
    Plain(TcpStream),
    Tls(Box<TlsStream<TcpStream>>),
}

impl AsyncRead for MaybeTlsStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_read(cx, buf),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for MaybeTlsStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_write(cx, buf),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_flush(cx),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_shutdown(cx),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
        }
    }
}

/// Pool of persistent HTTP/2 connections owned exclusively by a single worker runtime.
pub struct RbmClientPool {
    endpoint: RbmEndpoint,
    oauth: Option<Arc<OAuthTokenManager>>,
    conns: Vec<RefCell<Option<SendRequest<Full<Bytes>>>>>,
    next_idx: Cell<usize>,
}

impl RbmClientPool {
    /// Creates a plaintext h2c pool with `size` persistent HTTP/2 slots targeting `target`.
    pub fn new(target: SocketAddr, size: usize) -> Self {
        Self::with_endpoint(RbmEndpoint::from_socket_addr(target), size, None)
    }

    /// Creates a pool for `endpoint` (TLS or h2c) with optional OAuth2 bearer token manager.
    pub fn with_endpoint(
        endpoint: RbmEndpoint,
        size: usize,
        oauth: Option<Arc<OAuthTokenManager>>,
    ) -> Self {
        let size = size.max(1);
        let mut conns = Vec::with_capacity(size);
        for _ in 0..size {
            conns.push(RefCell::new(None));
        }
        Self {
            endpoint,
            oauth,
            conns,
            next_idx: Cell::new(0),
        }
    }

    /// Pre-warms all HTTP/2 connections in the pool.
    pub async fn warmup(&self) {
        for slot in &self.conns {
            if slot.borrow().is_none() {
                if let Ok(sender) = connect_h2(&self.endpoint).await {
                    *slot.borrow_mut() = Some(sender);
                }
            }
        }
    }

    /// Acquires (or reconnects) the next persistent HTTP/2 sender slot and returns `(slot_idx, sender)`.
    async fn next_sender(&self) -> anyhow::Result<(usize, SendRequest<Full<Bytes>>)> {
        let cur = self.next_idx.get();
        self.next_idx.set(cur.wrapping_add(1));
        let idx = cur % self.conns.len();

        let existing = {
            let slot = self.conns[idx].borrow();
            match slot.as_ref() {
                Some(s) if !s.is_closed() => Some(s.clone()),
                _ => None,
            }
        };

        let mut sender = match existing {
            Some(s) => s,
            None => {
                let fresh = connect_h2(&self.endpoint).await?;
                *self.conns[idx].borrow_mut() = Some(fresh.clone());
                fresh
            }
        };

        if sender.ready().await.is_err() {
            let fresh = connect_h2(&self.endpoint).await?;
            *self.conns[idx].borrow_mut() = Some(fresh.clone());
            sender = fresh;
            sender.ready().await?;
        }

        Ok((idx, sender))
    }

    async fn reconnect_slot(&self, idx: usize) -> anyhow::Result<SendRequest<Full<Bytes>>> {
        *self.conns[idx].borrow_mut() = None;
        let mut fresh = connect_h2(&self.endpoint).await?;
        fresh.ready().await?;
        *self.conns[idx].borrow_mut() = Some(fresh.clone());
        Ok(fresh)
    }

    async fn resolve_bearer(&self, agent_gw_id: Option<&str>) -> anyhow::Result<Option<String>> {
        let Some(ref mgr) = self.oauth else {
            return Ok(None);
        };
        if !mgr.has_credentials_configured() {
            return Ok(None);
        }
        mgr.get_or_refresh_async(agent_gw_id).await
    }

    async fn send_once(
        &self,
        method: Method,
        uri: &str,
        msg_id: &str,
        bearer: Option<&str>,
        body: Bytes,
        timeout: Duration,
    ) -> anyhow::Result<(StatusCode, HeaderMap)> {
        let (slot_idx, mut sender) = self.next_sender().await?;
        let req = build_request(&method, uri, msg_id, bearer, body.clone())?;

        let resp_res = tokio::time::timeout(timeout, sender.send_request(req)).await;
        let resp = match resp_res {
            Ok(Ok(r)) => r,
            Ok(Err(_transport_err)) => {
                // Single stale-connection reconnect retry on transport reset/closure.
                let mut fresh = self.reconnect_slot(slot_idx).await?;
                let retry_req = build_request(&method, uri, msg_id, bearer, body)?;
                tokio::time::timeout(timeout, fresh.send_request(retry_req))
                    .await
                    .map_err(|_| anyhow::anyhow!("RBM request timed out after reconnect"))??
            }
            Err(_) => {
                *self.conns[slot_idx].borrow_mut() = None;
                anyhow::bail!("RBM request timed out after {:?}", timeout);
            }
        };

        let status = resp.status();
        let headers = resp.headers().clone();
        drain_body_bounded(resp.into_body()).await;
        Ok((status, headers))
    }

    /// Dispatches a strict RBM v1 message payload over a persistent HTTP/2 connection.
    ///
    /// Includes `?messageId={msg_id}` on the query string so upstream RBM deduplicates
    /// crash-replayed messages, attaches `Authorization: Bearer` when OAuth credentials are
    /// configured, retries once on HTTP 401 after refreshing the token, and parses `Retry-After`.
    pub async fn dispatch(
        &self,
        msg_id: &str,
        msisdn: &str,
        payload: Bytes,
        ttl_secs: Option<u64>,
    ) -> anyhow::Result<RbmOutcome> {
        self.dispatch_for_agent(msg_id, msisdn, None, payload, ttl_secs)
            .await
    }

    /// Agent-scoped dispatch attaching per-agent OAuth credentials when configured.
    pub async fn dispatch_for_agent(
        &self,
        msg_id: &str,
        msisdn: &str,
        agent_gw_id: Option<&str>,
        payload: Bytes,
        ttl_secs: Option<u64>,
    ) -> anyhow::Result<RbmOutcome> {
        let uri = self.endpoint.build_dispatch_uri(msisdn, msg_id);
        let rbm_body = rbm_payload::prepare_rbm_dispatch_body(&payload, ttl_secs);

        let bearer = self.resolve_bearer(agent_gw_id).await?;
        let (mut status, mut headers) = self
            .send_once(
                Method::POST,
                &uri,
                msg_id,
                bearer.as_deref(),
                rbm_body.clone(),
                DISPATCH_TIMEOUT,
            )
            .await?;

        if status == StatusCode::UNAUTHORIZED {
            if let Some(ref mgr) = self.oauth {
                if mgr.has_credentials_configured() {
                    mgr.invalidate_on_401(agent_gw_id);
                    if let Ok(Some(fresh_tok)) = mgr.get_or_refresh_async(agent_gw_id).await {
                        let (retry_status, retry_headers) = self
                            .send_once(
                                Method::POST,
                                &uri,
                                msg_id,
                                Some(&fresh_tok),
                                rbm_body,
                                DISPATCH_TIMEOUT,
                            )
                            .await?;
                        status = retry_status;
                        headers = retry_headers;
                    }
                }
            }
        }

        Ok(classify_rbm_status(status, &headers))
    }

    /// Attempts to revoke an undelivered RBM message (`DELETE .../agentMessages/{msg_id}`)
    /// before triggering SMS fallback so the handset does not receive both channels.
    pub async fn revoke(&self, msisdn: &str, msg_id: &str) -> anyhow::Result<bool> {
        self.revoke_for_agent(msisdn, msg_id, None).await
    }

    /// Agent-scoped RBM revoke attaching OAuth2 Bearer authorization when configured.
    pub async fn revoke_for_agent(
        &self,
        msisdn: &str,
        msg_id: &str,
        agent_gw_id: Option<&str>,
    ) -> anyhow::Result<bool> {
        let uri = self.endpoint.build_revoke_uri(msisdn, msg_id);

        let bearer = self.resolve_bearer(agent_gw_id).await.ok().flatten();
        let (mut status, _) = self
            .send_once(
                Method::DELETE,
                &uri,
                msg_id,
                bearer.as_deref(),
                Bytes::new(),
                REVOKE_TIMEOUT,
            )
            .await?;

        if status == StatusCode::UNAUTHORIZED {
            if let Some(ref mgr) = self.oauth {
                if mgr.has_credentials_configured() {
                    mgr.invalidate_on_401(agent_gw_id);
                    if let Ok(Some(fresh_tok)) = mgr.get_or_refresh_async(agent_gw_id).await {
                        if let Ok((retry_status, _)) = self
                            .send_once(
                                Method::DELETE,
                                &uri,
                                msg_id,
                                Some(&fresh_tok),
                                Bytes::new(),
                                REVOKE_TIMEOUT,
                            )
                            .await
                        {
                            status = retry_status;
                        }
                    }
                }
            }
        }

        Ok(status.is_success())
    }
}

fn build_request(
    method: &Method,
    uri: &str,
    msg_id: &str,
    bearer: Option<&str>,
    body: Bytes,
) -> anyhow::Result<Request<Full<Bytes>>> {
    let mut builder = Request::builder().method(method.clone()).uri(uri);
    if *method == Method::POST {
        builder = builder.header("content-type", "application/json");
    }
    if !msg_id.is_empty() && msg_id.bytes().all(|b| (0x21..=0x7E).contains(&b)) {
        builder = builder.header("x-message-id", msg_id);
    }
    if let Some(tok) = bearer {
        builder = builder.header("authorization", format!("Bearer {tok}"));
    }
    Ok(builder.body(Full::new(body))?)
}

fn classify_rbm_status(status: StatusCode, headers: &HeaderMap) -> RbmOutcome {
    if status.is_success() || status == StatusCode::CONFLICT {
        RbmOutcome::Accepted
    } else if status == StatusCode::NOT_FOUND || status == StatusCode::UNPROCESSABLE_ENTITY {
        RbmOutcome::NoRcs
    } else if status == StatusCode::TOO_MANY_REQUESTS
        || status == StatusCode::REQUEST_TIMEOUT
        || status.is_server_error()
    {
        RbmOutcome::RetryableError {
            status: status.as_u16(),
            retry_after_secs: parse_retry_after_secs(headers),
        }
    } else {
        RbmOutcome::PermanentError(status.as_u16())
    }
}

/// Parses an integer `Retry-After` delay in seconds, clamped to `[1, 300]`.
pub fn parse_retry_after_secs(headers: &HeaderMap) -> Option<u64> {
    let raw = headers.get("retry-after")?.to_str().ok()?.trim();
    raw.parse::<u64>().ok().map(|s| s.clamp(1, 300))
}

#[inline]
fn push_encoded_path_segment(out: &mut String, input: &str) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    for &b in input.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~' | b'+') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0F) as usize] as char);
        }
    }
}

#[inline]
fn push_encoded_query_value(out: &mut String, input: &str) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    for &b in input.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0F) as usize] as char);
        }
    }
}

/// Percent-encodes unsafe bytes in a URI path segment while keeping RFC 3986 unreserved
/// characters (`A-Z a-z 0-9 - . _ ~`) and `+` (valid `pchar` / Google RBM E.164 path style).
pub fn encode_path_segment(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    push_encoded_path_segment(&mut out, input);
    out
}

/// Percent-encodes unsafe bytes in a URI query parameter value (strictly unreserved chars only).
pub fn encode_query_value(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    push_encoded_query_value(&mut out, input);
    out
}

async fn drain_body_bounded(mut body: hyper::body::Incoming) {
    let mut drained = 0usize;
    while let Some(frame) = body.frame().await {
        match frame {
            Ok(f) => {
                if let Some(data) = f.data_ref() {
                    drained = drained.saturating_add(data.len());
                    if drained >= MAX_RESP_DRAIN_BYTES {
                        break;
                    }
                }
            }
            Err(_) => break,
        }
    }
}

async fn connect_h2(endpoint: &RbmEndpoint) -> anyhow::Result<SendRequest<Full<Bytes>>> {
    // Fresh DNS resolution on every reconnect so rotated carrier/Google VIPs are picked up.
    let addrs: Vec<SocketAddr> = tokio::time::timeout(
        CONNECT_TIMEOUT,
        tokio::net::lookup_host((endpoint.host.as_str(), endpoint.port)),
    )
    .await
    .map_err(|_| anyhow::anyhow!("DNS lookup timed out for {}:{}", endpoint.host, endpoint.port))??
    .collect();

    if addrs.is_empty() {
        anyhow::bail!("DNS lookup returned no addresses for {}:{}", endpoint.host, endpoint.port);
    }

    let mut last_err = None;
    let mut tcp_opt = None;
    for addr in addrs {
        match tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(addr)).await {
            Ok(Ok(stream)) => {
                let _ = stream.set_nodelay(true);
                tcp_opt = Some(stream);
                break;
            }
            Ok(Err(e)) => last_err = Some(anyhow::Error::from(e)),
            Err(_) => last_err = Some(anyhow::anyhow!("TCP connect timed out for {addr}")),
        }
    }
    let tcp = tcp_opt.ok_or_else(|| {
        last_err.unwrap_or_else(|| anyhow::anyhow!("failed to connect to {}", endpoint.host))
    })?;

    let io = if endpoint.use_tls {
        let tls_stream = tls::connect_tls_stream(
            tcp,
            &endpoint.host,
            tls::h2_client_config(),
            CONNECT_TIMEOUT,
        )
        .await?;
        MaybeTlsStream::Tls(Box::new(tls_stream))
    } else {
        MaybeTlsStream::Plain(tcp)
    };

    let (sender, conn) = tokio::time::timeout(
        CONNECT_TIMEOUT,
        http2::Builder::new(TokioExecutor::new())
            .timer(TokioTimer::new())
            .keep_alive_interval(Duration::from_secs(20))
            .keep_alive_timeout(Duration::from_secs(10))
            .keep_alive_while_idle(true)
            .initial_stream_window_size(1024 * 1024)
            .initial_connection_window_size(8 * 1024 * 1024)
            .handshake(TokioIo::new(io)),
    )
    .await
    .map_err(|_| anyhow::anyhow!("RBM HTTP/2 handshake timed out"))??;

    tokio::spawn(async move {
        if let Err(err) = conn.await {
            tracing::debug!(error = %err, "RBM HTTP/2 pool connection closed");
        }
    });
    Ok(sender)
}

#[cfg(test)]
mod tests {
    use std::convert::Infallible;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use hyper::body::Incoming;
    use hyper::service::service_fn;
    use hyper::Response;
    use rsa::pkcs8::{EncodePrivateKey, LineEnding};
    use rsa::RsaPrivateKey;
    use tokio::net::TcpListener;

    use super::*;

    struct TestRng(u64);
    impl rsa::rand_core::RngCore for TestRng {
        fn next_u32(&mut self) -> u32 {
            self.next_u64() as u32
        }
        fn next_u64(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^ (z >> 31)
        }
        fn fill_bytes(&mut self, dest: &mut [u8]) {
            for chunk in dest.chunks_mut(8) {
                let b = self.next_u64().to_le_bytes();
                chunk.copy_from_slice(&b[..chunk.len()]);
            }
        }
        fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rsa::rand_core::Error> {
            self.fill_bytes(dest);
            Ok(())
        }
    }
    impl rsa::rand_core::CryptoRng for TestRng {}

    #[test]
    fn parses_https_and_bare_endpoints_and_encodes_uri() {
        let https = RbmEndpoint::parse("https://rcsbusinessmessaging.googleapis.com").unwrap();
        assert!(https.use_tls);
        assert_eq!(https.host, "rcsbusinessmessaging.googleapis.com");
        assert_eq!(https.port, 443);
        assert_eq!(
            https.request_uri("/v1/phones/+5511999990001/agentMessages?messageId=m1"),
            "https://rcsbusinessmessaging.googleapis.com/v1/phones/+5511999990001/agentMessages?messageId=m1"
        );

        let bare = RbmEndpoint::parse("127.0.0.1:8081").unwrap();
        assert!(!bare.use_tls);
        assert_eq!(bare.host, "127.0.0.1");
        assert_eq!(bare.port, 8081);
        assert_eq!(
            bare.request_uri("/v1/phones/+5511999990001/agentMessages?messageId=m1"),
            "/v1/phones/+5511999990001/agentMessages?messageId=m1"
        );

        assert_eq!(encode_path_segment("+5511 99/88?a#b"), "+5511%2099%2F88%3Fa%23b");
        assert_eq!(encode_query_value("m+1&x=2"), "m%2B1%26x%3D2");
    }

    #[test]
    fn classifies_http_status_and_retry_after() {
        let mut h = HeaderMap::new();
        assert_eq!(classify_rbm_status(StatusCode::OK, &h), RbmOutcome::Accepted);
        assert_eq!(classify_rbm_status(StatusCode::CONFLICT, &h), RbmOutcome::Accepted);
        assert_eq!(classify_rbm_status(StatusCode::NOT_FOUND, &h), RbmOutcome::NoRcs);
        assert_eq!(
            classify_rbm_status(StatusCode::UNPROCESSABLE_ENTITY, &h),
            RbmOutcome::NoRcs
        );
        assert_eq!(
            classify_rbm_status(StatusCode::BAD_REQUEST, &h),
            RbmOutcome::PermanentError(400)
        );
        assert_eq!(
            classify_rbm_status(StatusCode::FORBIDDEN, &h),
            RbmOutcome::PermanentError(403)
        );

        h.insert("retry-after", "17".parse().unwrap());
        assert_eq!(
            classify_rbm_status(StatusCode::TOO_MANY_REQUESTS, &h),
            RbmOutcome::RetryableError {
                status: 429,
                retry_after_secs: Some(17),
            }
        );
    }

    #[tokio::test]
    async fn attaches_oauth_bearer_refreshes_once_on_401_and_sends_strict_rbm_body() {
        let mut rng = TestRng(0x1122_3344_5566_7788);
        let priv_key = RsaPrivateKey::new(&mut rng, 2048).unwrap();
        let pem = priv_key.to_pkcs8_pem(LineEnding::LF).unwrap();

        // Mock OAuth2 token server
        let tok_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tok_addr = tok_listener.local_addr().unwrap();
        let tok_seq = Arc::new(AtomicUsize::new(0));
        let tok_seq_srv = Arc::clone(&tok_seq);
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = tok_listener.accept().await else {
                    break;
                };
                let seq = Arc::clone(&tok_seq_srv);
                tokio::spawn(async move {
                    let svc = service_fn(move |req: Request<Incoming>| {
                        let seq = Arc::clone(&seq);
                        async move {
                            let _ = req.into_body().collect().await;
                            let n = seq.fetch_add(1, Ordering::SeqCst) + 1;
                            let body = format!(r#"{{"access_token":"fresh-tok-{n}","expires_in":3600}}"#);
                            Ok::<_, Infallible>(
                                Response::builder()
                                    .status(StatusCode::OK)
                                    .body(Full::new(Bytes::from(body)))
                                    .unwrap(),
                            )
                        }
                    });
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), svc)
                        .await;
                });
            }
        });

        // Mock RBM HTTP/2 server rejecting stale token with 401 and accepting fresh-tok-1
        let rbm_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let rbm_addr = rbm_listener.local_addr().unwrap();
        let captured_bodies = Arc::new(tokio::sync::Mutex::new(Vec::<serde_json::Value>::new()));
        let captured_headers = Arc::new(tokio::sync::Mutex::new(Vec::<Option<String>>::new()));
        let bodies_srv = Arc::clone(&captured_bodies);
        let hdrs_srv = Arc::clone(&captured_headers);
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = rbm_listener.accept().await else {
                    break;
                };
                let b_ref = Arc::clone(&bodies_srv);
                let h_ref = Arc::clone(&hdrs_srv);
                tokio::spawn(async move {
                    let svc = service_fn(move |req: Request<Incoming>| {
                        let b_ref = Arc::clone(&b_ref);
                        let h_ref = Arc::clone(&h_ref);
                        async move {
                            let auth = req
                                .headers()
                                .get("authorization")
                                .and_then(|v| v.to_str().ok())
                                .map(str::to_string);
                            // Ensure invented x-rbm-ttl header is never sent
                            assert!(req.headers().get("x-rbm-ttl").is_none());
                            h_ref.lock().await.push(auth.clone());
                            let raw = req.into_body().collect().await.unwrap().to_bytes();
                            if let Ok(v) = serde_json::from_slice::<serde_json::Value>(&raw) {
                                b_ref.lock().await.push(v);
                            }
                            let status = if auth.as_deref() == Some("Bearer fresh-tok-1") {
                                StatusCode::OK
                            } else {
                                StatusCode::UNAUTHORIZED
                            };
                            Ok::<_, Infallible>(
                                Response::builder()
                                    .status(status)
                                    .body(Full::new(Bytes::from_static(b"{}")))
                                    .unwrap(),
                            )
                        }
                    });
                    let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                        .serve_connection(TokioIo::new(stream), svc)
                        .await;
                });
            }
        });

        let sa_json = serde_json::json!({
            "client_email": "rbm@test.iam.gserviceaccount.com",
            "private_key": pem.as_str(),
            "token_uri": format!("http://{tok_addr}/token"),
        })
        .to_string();
        let oauth = Arc::new(OAuthTokenManager::from_service_account_json(&sa_json).unwrap());
        oauth.register_default_token("stale-tok".to_string(), Duration::from_secs(3600));

        let pool = RbmClientPool::with_endpoint(
            RbmEndpoint::from_socket_addr(rbm_addr),
            1,
            Some(oauth),
        );

        let outcome = pool
            .dispatch(
                "m-1",
                "+5511999990001",
                Bytes::from_static(br#"{"msisdn":"+5511999990001","text":"hello strict"}"#),
                Some(30),
            )
            .await
            .unwrap();
        assert_eq!(outcome, RbmOutcome::Accepted);

        let hdrs = captured_headers.lock().await;
        assert_eq!(
            *hdrs,
            vec![
                Some("Bearer stale-tok".to_string()),
                Some("Bearer fresh-tok-1".to_string())
            ]
        );
        let bodies = captured_bodies.lock().await;
        let last = bodies.last().unwrap();
        assert_eq!(last["contentMessage"]["text"], "hello strict");
        assert_eq!(last["ttl"], "30s");
        assert!(last.get("msisdn").is_none());
    }
}
