//! Non-blocking outbound client webhook callback dispatcher with header
//! filtering, standardized JSON payload formatting, and exponential backoff
//! with full jitter.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Weak};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use hmac::{Hmac, Mac};
use http_body_util::{BodyExt, Full};
use hyper::header::{HeaderName, HeaderValue, CONNECTION, CONTENT_TYPE, HOST};
use hyper::{Method, Request, StatusCode};
use hyper_util::rt::TokioIo;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use tokio::net::TcpStream;
use tokio::sync::{mpsc, Semaphore};
use uuid::Uuid;

type HmacSha256 = Hmac<Sha256>;

/// Maximum number of pending callback jobs buffered before non-blocking drop.
pub const CALLBACK_QUEUE_CAPACITY: usize = 32_768;

/// Maximum TCP connect timeout for outbound webhook requests.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(2);

/// Maximum end-to-end HTTP request timeout (handshake, send, response drain).
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(5);

/// Maximum number of delivery attempts per callback job (initial try + retries).
pub const MAX_ATTEMPTS: u32 = 3;

const BASE_BACKOFF_MS: u64 = 100;
const MAX_BACKOFF_MS: u64 = 2_000;

/// Destination webhook configuration for tenant callbacks.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WebhookTarget {
    pub url: String,
    #[serde(default)]
    pub headers: HashMap<String, String>,
}

/// Asynchronous job describing a single outbound client callback notification.
#[derive(Debug, Clone)]
pub struct ClientCallbackJob {
    pub target: WebhookTarget,
    pub callback_type: &'static str,
    pub message_id: String,
    pub msisdn: String,
    pub event_name: String,
    pub ext_id: Option<String>,
    pub error_code: Option<u16>,
    pub error_message: Option<String>,
    pub data: Option<String>,
    pub timestamp_ms: u64,
}

/// Standardized `message` object nested inside [`ClientCallbackPayload`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ClientCallbackMessage {
    pub id: String,
    pub msisdn: String,
    pub ext_id: Option<String>,
}

/// Standardized `event` object nested inside [`ClientCallbackPayload`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ClientCallbackEvent {
    pub message_id: String,
    pub name: String,
    pub data: Option<String>,
    pub error_code: Option<u16>,
    pub error_message: Option<String>,
    pub ext_id: Option<String>,
}

/// Standardized JSON callback payload delivered to tenant webhooks.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ClientCallbackPayload {
    pub id: String,
    pub timestamp_ms: u64,
    #[serde(rename = "type")]
    pub callback_type: String,
    pub message: ClientCallbackMessage,
    pub event: ClientCallbackEvent,
}

impl ClientCallbackPayload {
    /// Builds a standardized payload with a freshly generated UUIDv7 identifier.
    pub fn from_job(job: &ClientCallbackJob) -> Self {
        Self {
            id: Uuid::now_v7().to_string(),
            timestamp_ms: job.timestamp_ms,
            callback_type: job.callback_type.to_string(),
            message: ClientCallbackMessage {
                id: job.message_id.clone(),
                msisdn: job.msisdn.clone(),
                ext_id: job.ext_id.clone(),
            },
            event: ClientCallbackEvent {
                message_id: job.message_id.clone(),
                name: job.event_name.clone(),
                data: job.data.clone(),
                error_code: job.error_code,
                error_message: job.error_message.clone(),
                ext_id: job.ext_id.clone(),
            },
        }
    }

    /// Serializes the payload into UTF-8 JSON bytes.
    pub fn to_json_bytes(&self) -> Result<Bytes, serde_json::Error> {
        serde_json::to_vec(self).map(Bytes::from)
    }
}

/// Non-blocking, bounded async callback dispatcher backed by a Tokio worker pool.
pub struct ClientCallbackDispatcher {
    tx: Option<mpsc::Sender<ClientCallbackJob>>,
    signing_secret: Option<Arc<Vec<u8>>>,
    allow_private_ips: bool,
    pub enqueued: AtomicU64,
    pub delivered: AtomicU64,
    pub failed: AtomicU64,
    pub dropped: AtomicU64,
}

impl ClientCallbackDispatcher {
    /// Creates a no-op dispatcher that spawns zero background tasks.
    pub fn noop() -> Arc<Self> {
        Arc::new(Self {
            tx: None,
            signing_secret: None,
            allow_private_ips: false,
            enqueued: AtomicU64::new(0),
            delivered: AtomicU64::new(0),
            failed: AtomicU64::new(0),
            dropped: AtomicU64::new(0),
        })
    }

    /// Starts a bounded dispatcher with default test settings (`allow_private_ips = true`, no HMAC signing).
    pub fn start(worker_count: usize) -> Arc<Self> {
        Self::start_with_config(worker_count, None, true)
    }

    /// Starts a bounded dispatcher with explicit HMAC-SHA256 signing secret and SSRF policy.
    pub fn start_with_config(
        worker_count: usize,
        signing_secret: Option<Vec<u8>>,
        allow_private_ips: bool,
    ) -> Arc<Self> {
        let (tx, rx) = mpsc::channel(CALLBACK_QUEUE_CAPACITY);
        let dispatcher = Arc::new(Self {
            tx: Some(tx),
            signing_secret: signing_secret.filter(|s| !s.is_empty()).map(Arc::new),
            allow_private_ips,
            enqueued: AtomicU64::new(0),
            delivered: AtomicU64::new(0),
            failed: AtomicU64::new(0),
            dropped: AtomicU64::new(0),
        });

        let sem = Arc::new(Semaphore::new(worker_count.max(1)));
        let weak = Arc::downgrade(&dispatcher);
        tokio::spawn(async move {
            dispatch_coordinator_loop(rx, sem, weak).await;
        });

        dispatcher
    }

    /// Enqueues a callback job without blocking the caller thread.
    ///
    /// Returns `true` if queued, or `false` if the dispatcher is a no-op or the
    /// bounded queue is full (in which case `dropped` is incremented).
    pub fn enqueue(&self, job: ClientCallbackJob) -> bool {
        let Some(tx) = self.tx.as_ref() else {
            self.dropped.fetch_add(1, Ordering::Relaxed);
            return false;
        };

        match tx.try_send(job) {
            Ok(()) => {
                self.enqueued.fetch_add(1, Ordering::Relaxed);
                true
            }
            Err(_) => {
                self.dropped.fetch_add(1, Ordering::Relaxed);
                false
            }
        }
    }
}

async fn dispatch_coordinator_loop(
    mut rx: mpsc::Receiver<ClientCallbackJob>,
    sem: Arc<Semaphore>,
    weak: Weak<ClientCallbackDispatcher>,
) {
    while let Some(job) = rx.recv().await {
        let Ok(permit) = Arc::clone(&sem).acquire_owned().await else {
            break;
        };
        if weak.strong_count() == 0 {
            drop(permit);
            break;
        }
        let Some(cfg_owner) = weak.upgrade() else {
            drop(permit);
            break;
        };
        let signing_secret = cfg_owner.signing_secret.clone();
        let allow_private_ips = cfg_owner.allow_private_ips;
        drop(cfg_owner);
        let weak_job = weak.clone();
        tokio::spawn(async move {
            let ok = deliver_with_retries(&job, signing_secret.as_deref(), allow_private_ips).await;
            if let Some(dispatcher) = weak_job.upgrade() {
                if ok {
                    dispatcher.delivered.fetch_add(1, Ordering::Relaxed);
                } else {
                    dispatcher.failed.fetch_add(1, Ordering::Relaxed);
                }
            }
            drop(permit);
        });
    }
    tracing::debug!("callback dispatcher coordinator stopping");
}

async fn deliver_with_retries(
    job: &ClientCallbackJob,
    signing_secret: Option<&Vec<u8>>,
    allow_private_ips: bool,
) -> bool {
    let payload = ClientCallbackPayload::from_job(job);
    let body = match payload.to_json_bytes() {
        Ok(b) => b,
        Err(err) => {
            tracing::warn!(error = %err, message_id = %job.message_id, "failed to serialize callback payload");
            return false;
        }
    };

    let salt = xxhash_rust::xxh3::xxh3_64(job.message_id.as_bytes());
    let secret_bytes = signing_secret.map(|v| v.as_slice());
    for attempt in 0..MAX_ATTEMPTS {
        match post_json_http1_with_policy(
            &job.target.url,
            &job.target.headers,
            body.clone(),
            secret_bytes,
            allow_private_ips,
        )
        .await
        {
            Ok(status) if status.is_success() => return true,
            Ok(status) if status == StatusCode::TOO_MANY_REQUESTS || status.is_server_error() => {
                tracing::debug!(
                    url = %job.target.url,
                    status = status.as_u16(),
                    attempt = attempt + 1,
                    "retryable callback HTTP status"
                );
            }
            Ok(status) => {
                tracing::debug!(
                    url = %job.target.url,
                    status = status.as_u16(),
                    "non-retryable callback HTTP status"
                );
                return false;
            }
            Err(HttpPostError::Fatal(reason)) => {
                tracing::debug!(url = %job.target.url, error = %reason, "fatal callback dispatch error");
                return false;
            }
            Err(HttpPostError::Retryable(reason)) => {
                tracing::debug!(
                    url = %job.target.url,
                    error = %reason,
                    attempt = attempt + 1,
                    "retryable callback transport error"
                );
            }
        }

        if attempt + 1 < MAX_ATTEMPTS {
            let delay = full_jitter_delay(attempt, salt);
            tokio::time::sleep(delay).await;
        }
    }

    false
}

/// Error category for single outbound HTTP/1.1 POST attempts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum HttpPostError {
    Retryable(String),
    Fatal(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ParsedHttpUrl {
    pub host: String,
    pub port: u16,
    pub host_header: String,
    pub path_and_query: String,
}

/// Returns `true` for hop-by-hop or framing headers that callers must not override.
pub fn is_hop_by_hop_header(name: &str) -> bool {
    matches!(
        name.trim().to_ascii_lowercase().as_str(),
        "host"
            | "content-length"
            | "transfer-encoding"
            | "connection"
            | "keep-alive"
            | "proxy-authenticate"
            | "proxy-authorization"
            | "te"
            | "trailer"
            | "upgrade"
    )
}

pub(crate) fn parse_http_url(url: &str) -> Result<ParsedHttpUrl, HttpPostError> {
    let trimmed = url.trim();
    if trimmed.len() >= 8 && trimmed[..8].eq_ignore_ascii_case("https://") {
        return Err(HttpPostError::Fatal(
            "https scheme unsupported without TLS backend".to_string(),
        ));
    }
    if trimmed.len() < 7 || !trimmed[..7].eq_ignore_ascii_case("http://") {
        return Err(HttpPostError::Fatal("url must start with http://".to_string()));
    }

    let rest = &trimmed[7..];
    // Strip URL fragment before constructing the HTTP request-target.
    let without_fragment = rest.split('#').next().unwrap_or(rest);

    let split_idx = without_fragment.find(['/', '?']);
    let (authority_raw, path_and_query) = match split_idx {
        Some(idx) => {
            let auth = &without_fragment[..idx];
            let tail = &without_fragment[idx..];
            let pq = if tail.starts_with('?') {
                format!("/{tail}")
            } else {
                tail.to_string()
            };
            (auth, pq)
        }
        None => (without_fragment, "/".to_string()),
    };

    // Strip optional userinfo component.
    let host_port = authority_raw
        .rsplit_once('@')
        .map(|(_, hp)| hp)
        .unwrap_or(authority_raw);

    if host_port.is_empty() {
        return Err(HttpPostError::Fatal("missing host in url".to_string()));
    }

    let (host, port, host_header) = if let Some(after_bracket) = host_port.strip_prefix('[') {
        let end_bracket = after_bracket
            .find(']')
            .ok_or_else(|| HttpPostError::Fatal("unclosed IPv6 bracket".to_string()))?;
        let ipv6_host = &after_bracket[..end_bracket];
        if ipv6_host.is_empty() {
            return Err(HttpPostError::Fatal("empty IPv6 host".to_string()));
        }
        let remainder = &after_bracket[end_bracket + 1..];
        let port = if remainder.is_empty() {
            80
        } else if let Some(port_str) = remainder.strip_prefix(':') {
            port_str
                .parse::<u16>()
                .map_err(|_| HttpPostError::Fatal("invalid port".to_string()))?
        } else {
            return Err(HttpPostError::Fatal("invalid IPv6 authority".to_string()));
        };
        let header = if port == 80 {
            format!("[{ipv6_host}]")
        } else {
            format!("[{ipv6_host}]:{port}")
        };
        (ipv6_host.to_string(), port, header)
    } else if let Some((h, port_str)) = host_port.rsplit_once(':') {
        if h.is_empty() {
            return Err(HttpPostError::Fatal("empty host".to_string()));
        }
        let port = port_str
            .parse::<u16>()
            .map_err(|_| HttpPostError::Fatal("invalid port".to_string()))?;
        let header = if port == 80 {
            h.to_string()
        } else {
            format!("{h}:{port}")
        };
        (h.to_string(), port, header)
    } else {
        (host_port.to_string(), 80, host_port.to_string())
    };

    Ok(ParsedHttpUrl {
        host,
        port,
        host_header,
        path_and_query,
    })
}

/// Returns `true` if `ip` belongs to a loopback, private, link-local (metadata),
/// CGNAT, unspecified, multicast, broadcast, or reserved range forbidden for outbound webhooks.
pub fn is_forbidden_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_multicast()
                || v4.is_documentation()
                || (o[0] == 100 && (64..=127).contains(&o[1])) // CGNAT 100.64.0.0/10
                || (o[0] == 198 && (18..=19).contains(&o[1])) // Benchmarking 198.18.0.0/15
                || o[0] >= 240 // Reserved 240.0.0.0/4
        }
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_forbidden_ip(IpAddr::V4(mapped));
            }
            let seg = v6.segments();
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (seg[0] & 0xFE00) == 0xFC00 // Unique local fc00::/7
                || (seg[0] & 0xFFC0) == 0xFE80 // Link-local unicast fe80::/10
        }
    }
}

/// Computes `sha256=<hex>` over `HMAC_SHA256(secret, "{timestamp_secs}.{body}")`.
pub fn sign_outbound_callback(secret: &[u8], timestamp_secs: u64, body: &[u8]) -> String {
    let mut mac = HmacSha256::new_from_slice(secret).expect("HMAC accepts any key length");
    let ts_prefix = format!("{timestamp_secs}.");
    mac.update(ts_prefix.as_bytes());
    mac.update(body);
    let tag = mac.finalize().into_bytes();
    let mut hex = String::with_capacity(7 + tag.len() * 2);
    hex.push_str("sha256=");
    for b in tag {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{b:02x}");
    }
    hex
}

/// Constant-time verification of an outbound callback `X-Signature` header (`sha256=<hex>`).
pub fn verify_outbound_callback_signature(
    secret: &[u8],
    timestamp_secs: u64,
    body: &[u8],
    sig_header: &str,
) -> bool {
    let Some(hex_part) = sig_header.trim().strip_prefix("sha256=") else {
        return false;
    };
    if hex_part.len() != 64 {
        return false;
    }
    let mut expected = [0u8; 32];
    for (i, out) in expected.iter_mut().enumerate() {
        let Ok(byte) = u8::from_str_radix(&hex_part[i * 2..i * 2 + 2], 16) else {
            return false;
        };
        *out = byte;
    }
    let mut mac = HmacSha256::new_from_slice(secret).expect("HMAC accepts any key length");
    let ts_prefix = format!("{timestamp_secs}.");
    mac.update(ts_prefix.as_bytes());
    mac.update(body);
    mac.verify_slice(&expected).is_ok()
}

pub(crate) async fn post_json_http1_with_policy(
    url: &str,
    custom_headers: &HashMap<String, String>,
    body: Bytes,
    signing_secret: Option<&[u8]>,
    allow_private_ips: bool,
) -> Result<StatusCode, HttpPostError> {
    let parsed = parse_http_url(url)?;

    // Resolve DNS once and connect directly to the validated SocketAddr to prevent DNS rebinding.
    let target_addr: SocketAddr = if let Ok(ip) = parsed.host.parse::<IpAddr>() {
        if !allow_private_ips && is_forbidden_ip(ip) {
            return Err(HttpPostError::Fatal(format!(
                "blocked SSRF destination IP: {ip}"
            )));
        }
        SocketAddr::new(ip, parsed.port)
    } else {
        let addrs: Vec<SocketAddr> = tokio::time::timeout(
            CONNECT_TIMEOUT,
            tokio::net::lookup_host((parsed.host.as_str(), parsed.port)),
        )
        .await
        .map_err(|_| HttpPostError::Retryable("dns resolve timeout".to_string()))?
        .map_err(|e| HttpPostError::Retryable(format!("dns resolve error: {e}")))?
        .collect();
        if addrs.is_empty() {
            return Err(HttpPostError::Fatal("dns resolved to zero addresses".to_string()));
        }
        if !allow_private_ips {
            for addr in &addrs {
                if is_forbidden_ip(addr.ip()) {
                    return Err(HttpPostError::Fatal(format!(
                        "blocked SSRF destination IP: {}",
                        addr.ip()
                    )));
                }
            }
        }
        addrs[0]
    };

    let signed_ts_and_sig = signing_secret.map(|secret| {
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let sig = sign_outbound_callback(secret, ts, &body);
        (ts.to_string(), sig)
    });

    let mut req = Request::builder()
        .method(Method::POST)
        .uri(parsed.path_and_query.as_str())
        .body(Full::new(body))
        .map_err(|e| HttpPostError::Fatal(format!("invalid request: {e}")))?;

    {
        let headers = req.headers_mut();
        for (raw_name, raw_value) in custom_headers {
            let trimmed = raw_name.trim();
            if trimmed.is_empty() || is_hop_by_hop_header(trimmed) {
                continue;
            }
            if signed_ts_and_sig.is_some()
                && (trimmed.eq_ignore_ascii_case("x-signature")
                    || trimmed.eq_ignore_ascii_case("x-timestamp"))
            {
                continue;
            }
            let Ok(name) = HeaderName::from_bytes(trimmed.as_bytes()) else {
                tracing::debug!(header = %trimmed, "skipping invalid callback header name");
                continue;
            };
            let Ok(value) = HeaderValue::from_str(raw_value.trim()) else {
                tracing::debug!(header = %trimmed, "skipping invalid callback header value");
                continue;
            };
            headers.insert(name, value);
        }

        if let Some((ts, sig)) = signed_ts_and_sig {
            if let Ok(ts_val) = HeaderValue::from_str(&ts) {
                headers.insert(HeaderName::from_static("x-timestamp"), ts_val);
            }
            if let Ok(sig_val) = HeaderValue::from_str(&sig) {
                headers.insert(HeaderName::from_static("x-signature"), sig_val);
            }
        }

        if !headers.contains_key(CONTENT_TYPE) {
            headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        }
        let host_val = HeaderValue::from_str(&parsed.host_header)
            .map_err(|e| HttpPostError::Fatal(format!("invalid host header: {e}")))?;
        headers.insert(HOST, host_val);
        headers.insert(CONNECTION, HeaderValue::from_static("close"));
    }

    let stream = tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(target_addr))
        .await
        .map_err(|_| HttpPostError::Retryable("connect timeout".to_string()))?
        .map_err(|e| HttpPostError::Retryable(format!("connect error: {e}")))?;

    let _ = stream.set_nodelay(true);
    let io = TokioIo::new(stream);

    tokio::time::timeout(REQUEST_TIMEOUT, async {
        let (mut sender, conn) = hyper::client::conn::http1::handshake(io)
            .await
            .map_err(|e| HttpPostError::Retryable(format!("http1 handshake error: {e}")))?;

        tokio::spawn(async move {
            if let Err(err) = conn.await {
                tracing::debug!(error = %err, "callback HTTP/1.1 connection closed");
            }
        });

        let resp = sender
            .send_request(req)
            .await
            .map_err(|e| HttpPostError::Retryable(format!("http1 send error: {e}")))?;

        let status = resp.status();
        let mut resp_body = resp.into_body();
        while let Some(frame) = resp_body.frame().await {
            if frame.is_err() {
                break;
            }
        }
        Ok::<StatusCode, HttpPostError>(status)
    })
    .await
    .map_err(|_| HttpPostError::Retryable("request timeout".to_string()))?
}

fn full_jitter_delay(attempt: u32, salt: u64) -> Duration {
    let cap_ms = BASE_BACKOFF_MS
        .saturating_mul(1u64 << attempt.min(10))
        .min(MAX_BACKOFF_MS);
    if cap_ms == 0 {
        return Duration::ZERO;
    }
    let now_ns = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    // SplitMix64 mixing for jitter without extra RNG dependencies.
    let mut x = now_ns ^ salt.wrapping_mul(0x9E37_79B9_7F4A_7C15);
    x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    x ^= x >> 31;
    Duration::from_millis(x % (cap_ms + 1))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio::sync::Mutex;

    #[derive(Debug)]
    struct CapturedRequest {
        target: String,
        headers: HashMap<String, String>,
        body: Vec<u8>,
    }

    async fn read_http_request(stream: &mut TcpStream) -> CapturedRequest {
        let mut buf = Vec::with_capacity(2048);
        let mut tmp = [0u8; 1024];

        let header_end = loop {
            let n = stream.read(&mut tmp).await.expect("read request bytes");
            assert!(n > 0, "unexpected EOF before header terminator");
            buf.extend_from_slice(&tmp[..n]);
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos;
            }
        };

        let header_text = String::from_utf8(buf[..header_end].to_vec()).expect("utf8 headers");
        let mut lines = header_text.split("\r\n");
        let req_line = lines.next().expect("request line");
        let target = req_line.split_whitespace().nth(1).unwrap_or("").to_string();

        let mut headers = HashMap::new();
        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
            }
        }

        let content_len = headers
            .get("content-length")
            .and_then(|v| v.parse::<usize>().ok())
            .unwrap_or(0);

        let body_start = header_end + 4;
        while buf.len() < body_start + content_len {
            let n = stream.read(&mut tmp).await.expect("read body bytes");
            assert!(n > 0, "unexpected EOF while reading body");
            buf.extend_from_slice(&tmp[..n]);
        }

        CapturedRequest {
            target,
            headers,
            body: buf[body_start..body_start + content_len].to_vec(),
        }
    }

    #[test]
    fn webhook_target_defaults_headers_to_empty() {
        let target: WebhookTarget =
            serde_json::from_str(r#"{"url":"http://127.0.0.1:9000/hook"}"#).unwrap();
        assert_eq!(target.url, "http://127.0.0.1:9000/hook");
        assert!(target.headers.is_empty());
    }

    #[test]
    fn parse_http_url_handles_paths_queries_and_ipv6() {
        let parsed = parse_http_url("http://127.0.0.1:8085/callbacks?tenant=a#frag").unwrap();
        assert_eq!(parsed.host, "127.0.0.1");
        assert_eq!(parsed.port, 8085);
        assert_eq!(parsed.host_header, "127.0.0.1:8085");
        assert_eq!(parsed.path_and_query, "/callbacks?tenant=a");

        let default_port = parse_http_url("http://example.invalid?x=1").unwrap();
        assert_eq!(default_port.port, 80);
        assert_eq!(default_port.host_header, "example.invalid");
        assert_eq!(default_port.path_and_query, "/?x=1");

        let ipv6 = parse_http_url("http://[::1]:9090/hook").unwrap();
        assert_eq!(ipv6.host, "::1");
        assert_eq!(ipv6.port, 9090);
        assert_eq!(ipv6.host_header, "[::1]:9090");

        assert!(parse_http_url("https://example.invalid/hook").is_err());
    }

    #[test]
    fn payload_serializes_standardized_schema() {
        let job = ClientCallbackJob {
            target: WebhookTarget {
                url: "http://127.0.0.1:9000/cb".to_string(),
                headers: HashMap::new(),
            },
            callback_type: "event",
            message_id: "msg-123".to_string(),
            msisdn: "+5511999990001".to_string(),
            event_name: "DELIVERED".to_string(),
            ext_id: Some("ext-7".to_string()),
            error_code: None,
            error_message: None,
            data: Some("ok".to_string()),
            timestamp_ms: 1_700_000_000_000,
        };

        let payload = ClientCallbackPayload::from_job(&job);
        let json: serde_json::Value =
            serde_json::from_slice(&payload.to_json_bytes().unwrap()).unwrap();

        assert!(json["id"].as_str().unwrap().len() >= 32);
        assert_eq!(json["timestamp_ms"], 1_700_000_000_000u64);
        assert_eq!(json["type"], "event");
        assert_eq!(json["message"]["id"], "msg-123");
        assert_eq!(json["message"]["msisdn"], "+5511999990001");
        assert_eq!(json["message"]["ext_id"], "ext-7");
        assert_eq!(json["event"]["message_id"], "msg-123");
        assert_eq!(json["event"]["name"], "DELIVERED");
        assert_eq!(json["event"]["data"], "ok");
        assert!(json["event"]["error_code"].is_null());
        assert!(json["event"]["error_message"].is_null());
        assert_eq!(json["event"]["ext_id"], "ext-7");
    }

    #[tokio::test]
    async fn delivers_custom_headers_filters_unsafe_headers_and_retries_503() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let captured = Arc::new(Mutex::new(Vec::<CapturedRequest>::new()));
        let captured_srv = Arc::clone(&captured);

        let server = tokio::spawn(async move {
            for attempt in 0..2 {
                let (mut stream, _) = listener.accept().await.unwrap();
                let req = read_http_request(&mut stream).await;
                captured_srv.lock().await.push(req);

                let resp = if attempt == 0 {
                    b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 5\r\nConnection: close\r\n\r\nretry".as_slice()
                } else {
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".as_slice()
                };
                stream.write_all(resp).await.unwrap();
                let _ = stream.shutdown().await;
            }
        });

        let dispatcher = ClientCallbackDispatcher::start(1);
        let mut headers = HashMap::new();
        headers.insert("X-Client-Secret".to_string(), "s3cr3t-value".to_string());
        headers.insert("Authorization".to_string(), "Bearer token-abc".to_string());
        headers.insert("Host".to_string(), "spoofed.invalid:1234".to_string());
        headers.insert("Content-Length".to_string(), "999999".to_string());
        headers.insert("Transfer-Encoding".to_string(), "chunked".to_string());
        headers.insert("Keep-Alive".to_string(), "timeout=99".to_string());

        let queued = dispatcher.enqueue(ClientCallbackJob {
            target: WebhookTarget {
                url: format!("http://{addr}/hooks/events?source=core"),
                headers,
            },
            callback_type: "event",
            message_id: "msg-retry-1".to_string(),
            msisdn: "+5511988887777".to_string(),
            event_name: "READ".to_string(),
            ext_id: Some("ext-retry".to_string()),
            error_code: None,
            error_message: None,
            data: None,
            timestamp_ms: 1_700_000_123_456,
        });
        assert!(queued);

        server.await.unwrap();

        tokio::time::timeout(Duration::from_secs(2), async {
            while dispatcher.delivered.load(Ordering::Relaxed) == 0 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("callback should be marked delivered after retry");

        assert_eq!(dispatcher.enqueued.load(Ordering::Relaxed), 1);
        assert_eq!(dispatcher.delivered.load(Ordering::Relaxed), 1);
        assert_eq!(dispatcher.failed.load(Ordering::Relaxed), 0);
        assert_eq!(dispatcher.dropped.load(Ordering::Relaxed), 0);

        let requests = captured.lock().await;
        assert_eq!(requests.len(), 2);
        for req in requests.iter() {
            assert_eq!(req.target, "/hooks/events?source=core");
            assert_eq!(
                req.headers.get("x-client-secret").map(String::as_str),
                Some("s3cr3t-value")
            );
            assert_eq!(
                req.headers.get("authorization").map(String::as_str),
                Some("Bearer token-abc")
            );
            assert_eq!(
                req.headers.get("host").map(String::as_str),
                Some(addr.to_string()).as_deref()
            );
            assert_eq!(
                req.headers.get("content-length").map(String::as_str),
                Some(req.body.len().to_string()).as_deref()
            );
            assert!(!req.headers.contains_key("transfer-encoding"));
            assert!(!req.headers.contains_key("keep-alive"));

            let body_json: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
            assert_eq!(body_json["type"], "event");
            assert_eq!(body_json["message"]["id"], "msg-retry-1");
            assert_eq!(body_json["event"]["name"], "READ");
        }
    }

    #[tokio::test]
    async fn non_retryable_4xx_stops_immediately_and_records_failed() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let attempts = Arc::new(AtomicU64::new(0));
        let attempts_srv = Arc::clone(&attempts);

        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let _ = read_http_request(&mut stream).await;
            attempts_srv.fetch_add(1, Ordering::Relaxed);
            stream
                .write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 3\r\nConnection: close\r\n\r\nbad")
                .await
                .unwrap();
            let _ = stream.shutdown().await;
        });

        let dispatcher = ClientCallbackDispatcher::start(1);
        assert!(dispatcher.enqueue(ClientCallbackJob {
            target: WebhookTarget {
                url: format!("http://{addr}/hook"),
                headers: HashMap::new(),
            },
            callback_type: "event",
            message_id: "msg-400".to_string(),
            msisdn: "+5511977776666".to_string(),
            event_name: "FAILED".to_string(),
            ext_id: None,
            error_code: Some(400),
            error_message: Some("invalid".to_string()),
            data: None,
            timestamp_ms: 1_700_000_000_001,
        }));

        server.await.unwrap();
        tokio::time::timeout(Duration::from_secs(2), async {
            while dispatcher.failed.load(Ordering::Relaxed) == 0 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("400 callback should be marked failed");

        assert_eq!(attempts.load(Ordering::Relaxed), 1);
        assert_eq!(dispatcher.delivered.load(Ordering::Relaxed), 0);
        assert_eq!(dispatcher.failed.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn https_url_fails_gracefully_without_panic() {
        let dispatcher = ClientCallbackDispatcher::start(1);
        assert!(dispatcher.enqueue(ClientCallbackJob {
            target: WebhookTarget {
                url: "https://example.invalid/callback".to_string(),
                headers: HashMap::new(),
            },
            callback_type: "message",
            message_id: "msg-https".to_string(),
            msisdn: "+5511966665555".to_string(),
            event_name: "SENT".to_string(),
            ext_id: None,
            error_code: None,
            error_message: None,
            data: None,
            timestamp_ms: 1_700_000_000_002,
        }));

        tokio::time::timeout(Duration::from_secs(2), async {
            while dispatcher.failed.load(Ordering::Relaxed) == 0 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("https callback should fail gracefully");
        assert_eq!(dispatcher.delivered.load(Ordering::Relaxed), 0);
        assert_eq!(dispatcher.failed.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn noop_dispatcher_drops_without_blocking() {
        let dispatcher = ClientCallbackDispatcher::noop();
        let queued = dispatcher.enqueue(ClientCallbackJob {
            target: WebhookTarget {
                url: "http://127.0.0.1:9999/cb".to_string(),
                headers: HashMap::new(),
            },
            callback_type: "event",
            message_id: "msg-noop".to_string(),
            msisdn: "+5511955554444".to_string(),
            event_name: "DELIVERED".to_string(),
            ext_id: None,
            error_code: None,
            error_message: None,
            data: None,
            timestamp_ms: 0,
        });
        assert!(!queued);
        assert_eq!(dispatcher.dropped.load(Ordering::Relaxed), 1);
        assert_eq!(dispatcher.enqueued.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn ssrf_filter_blocks_private_loopback_metadata_cgnat_and_ipv6_mapped() {
        for bad in [
            "127.0.0.1",
            "10.0.0.5",
            "172.16.0.1",
            "192.168.1.10",
            "169.254.169.254",
            "100.64.0.1",
            "0.0.0.0",
            "::1",
            "fc00::1",
            "fd12:3456::1",
            "fe80::1",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
        ] {
            let ip: IpAddr = bad.parse().unwrap();
            assert!(is_forbidden_ip(ip), "expected {bad} to be blocked");
        }
        for ok in ["8.8.8.8", "1.1.1.1", "2001:4860:4860::8888"] {
            let ip: IpAddr = ok.parse().unwrap();
            assert!(!is_forbidden_ip(ip), "expected {ok} to be allowed");
        }
    }

    #[tokio::test]
    async fn ssrf_blocks_loopback_when_disallowed_and_signs_when_allowed() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        // SSRF blocked when allow_private_ips = false
        let strict = ClientCallbackDispatcher::start_with_config(1, None, false);
        assert!(strict.enqueue(ClientCallbackJob {
            target: WebhookTarget {
                url: format!("http://{addr}/blocked"),
                headers: HashMap::new(),
            },
            callback_type: "event",
            message_id: "m-ssrf".to_string(),
            msisdn: "+5511999990001".to_string(),
            event_name: "SENT".to_string(),
            ext_id: None,
            error_code: None,
            error_message: None,
            data: None,
            timestamp_ms: 1,
        }));
        tokio::time::timeout(Duration::from_secs(2), async {
            while strict.failed.load(Ordering::Relaxed) == 0 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();

        // Signed callback when allow_private_ips = true
        let secret = b"top-secret-hmac-key";
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let req = read_http_request(&mut stream).await;
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .await
                .unwrap();
            let _ = stream.shutdown().await;
            req
        });
        let signed = ClientCallbackDispatcher::start_with_config(1, Some(secret.to_vec()), true);
        assert!(signed.enqueue(ClientCallbackJob {
            target: WebhookTarget {
                url: format!("http://{addr}/signed"),
                headers: HashMap::new(),
            },
            callback_type: "event",
            message_id: "m-signed".to_string(),
            msisdn: "+5511999990002".to_string(),
            event_name: "DELIVERED".to_string(),
            ext_id: None,
            error_code: None,
            error_message: None,
            data: None,
            timestamp_ms: 2,
        }));
        let req = server.await.unwrap();
        let ts: u64 = req.headers.get("x-timestamp").unwrap().parse().unwrap();
        let sig = req.headers.get("x-signature").unwrap();
        assert!(verify_outbound_callback_signature(secret, ts, &req.body, sig));
        assert!(!verify_outbound_callback_signature(b"wrong", ts, &req.body, sig));
    }
}
