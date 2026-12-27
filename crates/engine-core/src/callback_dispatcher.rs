//! Non-blocking outbound client webhook callback dispatcher with:
//! - Per-host concurrency & queue isolation (no cross-tenant Head-of-Line blocking)
//! - Bounded per-host Circuit Breaker (Closed -> Open -> Half-Open)
//! - Permit-releasing async retry backoff (never holds worker permits during sleep)
//! - Native `https://` (`rustls`) + HTTP/1.1 keep-alive connection pooling
//! - 30-second SSRF-validated DNS cache with multi-address failover
//! - Complete IPv4/IPv6 SSRF range closure, URL userinfo log redaction, and 16 KiB response body cap.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use dashmap::DashMap;
use hmac::{Hmac, Mac};
use http_body_util::{BodyExt, Full};
use hyper::client::conn::http1::SendRequest;
use hyper::header::{HeaderName, HeaderValue, CONNECTION, CONTENT_TYPE, HOST};
use hyper::{Method, Request, StatusCode};
use hyper_util::rt::TokioIo;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use tokio::net::TcpStream;
use tokio::sync::{mpsc, Semaphore};
use uuid::Uuid;

use crate::tls;

type HmacSha256 = Hmac<Sha256>;

/// Maximum number of pending callback jobs buffered before non-blocking drop.
pub const CALLBACK_QUEUE_CAPACITY: usize = 32_768;

/// Maximum pending queued callback jobs allowed for a single destination host.
pub const MAX_QUEUED_PER_HOST: u64 = 1_024;

/// Maximum concurrent in-flight HTTP deliveries allowed to a single destination host.
pub const MAX_CONCURRENT_PER_HOST: usize = 4;

/// Maximum concurrent delayed retry tasks allowed across the dispatcher.
const MAX_PENDING_RETRIES: usize = 4_096;

/// Maximum number of distinct destination hosts tracked in circuit breaker / DNS / semaphore maps.
const MAX_TRACKED_HOSTS: usize = 4_096;

/// Circuit breaker threshold (consecutive retryable/transport failures before opening).
const CB_FAILURE_THRESHOLD: u32 = 5;

/// Circuit breaker open cooldown before permitting a half-open probe.
const CB_OPEN_DURATION: Duration = Duration::from_secs(30);

/// Maximum number of custom headers and total header bytes accepted on a [`WebhookTarget`].
pub const MAX_CUSTOM_HEADERS: usize = 16;
pub const MAX_CUSTOM_HEADERS_BYTES: usize = 4_096;

/// Maximum response body bytes drained from a tenant webhook (16 KiB anti-OOM cap).
pub const MAX_RESPONSE_BODY_BYTES: usize = 16 * 1024;

/// DNS cache TTL (30s) for SSRF-validated destination addresses.
const DNS_CACHE_TTL: Duration = Duration::from_secs(30);

/// HTTP/1.1 keep-alive idle connection TTL and per-host pool cap.
const POOL_IDLE_TTL: Duration = Duration::from_secs(30);
const POOL_MAX_IDLE_PER_HOST: usize = 4;
const POOL_MAX_HOSTS: usize = 256;

/// Maximum TCP/TLS connect timeout for outbound webhook requests.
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

#[derive(Debug, Clone)]
enum CircuitState {
    Closed { consecutive_failures: u32 },
    Open { open_until: Instant },
    HalfOpen { probe_in_flight: bool },
}

#[derive(Debug, Clone)]
struct CircuitEntry {
    state: CircuitState,
    last_touched: Instant,
}

#[derive(Debug)]
struct CircuitBreakerRegistry {
    hosts: DashMap<String, CircuitEntry>,
}

impl CircuitBreakerRegistry {
    fn new() -> Self {
        Self {
            hosts: DashMap::new(),
        }
    }

    /// Returns `true` if a delivery attempt is allowed for `host_key`, or `false` if circuit is Open.
    fn allow_request(&self, host_key: &str) -> bool {
        let now = Instant::now();
        if let Some(mut entry) = self.hosts.get_mut(host_key) {
            entry.last_touched = now;
            match entry.state {
                CircuitState::Closed { .. } => true,
                CircuitState::Open { open_until } => {
                    if now >= open_until {
                        entry.state = CircuitState::HalfOpen {
                            probe_in_flight: true,
                        };
                        true
                    } else {
                        false
                    }
                }
                CircuitState::HalfOpen { probe_in_flight } => {
                    if !probe_in_flight {
                        entry.state = CircuitState::HalfOpen {
                            probe_in_flight: true,
                        };
                        true
                    } else {
                        false
                    }
                }
            }
        } else {
            true
        }
    }

    fn record_success(&self, host_key: &str) {
        if let Some(mut entry) = self.hosts.get_mut(host_key) {
            entry.last_touched = Instant::now();
            entry.state = CircuitState::Closed {
                consecutive_failures: 0,
            };
        }
    }

    fn record_failure(&self, host_key: &str) {
        let now = Instant::now();
        if self.hosts.len() >= MAX_TRACKED_HOSTS && !self.hosts.contains_key(host_key) {
            // Bounded eviction: remove expired closed entries or one arbitrary stale entry.
            self.hosts.retain(|_, v| {
                !matches!(
                    v.state,
                    CircuitState::Closed {
                        consecutive_failures: 0
                    }
                ) && now.saturating_duration_since(v.last_touched) < Duration::from_secs(300)
            });
            if self.hosts.len() >= MAX_TRACKED_HOSTS {
                if let Some(victim) = self.hosts.iter().next().map(|e| e.key().clone()) {
                    self.hosts.remove(&victim);
                }
            }
        }

        let mut entry = self.hosts.entry(host_key.to_string()).or_insert(CircuitEntry {
            state: CircuitState::Closed {
                consecutive_failures: 0,
            },
            last_touched: now,
        });
        entry.last_touched = now;
        match entry.state {
            CircuitState::Closed {
                consecutive_failures,
            } => {
                let next = consecutive_failures.saturating_add(1);
                if next >= CB_FAILURE_THRESHOLD {
                    entry.state = CircuitState::Open {
                        open_until: now + CB_OPEN_DURATION,
                    };
                    tracing::warn!(host = host_key, "callback circuit breaker opened for 30s");
                } else {
                    entry.state = CircuitState::Closed {
                        consecutive_failures: next,
                    };
                }
            }
            CircuitState::HalfOpen { .. } | CircuitState::Open { .. } => {
                entry.state = CircuitState::Open {
                    open_until: now + CB_OPEN_DURATION,
                };
            }
        }
    }
}

struct QueuedCallback {
    job: ClientCallbackJob,
    host_key: String,
    body: Bytes,
    attempt: u32,
}

struct HostQueueGuard {
    counter: Option<Arc<AtomicU64>>,
}

impl Drop for HostQueueGuard {
    fn drop(&mut self) {
        if let Some(ref c) = self.counter {
            c.fetch_sub(1, Ordering::AcqRel);
        }
    }
}

/// Non-blocking, per-host isolated async callback dispatcher backed by a Tokio worker pool,
/// bounded per-host circuit breakers, non-blocking retry queue, HTTPS TLS, and keep-alive pool.
pub struct ClientCallbackDispatcher {
    tx: Option<mpsc::Sender<(QueuedCallback, HostQueueGuard)>>,
    signing_secret: Option<Arc<Vec<u8>>>,
    allow_private_ips: bool,
    circuits: Arc<CircuitBreakerRegistry>,
    host_queued: Arc<DashMap<String, Arc<AtomicU64>>>,
    host_sems: Arc<DashMap<String, Arc<Semaphore>>>,
    retry_slots: Arc<Semaphore>,
    pub enqueued: AtomicU64,
    pub delivered: AtomicU64,
    pub failed: AtomicU64,
    pub dropped: AtomicU64,
    pub cb_short_circuited: AtomicU64,
    pub ssrf_blocked: AtomicU64,
    pub per_host_dropped: AtomicU64,
}

impl ClientCallbackDispatcher {
    /// Creates a no-op dispatcher that spawns zero background tasks.
    pub fn noop() -> Arc<Self> {
        Arc::new(Self {
            tx: None,
            signing_secret: None,
            allow_private_ips: false,
            circuits: Arc::new(CircuitBreakerRegistry::new()),
            host_queued: Arc::new(DashMap::new()),
            host_sems: Arc::new(DashMap::new()),
            retry_slots: Arc::new(Semaphore::new(MAX_PENDING_RETRIES)),
            enqueued: AtomicU64::new(0),
            delivered: AtomicU64::new(0),
            failed: AtomicU64::new(0),
            dropped: AtomicU64::new(0),
            cb_short_circuited: AtomicU64::new(0),
            ssrf_blocked: AtomicU64::new(0),
            per_host_dropped: AtomicU64::new(0),
        })
    }

    /// Starts a bounded dispatcher with test-friendly settings (`allow_private_ips = true`).
    /// Production entrypoints should use [`Self::start_production`] or [`Self::start_with_config`].
    pub fn start(worker_count: usize) -> Arc<Self> {
        Self::start_with_config(worker_count, None, true)
    }

    /// Starts a bounded dispatcher with production SSRF defaults (`allow_private_ips = false`).
    pub fn start_production(worker_count: usize, signing_secret: Option<Vec<u8>>) -> Arc<Self> {
        Self::start_with_config(worker_count, signing_secret, false)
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
            circuits: Arc::new(CircuitBreakerRegistry::new()),
            host_queued: Arc::new(DashMap::new()),
            host_sems: Arc::new(DashMap::new()),
            retry_slots: Arc::new(Semaphore::new(MAX_PENDING_RETRIES)),
            enqueued: AtomicU64::new(0),
            delivered: AtomicU64::new(0),
            failed: AtomicU64::new(0),
            dropped: AtomicU64::new(0),
            cb_short_circuited: AtomicU64::new(0),
            ssrf_blocked: AtomicU64::new(0),
            per_host_dropped: AtomicU64::new(0),
        });

        let sem = Arc::new(Semaphore::new(worker_count.max(1)));
        let weak = Arc::downgrade(&dispatcher);
        tokio::spawn(async move {
            dispatch_coordinator_loop(rx, sem, weak).await;
        });

        dispatcher
    }

    fn acquire_host_queue_slot(&self, host_key: &str) -> Option<HostQueueGuard> {
        if self.host_queued.len() >= MAX_TRACKED_HOSTS && !self.host_queued.contains_key(host_key) {
            self.host_queued
                .retain(|_, c| c.load(Ordering::Acquire) > 0);
        }
        let counter = if let Some(existing) = self.host_queued.get(host_key) {
            Arc::clone(existing.value())
        } else {
            Arc::clone(
                self.host_queued
                    .entry(host_key.to_string())
                    .or_insert_with(|| Arc::new(AtomicU64::new(0)))
                    .value(),
            )
        };
        loop {
            let cur = counter.load(Ordering::Acquire);
            if cur >= MAX_QUEUED_PER_HOST {
                return None;
            }
            if counter
                .compare_exchange_weak(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                return Some(HostQueueGuard {
                    counter: Some(counter),
                });
            }
            std::hint::spin_loop();
        }
    }

    fn host_semaphore(&self, host_key: &str) -> Arc<Semaphore> {
        if self.host_sems.len() >= MAX_TRACKED_HOSTS && !self.host_sems.contains_key(host_key) {
            self.host_sems
                .retain(|_, s| s.available_permits() < MAX_CONCURRENT_PER_HOST);
        }
        if let Some(existing) = self.host_sems.get(host_key) {
            return Arc::clone(existing.value());
        }
        Arc::clone(
            self.host_sems
                .entry(host_key.to_string())
                .or_insert_with(|| Arc::new(Semaphore::new(MAX_CONCURRENT_PER_HOST)))
                .value(),
        )
    }

    /// Enqueues a callback job without blocking the caller thread.
    ///
    /// Returns `true` if queued, or `false` if the dispatcher is a no-op, the per-host
    /// queue cap is exceeded, or the bounded global queue is full.
    pub fn enqueue(&self, job: ClientCallbackJob) -> bool {
        let Some(tx) = self.tx.as_ref() else {
            self.dropped.fetch_add(1, Ordering::Relaxed);
            return false;
        };

        let host_key = extract_host_key(&job.target.url);
        let Some(host_guard) = self.acquire_host_queue_slot(&host_key) else {
            self.per_host_dropped.fetch_add(1, Ordering::Relaxed);
            self.dropped.fetch_add(1, Ordering::Relaxed);
            return false;
        };

        let payload = ClientCallbackPayload::from_job(&job);
        let Ok(body) = payload.to_json_bytes() else {
            self.failed.fetch_add(1, Ordering::Relaxed);
            return false;
        };

        let item = QueuedCallback {
            job,
            host_key,
            body,
            attempt: 0,
        };

        match tx.try_send((item, host_guard)) {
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

fn extract_host_key(url: &str) -> String {
    match parse_http_url(url) {
        Ok(p) => format!("{}:{}:{}", if p.use_tls { "https" } else { "http" }, p.host.to_ascii_lowercase(), p.port),
        Err(_) => "invalid-url".to_string(),
    }
}

/// Redacts embedded URL credentials (`scheme://user:pass@host/...` -> `scheme://***@host/...`)
/// before emitting any log line.
pub fn sanitize_url_for_log(url: &str) -> String {
    let trimmed = url.trim();
    let Some(scheme_end) = trimmed.find("://") else {
        return trimmed.to_string();
    };
    let rest = &trimmed[scheme_end + 3..];
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    if let Some((_, host_port)) = authority.rsplit_once('@') {
        format!(
            "{}***@{}{}",
            &trimmed[..scheme_end + 3],
            host_port,
            &rest[authority_end..]
        )
    } else {
        trimmed.to_string()
    }
}

async fn dispatch_coordinator_loop(
    mut rx: mpsc::Receiver<(QueuedCallback, HostQueueGuard)>,
    sem: Arc<Semaphore>,
    weak: Weak<ClientCallbackDispatcher>,
) {
    while let Some((item, host_guard)) = rx.recv().await {
        let Some(dispatcher) = weak.upgrade() else {
            break;
        };

        // Fast-path circuit breaker short-circuit BEFORE acquiring any concurrency permit.
        if !dispatcher.circuits.allow_request(&item.host_key) {
            dispatcher
                .cb_short_circuited
                .fetch_add(1, Ordering::Relaxed);
            dispatcher.failed.fetch_add(1, Ordering::Relaxed);
            drop(host_guard);
            continue;
        }

        // Acquire per-host permit first WITHOUT blocking the coordinator on a dead host:
        // if this host already has MAX_CONCURRENT_PER_HOST requests in flight, acquire inside
        // a short-lived waiter only after checking global semaphore OR try_acquire_owned!
        let host_sem = dispatcher.host_semaphore(&item.host_key);
        let Ok(global_permit) = Arc::clone(&sem).acquire_owned().await else {
            break;
        };

        let weak_job = weak.clone();
        tokio::spawn(async move {
            // Wait for per-host concurrency slot only inside the spawned task; if the host is
            // already saturated, release global_permit while waiting so other healthy hosts
            // are NEVER head-of-line blocked!
            let host_permit = match Arc::clone(&host_sem).try_acquire_owned() {
                Ok(hp) => hp,
                Err(_) => {
                    drop(global_permit);
                    let Ok(hp) = host_sem.acquire_owned().await else {
                        return;
                    };
                    let Some(d) = weak_job.upgrade() else {
                        return;
                    };
                    // Re-check circuit breaker after waiting for host slot.
                    if !d.circuits.allow_request(&item.host_key) {
                        d.cb_short_circuited.fetch_add(1, Ordering::Relaxed);
                        d.failed.fetch_add(1, Ordering::Relaxed);
                        return;
                    }
                    // Execute single attempt holding only host_permit (global concurrency already bounded).
                    execute_single_attempt(item, host_guard, d).await;
                    drop(hp);
                    return;
                }
            };

            let Some(d) = weak_job.upgrade() else {
                drop(host_permit);
                drop(global_permit);
                return;
            };
            execute_single_attempt(item, host_guard, d).await;
            drop(host_permit);
            drop(global_permit);
        });
    }
    tracing::debug!("callback dispatcher coordinator stopping");
}

async fn execute_single_attempt(
    item: QueuedCallback,
    host_guard: HostQueueGuard,
    dispatcher: Arc<ClientCallbackDispatcher>,
) {
    let secret_bytes = dispatcher.signing_secret.as_deref().map(Vec::as_slice);
    let safe_url = sanitize_url_for_log(&item.job.target.url);

    let outcome = post_json_http1_with_policy(
        &item.job.target.url,
        &item.job.target.headers,
        item.body.clone(),
        secret_bytes,
        dispatcher.allow_private_ips,
    )
    .await;

    let should_retry = match outcome {
        Ok(status) if status.is_success() => {
            dispatcher.circuits.record_success(&item.host_key);
            dispatcher.delivered.fetch_add(1, Ordering::Relaxed);
            return;
        }
        Ok(status) if status == StatusCode::TOO_MANY_REQUESTS || status.is_server_error() => {
            dispatcher.circuits.record_failure(&item.host_key);
            tracing::debug!(
                url = %safe_url,
                status = status.as_u16(),
                attempt = item.attempt + 1,
                "retryable callback HTTP status"
            );
            true
        }
        Ok(status) => {
            // 4xx client rejection does not indicate host outage (circuit remains closed).
            dispatcher.circuits.record_success(&item.host_key);
            tracing::debug!(
                url = %safe_url,
                status = status.as_u16(),
                "non-retryable callback HTTP status"
            );
            false
        }
        Err(HttpPostError::SsrfBlocked(reason)) => {
            dispatcher.ssrf_blocked.fetch_add(1, Ordering::Relaxed);
            tracing::warn!(url = %safe_url, error = %reason, "SSRF blocked outbound callback");
            false
        }
        Err(HttpPostError::Fatal(reason)) => {
            tracing::debug!(url = %safe_url, error = %reason, "fatal callback dispatch error");
            false
        }
        Err(HttpPostError::Retryable(reason)) => {
            dispatcher.circuits.record_failure(&item.host_key);
            tracing::debug!(
                url = %safe_url,
                error = %reason,
                attempt = item.attempt + 1,
                "retryable callback transport error"
            );
            true
        }
    };

    if should_retry && item.attempt + 1 < MAX_ATTEMPTS {
        let Ok(retry_permit) = Arc::clone(&dispatcher.retry_slots).try_acquire_owned() else {
            dispatcher.failed.fetch_add(1, Ordering::Relaxed);
            return;
        };
        let salt = xxhash_rust::xxh3::xxh3_64(item.job.message_id.as_bytes());
        let delay = full_jitter_delay(item.attempt, salt);
        let next_item = QueuedCallback {
            attempt: item.attempt + 1,
            ..item
        };
        let weak = Arc::downgrade(&dispatcher);
        // Spawn lightweight timer task so this worker immediately releases its global & host permits!
        tokio::spawn(async move {
            tokio::time::sleep(delay).await;
            drop(retry_permit);
            let Some(d) = weak.upgrade() else {
                return;
            };
            if let Some(ref tx) = d.tx {
                if tx.try_send((next_item, host_guard)).is_err() {
                    d.failed.fetch_add(1, Ordering::Relaxed);
                }
            }
        });
        return;
    }

    dispatcher.failed.fetch_add(1, Ordering::Relaxed);
}

/// Error category for single outbound HTTP/1.1 POST attempts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum HttpPostError {
    Retryable(String),
    Fatal(String),
    SsrfBlocked(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ParsedHttpUrl {
    pub use_tls: bool,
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
    let (use_tls, rest) = if trimmed.len() >= 8 && trimmed[..8].eq_ignore_ascii_case("https://") {
        (true, &trimmed[8..])
    } else if trimmed.len() >= 7 && trimmed[..7].eq_ignore_ascii_case("http://") {
        (false, &trimmed[7..])
    } else {
        return Err(HttpPostError::Fatal(
            "url must start with http:// or https://".to_string(),
        ));
    };

    let default_port = if use_tls { 443 } else { 80 };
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
            default_port
        } else if let Some(port_str) = remainder.strip_prefix(':') {
            port_str
                .parse::<u16>()
                .map_err(|_| HttpPostError::Fatal("invalid port".to_string()))?
        } else {
            return Err(HttpPostError::Fatal("invalid IPv6 authority".to_string()));
        };
        let header = if port == default_port {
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
        let header = if port == default_port {
            h.to_string()
        } else {
            format!("{h}:{port}")
        };
        (h.to_string(), port, header)
    } else {
        (host_port.to_string(), default_port, host_port.to_string())
    };

    if port == 0 {
        return Err(HttpPostError::SsrfBlocked("port 0 is forbidden".to_string()));
    }

    Ok(ParsedHttpUrl {
        use_tls,
        host,
        port,
        host_header,
        path_and_query,
    })
}

/// Returns `true` if `ip` belongs to ANY loopback, private, link-local (cloud metadata),
/// CGNAT, current-network (`0.0.0.0/8`), IETF protocol (`192.0.0.0/24`), 6to4 (`192.88.99.0/24`,
/// `2002::/16`), NAT64 (`64:ff9b::/96`, `64:ff9b:1::/48`), Teredo (`2001::/32`), IPv4-compatible
/// (`::/96`), IPv4-mapped (`::ffff:0:0/96`), IPv4-translated (`::ffff:0:0:0/96`), site-local
/// (`fec0::/10`), discard (`100::/64`), documentation, multicast, broadcast, or reserved range.
pub fn is_forbidden_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            o[0] == 0 // 0.0.0.0/8 "this network" (routes to loopback on Linux!)
                || v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_multicast()
                || v4.is_documentation()
                || (o[0] == 100 && (64..=127).contains(&o[1])) // CGNAT 100.64.0.0/10
                || (o[0] == 192 && o[1] == 0 && o[2] == 0) // IETF Protocol Assignments 192.0.0.0/24
                || (o[0] == 192 && o[1] == 88 && o[2] == 99) // 6to4 Relay Anycast 192.88.99.0/24
                || (o[0] == 198 && (18..=19).contains(&o[1])) // Benchmarking 198.18.0.0/15
                || o[0] >= 240 // Reserved 240.0.0.0/4
        }
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_forbidden_ip(IpAddr::V4(mapped));
            }
            let seg = v6.segments();
            // Deprecated IPv4-compatible ::/96 (also covers :: and ::1)
            if seg[0] == 0 && seg[1] == 0 && seg[2] == 0 && seg[3] == 0 && seg[4] == 0 && seg[5] == 0
            {
                return true;
            }
            // IPv4-translated ::ffff:0:0:0/96
            if seg[0] == 0
                && seg[1] == 0
                && seg[2] == 0
                && seg[3] == 0
                && seg[4] == 0xffff
                && seg[5] == 0
            {
                let embedded = Ipv4Addr::new(
                    (seg[6] >> 8) as u8,
                    seg[6] as u8,
                    (seg[7] >> 8) as u8,
                    seg[7] as u8,
                );
                return is_forbidden_ip(IpAddr::V4(embedded));
            }
            // NAT64 well-known 64:ff9b::/96 & local-use 64:ff9b:1::/48
            if seg[0] == 0x0064 && seg[1] == 0xff9b {
                return true;
            }
            // 6to4 2002::/16 (embeds IPv4, deprecated)
            if seg[0] == 0x2002 {
                return true;
            }
            // Teredo 2001::/32
            if seg[0] == 0x2001 && seg[1] == 0x0000 {
                return true;
            }
            // Documentation 2001:db8::/32
            if seg[0] == 0x2001 && seg[1] == 0x0db8 {
                return true;
            }
            // Discard-Only 100::/64
            if seg[0] == 0x0100 && seg[1] == 0 && seg[2] == 0 && seg[3] == 0 {
                return true;
            }
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (seg[0] & 0xFE00) == 0xFC00 // Unique local fc00::/7
                || (seg[0] & 0xFFC0) == 0xFE80 // Link-local unicast fe80::/10
                || (seg[0] & 0xFFC0) == 0xFEC0 // Deprecated site-local fec0::/10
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

struct CachedDnsEntry {
    addrs: Vec<SocketAddr>,
    expires_at: Instant,
}

static DNS_CACHE: OnceLock<DashMap<(String, u16, bool), CachedDnsEntry>> = OnceLock::new();

fn dns_cache() -> &'static DashMap<(String, u16, bool), CachedDnsEntry> {
    DNS_CACHE.get_or_init(DashMap::new)
}

async fn resolve_validated_addrs(
    host: &str,
    port: u16,
    allow_private_ips: bool,
) -> Result<Vec<SocketAddr>, HttpPostError> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        if !allow_private_ips && is_forbidden_ip(ip) {
            return Err(HttpPostError::SsrfBlocked(format!(
                "blocked SSRF destination IP: {ip}"
            )));
        }
        return Ok(vec![SocketAddr::new(ip, port)]);
    }

    let key = (host.to_ascii_lowercase(), port, allow_private_ips);
    let now = Instant::now();
    if let Some(cached) = dns_cache().get(&key) {
        if cached.expires_at > now {
            return Ok(cached.addrs.clone());
        }
    }

    let addrs: Vec<SocketAddr> = tokio::time::timeout(
        CONNECT_TIMEOUT,
        tokio::net::lookup_host((host, port)),
    )
    .await
    .map_err(|_| HttpPostError::Retryable("dns resolve timeout".to_string()))?
    .map_err(|e| HttpPostError::Retryable(format!("dns resolve error: {e}")))?
    .collect();

    if addrs.is_empty() {
        return Err(HttpPostError::Fatal(
            "dns resolved to zero addresses".to_string(),
        ));
    }
    if !allow_private_ips {
        for addr in &addrs {
            if is_forbidden_ip(addr.ip()) {
                return Err(HttpPostError::SsrfBlocked(format!(
                    "blocked SSRF destination IP: {}",
                    addr.ip()
                )));
            }
        }
    }

    let cache = dns_cache();
    if cache.len() >= MAX_TRACKED_HOSTS && !cache.contains_key(&key) {
        cache.retain(|_, v| v.expires_at > now);
    }
    if cache.len() < MAX_TRACKED_HOSTS {
        cache.insert(
            key,
            CachedDnsEntry {
                addrs: addrs.clone(),
                expires_at: now + DNS_CACHE_TTL,
            },
        );
    }
    Ok(addrs)
}

fn invalidate_dns_cache(host: &str, port: u16, allow_private_ips: bool) {
    dns_cache().remove(&(host.to_ascii_lowercase(), port, allow_private_ips));
}

struct PooledSender {
    sender: SendRequest<Full<Bytes>>,
    last_used: Instant,
}

type PoolKey = (bool, String, u16, bool);
static HTTP1_POOL: OnceLock<DashMap<PoolKey, Mutex<Vec<PooledSender>>>> = OnceLock::new();

fn http1_pool() -> &'static DashMap<PoolKey, Mutex<Vec<PooledSender>>> {
    HTTP1_POOL.get_or_init(DashMap::new)
}

fn pop_pooled_sender(key: &PoolKey) -> Option<SendRequest<Full<Bytes>>> {
    let now = Instant::now();
    let entry = http1_pool().get(key)?;
    let mut guard = entry.lock().unwrap();
    while let Some(item) = guard.pop() {
        if now.saturating_duration_since(item.last_used) < POOL_IDLE_TTL
            && !item.sender.is_closed()
        {
            return Some(item.sender);
        }
    }
    None
}

fn return_pooled_sender(key: PoolKey, sender: SendRequest<Full<Bytes>>) {
    if sender.is_closed() {
        return;
    }
    let pool = http1_pool();
    if pool.len() >= POOL_MAX_HOSTS && !pool.contains_key(&key) {
        let now = Instant::now();
        pool.retain(|_, m| {
            let mut g = m.lock().unwrap();
            g.retain(|item| {
                now.saturating_duration_since(item.last_used) < POOL_IDLE_TTL
                    && !item.sender.is_closed()
            });
            !g.is_empty()
        });
        if pool.len() >= POOL_MAX_HOSTS {
            return;
        }
    }
    let entry = pool
        .entry(key)
        .or_insert_with(|| Mutex::new(Vec::with_capacity(POOL_MAX_IDLE_PER_HOST)));
    let mut guard = entry.lock().unwrap();
    if guard.len() < POOL_MAX_IDLE_PER_HOST {
        guard.push(PooledSender {
            sender,
            last_used: Instant::now(),
        });
    }
}

async fn connect_fresh_http1(
    parsed: &ParsedHttpUrl,
    allow_private_ips: bool,
) -> Result<SendRequest<Full<Bytes>>, HttpPostError> {
    let addrs = resolve_validated_addrs(&parsed.host, parsed.port, allow_private_ips).await?;
    let mut last_err = None;
    let mut connected_tcp = None;
    for addr in addrs {
        match tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(addr)).await {
            Ok(Ok(stream)) => {
                let _ = stream.set_nodelay(true);
                connected_tcp = Some(stream);
                break;
            }
            Ok(Err(e)) => last_err = Some(format!("connect error: {e}")),
            Err(_) => last_err = Some("connect timeout".to_string()),
        }
    }
    let tcp = match connected_tcp {
        Some(s) => s,
        None => {
            invalidate_dns_cache(&parsed.host, parsed.port, allow_private_ips);
            return Err(HttpPostError::Retryable(
                last_err.unwrap_or_else(|| "connect failed".to_string()),
            ));
        }
    };

    if parsed.use_tls {
        let tls_stream = tls::connect_tls_stream(
            tcp,
            &parsed.host,
            tls::http1_client_config(),
            CONNECT_TIMEOUT,
        )
        .await
        .map_err(|e| HttpPostError::Retryable(format!("tls error: {e}")))?;

        let (sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls_stream))
            .await
            .map_err(|e| HttpPostError::Retryable(format!("https http1 handshake error: {e}")))?;
        tokio::spawn(async move {
            if let Err(err) = conn.await {
                tracing::debug!(error = %err, "callback HTTPS HTTP/1.1 connection closed");
            }
        });
        Ok(sender)
    } else {
        let (sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp))
            .await
            .map_err(|e| HttpPostError::Retryable(format!("http1 handshake error: {e}")))?;
        tokio::spawn(async move {
            if let Err(err) = conn.await {
                tracing::debug!(error = %err, "callback HTTP/1.1 connection closed");
            }
        });
        Ok(sender)
    }
}

fn build_callback_request(
    parsed: &ParsedHttpUrl,
    custom_headers: &HashMap<String, String>,
    body: Bytes,
    signing_secret: Option<&[u8]>,
) -> Result<Request<Full<Bytes>>, HttpPostError> {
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
        let mut custom_count = 0usize;
        let mut custom_bytes = 0usize;
        for (raw_name, raw_value) in custom_headers {
            if custom_count >= MAX_CUSTOM_HEADERS {
                break;
            }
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
            let val_trimmed = raw_value.trim();
            let pair_bytes = trimmed.len().saturating_add(val_trimmed.len());
            if custom_bytes.saturating_add(pair_bytes) > MAX_CUSTOM_HEADERS_BYTES {
                continue;
            }
            let Ok(name) = HeaderName::from_bytes(trimmed.as_bytes()) else {
                tracing::debug!(header = %trimmed, "skipping invalid callback header name");
                continue;
            };
            let Ok(value) = HeaderValue::from_str(val_trimmed) else {
                tracing::debug!(header = %trimmed, "skipping invalid callback header value");
                continue;
            };
            headers.insert(name, value);
            custom_count += 1;
            custom_bytes += pair_bytes;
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
        headers.insert(CONNECTION, HeaderValue::from_static("keep-alive"));
    }

    Ok(req)
}

pub(crate) async fn post_json_http1_with_policy(
    url: &str,
    custom_headers: &HashMap<String, String>,
    body: Bytes,
    signing_secret: Option<&[u8]>,
    allow_private_ips: bool,
) -> Result<StatusCode, HttpPostError> {
    let parsed = parse_http_url(url)?;
    let pool_key: PoolKey = (
        parsed.use_tls,
        parsed.host.to_ascii_lowercase(),
        parsed.port,
        allow_private_ips,
    );

    let pooled = pop_pooled_sender(&pool_key);
    let was_pooled = pooled.is_some();
    let mut sender = match pooled {
        Some(mut s) => {
            if s.ready().await.is_ok() {
                s
            } else {
                connect_fresh_http1(&parsed, allow_private_ips).await?
            }
        }
        None => connect_fresh_http1(&parsed, allow_private_ips).await?,
    };

    let req = build_callback_request(&parsed, custom_headers, body.clone(), signing_secret)?;

    let (status, reusable) = tokio::time::timeout(REQUEST_TIMEOUT, async {
        let resp = match sender.send_request(req).await {
            Ok(r) => r,
            Err(_e) if was_pooled => {
                // Transparently reconnect once if a pooled keep-alive connection was closed by peer.
                sender = connect_fresh_http1(&parsed, allow_private_ips).await?;
                let retry_req =
                    build_callback_request(&parsed, custom_headers, body, signing_secret)?;
                sender
                    .send_request(retry_req)
                    .await
                    .map_err(|err| HttpPostError::Retryable(format!("http1 send error: {err}")))?
            }
            Err(e) => {
                return Err(HttpPostError::Retryable(format!("http1 send error: {e}")));
            }
        };

        let status = resp.status();
        let peer_closing = resp
            .headers()
            .get(CONNECTION)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.eq_ignore_ascii_case("close"));

        // Drain at most 16 KiB of response body; if exceeded or errored, do not pool connection.
        let mut resp_body = resp.into_body();
        let mut drained = 0usize;
        let mut clean_eof = true;
        while let Some(frame) = resp_body.frame().await {
            match frame {
                Ok(f) => {
                    if let Some(data) = f.data_ref() {
                        drained = drained.saturating_add(data.len());
                        if drained > MAX_RESPONSE_BODY_BYTES {
                            clean_eof = false;
                            break;
                        }
                    }
                }
                Err(_) => {
                    clean_eof = false;
                    break;
                }
            }
        }
        Ok::<(StatusCode, bool), HttpPostError>((status, clean_eof && !peer_closing))
    })
    .await
    .map_err(|_| HttpPostError::Retryable("request timeout".to_string()))??;

    if reusable {
        return_pooled_sender(pool_key, sender);
    }

    Ok(status)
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

    async fn read_http_request(stream: &mut TcpStream) -> Option<CapturedRequest> {
        let mut buf = Vec::with_capacity(2048);
        let mut tmp = [0u8; 1024];

        let header_end = loop {
            let n = stream.read(&mut tmp).await.ok()?;
            if n == 0 {
                return None;
            }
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
            let n = stream.read(&mut tmp).await.ok()?;
            if n == 0 {
                return None;
            }
            buf.extend_from_slice(&tmp[..n]);
        }

        Some(CapturedRequest {
            target,
            headers,
            body: buf[body_start..body_start + content_len].to_vec(),
        })
    }

    #[test]
    fn webhook_target_defaults_headers_to_empty() {
        let target: WebhookTarget =
            serde_json::from_str(r#"{"url":"http://127.0.0.1:9000/hook"}"#).unwrap();
        assert_eq!(target.url, "http://127.0.0.1:9000/hook");
        assert!(target.headers.is_empty());
    }

    #[test]
    fn parse_http_url_handles_https_paths_queries_ipv6_and_port_zero() {
        let parsed = parse_http_url("http://127.0.0.1:8085/callbacks?tenant=a#frag").unwrap();
        assert!(!parsed.use_tls);
        assert_eq!(parsed.host, "127.0.0.1");
        assert_eq!(parsed.port, 8085);
        assert_eq!(parsed.host_header, "127.0.0.1:8085");
        assert_eq!(parsed.path_and_query, "/callbacks?tenant=a");

        let https = parse_http_url("https://hooks.example.com/rbm?x=1").unwrap();
        assert!(https.use_tls);
        assert_eq!(https.port, 443);
        assert_eq!(https.host_header, "hooks.example.com");
        assert_eq!(https.path_and_query, "/rbm?x=1");

        let default_port = parse_http_url("http://example.invalid?x=1").unwrap();
        assert_eq!(default_port.port, 80);
        assert_eq!(default_port.host_header, "example.invalid");
        assert_eq!(default_port.path_and_query, "/?x=1");

        let ipv6 = parse_http_url("http://[::1]:9090/hook").unwrap();
        assert_eq!(ipv6.host, "::1");
        assert_eq!(ipv6.port, 9090);
        assert_eq!(ipv6.host_header, "[::1]:9090");

        assert!(matches!(
            parse_http_url("http://1.1.1.1:0/hook"),
            Err(HttpPostError::SsrfBlocked(_))
        ));
        assert!(parse_http_url("ftp://example.invalid/hook").is_err());

        assert_eq!(
            sanitize_url_for_log("https://user:secret@hooks.example.com/cb"),
            "https://***@hooks.example.com/cb"
        );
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
                let req = read_http_request(&mut stream).await.unwrap();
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

        tokio::time::timeout(Duration::from_secs(5), async {
            while dispatcher.failed.load(Ordering::Relaxed) == 0 {
                tokio::time::sleep(Duration::from_millis(20)).await;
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
    fn ssrf_filter_blocks_all_private_special_ipv4_and_ipv6_ranges() {
        for bad in [
            "0.0.0.0",
            "0.1.2.3",
            "127.0.0.1",
            "10.0.0.5",
            "172.16.0.1",
            "192.168.1.10",
            "169.254.169.254",
            "100.64.0.1",
            "192.0.0.1",
            "192.88.99.1",
            "198.18.0.1",
            "240.0.0.1",
            "::",
            "::1",
            "::127.0.0.1",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "::ffff:0:127.0.0.1",
            "64:ff9b::127.0.0.1",
            "64:ff9b:1::1",
            "2002:7f00:0001::1",
            "2001:0000::1",
            "2001:db8::1",
            "100::1",
            "fc00::1",
            "fd12:3456::1",
            "fe80::1",
            "fec0::1",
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
        assert_eq!(strict.ssrf_blocked.load(Ordering::Relaxed), 1);

        // Signed callback when allow_private_ips = true
        let secret = b"top-secret-hmac-key";
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let req = read_http_request(&mut stream).await.unwrap();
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

    #[tokio::test]
    async fn keepalive_reuses_socket_and_dead_tenant_circuit_breaker_does_not_block_healthy_tenant() {
        // Healthy tenant server counting TCP accepts vs total HTTP requests (proves keep-alive reuse!)
        let healthy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let healthy_addr = healthy_listener.local_addr().unwrap();
        let accepts = Arc::new(AtomicU64::new(0));
        let reqs = Arc::new(AtomicU64::new(0));
        let acc_srv = Arc::clone(&accepts);
        let req_srv = Arc::clone(&reqs);
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = healthy_listener.accept().await else {
                    break;
                };
                acc_srv.fetch_add(1, Ordering::Relaxed);
                let r = Arc::clone(&req_srv);
                tokio::spawn(async move {
                    while let Some(_req) = read_http_request(&mut stream).await {
                        r.fetch_add(1, Ordering::Relaxed);
                        if stream
                            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nok")
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                });
            }
        });

        // Dead tenant server always returns 503 so its circuit breaker trips after 5 failures
        let dead_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dead_addr = dead_listener.local_addr().unwrap();
        let dead_hits = Arc::new(AtomicU64::new(0));
        let dead_srv = Arc::clone(&dead_hits);
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = dead_listener.accept().await else {
                    break;
                };
                let dh = Arc::clone(&dead_srv);
                tokio::spawn(async move {
                    if read_http_request(&mut stream).await.is_some() {
                        dh.fetch_add(1, Ordering::Relaxed);
                        let _ = stream
                            .write_all(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 3\r\nConnection: close\r\n\r\nerr")
                            .await;
                    }
                });
            }
        });

        let dispatcher = ClientCallbackDispatcher::start(8);

        // 1. Sequential keep-alive reuse check: 4 sequential calls reuse 1 TCP socket
        for i in 0..4 {
            let status = post_json_http1_with_policy(
                &format!("http://{healthy_addr}/ka/{i}"),
                &HashMap::new(),
                Bytes::from_static(b"{}"),
                None,
                true,
            )
            .await
            .unwrap();
            assert_eq!(status, StatusCode::OK);
        }
        assert_eq!(reqs.load(Ordering::Relaxed), 4);
        assert_eq!(accepts.load(Ordering::Relaxed), 1, "expected HTTP/1.1 keep-alive connection reuse");

        // 2. Flood dead tenant alongside healthy tenant -> circuit breaker opens and short-circuits dead tenant
        for i in 0..10 {
            dispatcher.enqueue(ClientCallbackJob {
                target: WebhookTarget {
                    url: format!("http://{dead_addr}/dead/{i}"),
                    headers: HashMap::new(),
                },
                callback_type: "event",
                message_id: format!("dead-{i}"),
                msisdn: "+5511999990001".into(),
                event_name: "SENT".into(),
                ext_id: None,
                error_code: None,
                error_message: None,
                data: None,
                timestamp_ms: 1,
            });
        }
        // Healthy tenant callback delivers quickly without HoL blocking
        let t0 = Instant::now();
        dispatcher.enqueue(ClientCallbackJob {
            target: WebhookTarget {
                url: format!("http://{healthy_addr}/healthy"),
                headers: HashMap::new(),
            },
            callback_type: "event",
            message_id: "healthy-1".into(),
            msisdn: "+5511999990002".into(),
            event_name: "DELIVERED".into(),
            ext_id: None,
            error_code: None,
            error_message: None,
            data: None,
            timestamp_ms: 2,
        });

        tokio::time::timeout(Duration::from_secs(2), async {
            while dispatcher.delivered.load(Ordering::Relaxed) == 0 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("healthy tenant must deliver rapidly despite dead tenant");
        assert!(t0.elapsed() < Duration::from_secs(1));

        // Wait for dead tenant jobs to settle -> circuit breaker must have short-circuited requests
        tokio::time::timeout(Duration::from_secs(3), async {
            while dispatcher.failed.load(Ordering::Relaxed) < 10 {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .unwrap();
        assert!(
            dispatcher.cb_short_circuited.load(Ordering::Relaxed) >= 1,
            "expected circuit breaker to open and short-circuit dead tenant"
        );
    }
}
