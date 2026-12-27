//! `engine-core`: High-throughput Shared-Nothing RCS/SMS messaging engine.

pub mod billing;
pub mod callback_dispatcher;
pub mod capability_cache;
pub mod conversation_router;
pub mod credit_lease;
pub mod demo;
pub mod dlq;
pub mod fallback;
pub mod fsm;
pub mod idempotency;
pub mod oauth;
pub mod oidc;
pub mod oltp;
pub mod phone;
pub mod pubsub;
pub mod rate_limit;
pub mod rbm_payload;
pub mod rbm_pool;
pub mod ring;
pub mod routing;
pub mod sms_encoding;
pub mod telemetry;
pub mod tls;
pub mod worker;

use std::cell::{Cell, RefCell};
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use futures_util::SinkExt;
use hdrhistogram::Histogram;
use http_body_util::{BodyExt, Full, LengthLimitError, Limited};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::conn::auto;
use tokio::net::TcpListener;
use tokio::sync::{oneshot, Semaphore};
use tokio_tungstenite::tungstenite::handshake::derive_accept_key;
use tokio_tungstenite::tungstenite::protocol::Role;
use tokio_tungstenite::tungstenite::Message as WsMessage;
use tokio_tungstenite::WebSocketStream;

use crate::billing::{BillingRegime, BillingTracker};
use crate::callback_dispatcher::{ClientCallbackDispatcher, WebhookTarget};
use crate::capability_cache::NegativeCapabilityCache;
use crate::credit_lease::{CreditDebitGuard, CreditLeaseManager};
use crate::demo::{query_clickhouse_history, read_rss_mb, set_rbm_number_capability, DemoEventBus};
use crate::fallback::{FallbackChannel, FallbackPolicy, MultichannelFallbackDispatcher};
use crate::fsm::{
    decode_hmac_signature_hex, make_hmac_template, verify_hmac_sha512_decoded, TenantInflightPermit,
};
use crate::idempotency::RotatingIdempotencyFilter;
use crate::oauth::OAuthTokenManager;
use crate::oidc::OidcVerifier;
use crate::oltp::OltpCache;
use crate::phone::OptOutRegistry;
use crate::pubsub::ParsedRbmEvent;
use crate::rate_limit::ThreadLocalRateLimiter;
use crate::rbm_payload::CanonicalMessage;
use crate::routing::{extract_msisdn, worker_id_for_hash, worker_id_for_msisdn};
use crate::telemetry::TelemetryCollector;
use crate::worker::{
    monotonic_now_us, BatchMessage, ClickCommand, EngineMetrics, RbmWebhookEvent, SendMessageCmd,
    SendMessageMeta, UserMessagePayload, WorkerCommand, WorkerHandle,
};

static ACCEPTED_BODY: &[u8] = br#"{"status":"ACCEPTED"}"#;
static WEBHOOK_OK_BODY: &[u8] = br#"{"status":"OK"}"#;
static UNAUTHORIZED_BODY: &[u8] = br#"{"error":"invalid_hmac_signature"}"#;
static OIDC_UNAUTHORIZED_BODY: &[u8] = br#"{"error":"invalid_oidc_token"}"#;
static AUTH_REQUIRED_BODY: &[u8] = br#"{"error":"unauthorized"}"#;
static BAD_REQUEST_BODY: &[u8] = br#"{"error":"missing_msisdn"}"#;
static OPTOUT_BLOCKED_BODY: &[u8] = br#"{"error":"optout_blocked"}"#;
static DUPLICATE_BODY: &[u8] = br#"{"error":"duplicate_idempotency_key"}"#;
static RATE_LIMIT_BODY: &[u8] = br#"{"error":"rate_limit_exceeded"}"#;
static TENANT_INFLIGHT_BODY: &[u8] = br#"{"error":"tenant_inflight_limit_exceeded"}"#;
static INSUFFICIENT_CREDITS_BODY: &[u8] = br#"{"error":"insufficient_credits"}"#;
static OVERLOADED_BODY: &[u8] = br#"{"error":"ring_buffer_full"}"#;
static DRAINING_BODY: &[u8] = br#"{"error":"server_draining"}"#;
static WAL_ERR_BODY: &[u8] = br#"{"error":"wal_persistence_error"}"#;
static PAYLOAD_TOO_LARGE_BODY: &[u8] = br#"{"error":"payload_too_large"}"#;
static REQUEST_TIMEOUT_BODY: &[u8] = br#"{"error":"request_timeout"}"#;
static NOT_FOUND_BODY: &[u8] = br#"{"error":"not_found"}"#;
static HEALTH_BODY: &[u8] = b"ok";

pub const MAX_SINGLE_MSG_BODY_BYTES: usize = 64 * 1024;
pub const MAX_WEBHOOK_BODY_BYTES: usize = 256 * 1024;
pub const MAX_BATCH_BODY_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_BATCH_LINES: usize = 1_000;
const BODY_READ_TIMEOUT: Duration = Duration::from_secs(10);

const MSG_SEQ_CHUNK: u64 = 1_024;

thread_local! {
    static LOCAL_LIMITER: RefCell<Option<ThreadLocalRateLimiter>> = const { RefCell::new(None) };
    static LOCAL_SEQ_RANGE: Cell<(u64, u64)> = const { Cell::new((0, 0)) };
}

/// Allocates a unique message sequence ID using a thread-local 1,024-ID chunk to cut
/// cross-core atomic cache-line contention on `state.next_msg_seq` by 1,024x.
#[inline]
fn next_msg_seq_batched(global: &AtomicU64) -> u64 {
    LOCAL_SEQ_RANGE.with(|cell| {
        let (mut cur, mut end) = cell.get();
        if cur >= end {
            cur = global.fetch_add(MSG_SEQ_CHUNK, Ordering::Relaxed);
            end = cur.saturating_add(MSG_SEQ_CHUNK);
        }
        cell.set((cur + 1, end));
        cur
    })
}

/// Shared state for the HTTP/2 + HTTP/1.1 + WebSocket edge server.
pub struct EngineState {
    pub workers: Vec<WorkerHandle>,
    pub metrics: Arc<EngineMetrics>,
    pub idempotency: Arc<RotatingIdempotencyFilter>,
    pub oltp: Arc<OltpCache>,
    pub demo_bus: DemoEventBus,
    pub latency_hist: Mutex<Histogram<u64>>,
    pub rbm_addr: SocketAddr,
    pub clickhouse_addr: Option<String>,
    pub clickhouse_user: String,
    pub clickhouse_password: String,
    pub rate_limit_burst: f64,
    pub rate_limit_tps: f64,
    pub max_inflight_per_worker: u64,
    pub max_inflight_per_tenant: u64,
    pub tenant_inflight: Arc<dashmap::DashMap<String, Arc<AtomicU64>>>,
    pub hmac_secret: Vec<u8>,
    pub hmac_template: hmac::Hmac<sha2::Sha512>,
    pub next_msg_seq: AtomicU64,
    pub require_auth: bool,
    pub enable_demo_endpoints: bool,
    pub max_connections: usize,
    pub edge_threads: usize,
    pub cors_origin: Option<String>,
    pub webhook_dedup: Arc<RotatingIdempotencyFilter>,
    pub optouts: Arc<OptOutRegistry>,
    pub billing: Arc<BillingTracker>,
    pub credit_leases: Option<Arc<CreditLeaseManager>>,
    pub enforce_credit_lease: bool,
    pub callback_dispatcher: Arc<ClientCallbackDispatcher>,
    pub fallback_dispatcher: Arc<MultichannelFallbackDispatcher>,
    pub oauth: Arc<OAuthTokenManager>,
    pub oauth_required: bool,
    pub oidc_verifier: Option<Arc<OidcVerifier>>,
    pub capability_cache: Arc<NegativeCapabilityCache>,
    pub telemetry: Arc<TelemetryCollector>,
    pub draining: Arc<AtomicBool>,
    pub wal_replay_remaining: Arc<AtomicU64>,
    pub smpp_required: bool,
    /// Per-worker SMPP bind bitmask (bit `worker_id` set iff that worker's SMPP session is bound).
    pub smpp_connected_mask: Arc<AtomicU64>,
}

impl EngineState {
    /// Creates an [`EngineState`] with default idempotency filter and high default rate limit.
    pub fn new(
        workers: Vec<WorkerHandle>,
        metrics: Arc<EngineMetrics>,
        hmac_secret: String,
    ) -> Self {
        Self::with_config(
            workers,
            metrics,
            hmac_secret,
            OltpCache::with_defaults(),
            DemoEventBus::new(),
            "127.0.0.1:8081".parse().unwrap(),
            None,
            "motor".into(),
            "motor_password".into(),
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn with_config(
        workers: Vec<WorkerHandle>,
        metrics: Arc<EngineMetrics>,
        hmac_secret: String,
        oltp: Arc<OltpCache>,
        demo_bus: DemoEventBus,
        rbm_addr: SocketAddr,
        clickhouse_addr: Option<String>,
        clickhouse_user: String,
        clickhouse_password: String,
    ) -> Self {
        let hist = Histogram::<u64>::new_with_bounds(1, 60_000_000, 3)
            .expect("valid histogram bounds");
        Self {
            workers,
            metrics,
            idempotency: Arc::new(RotatingIdempotencyFilter::new(
                500_000,
                0.001,
                Duration::from_secs(300),
            )),
            oltp,
            demo_bus,
            latency_hist: Mutex::new(hist),
            rbm_addr,
            clickhouse_addr,
            clickhouse_user,
            clickhouse_password,
            rate_limit_burst: 500_000.0,
            rate_limit_tps: 500_000.0,
            max_inflight_per_worker: 16_384,
            max_inflight_per_tenant: 16_384,
            tenant_inflight: Arc::new(dashmap::DashMap::new()),
            hmac_template: make_hmac_template(hmac_secret.as_bytes()),
            hmac_secret: hmac_secret.into_bytes(),
            next_msg_seq: AtomicU64::new(1),
            require_auth: false,
            enable_demo_endpoints: true,
            max_connections: 2_048,
            edge_threads: 2,
            cors_origin: Some("*".to_string()),
            webhook_dedup: Arc::new(RotatingIdempotencyFilter::new(
                200_000,
                0.001,
                Duration::from_secs(300),
            )),
            optouts: Arc::new(OptOutRegistry::new()),
            billing: Arc::new(BillingTracker::new()),
            credit_leases: None,
            enforce_credit_lease: false,
            callback_dispatcher: ClientCallbackDispatcher::noop(),
            fallback_dispatcher: MultichannelFallbackDispatcher::new(None, None),
            oauth: Arc::new(OAuthTokenManager::new()),
            oauth_required: false,
            oidc_verifier: None,
            capability_cache: Arc::new(NegativeCapabilityCache::default()),
            telemetry: TelemetryCollector::noop(),
            draining: Arc::new(AtomicBool::new(false)),
            wal_replay_remaining: Arc::new(AtomicU64::new(0)),
            smpp_required: false,
            smpp_connected_mask: Arc::new(AtomicU64::new(u64::MAX)),
        }
    }
}

fn cors_response_with_origin(
    status: StatusCode,
    content_type: &'static str,
    body: Bytes,
    origin: Option<&str>,
) -> Response<Full<Bytes>> {
    let mut b = Response::builder()
        .status(status)
        .header("content-type", content_type);
    if let Some(orig) = origin {
        b = b
            .header("access-control-allow-origin", orig)
            .header("access-control-allow-methods", "GET, POST, DELETE, OPTIONS")
            .header("access-control-allow-headers", "content-type, authorization, x-api-key, idempotency-key, x-priority");
    }
    b.body(Full::new(body)).unwrap()
}

fn cors_response(
    status: StatusCode,
    content_type: &'static str,
    body: Bytes,
) -> Response<Full<Bytes>> {
    cors_response_with_origin(status, content_type, body, Some("*"))
}

fn static_response(
    status: StatusCode,
    content_type: &'static str,
    body: &'static [u8],
) -> Response<Full<Bytes>> {
    cors_response(status, content_type, Bytes::from_static(body))
}

async fn collect_body_limited(
    req: Request<Incoming>,
    max_bytes: usize,
) -> Result<Bytes, Response<Full<Bytes>>> {
    if let Some(cl) = req
        .headers()
        .get(hyper::header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u64>().ok())
    {
        if cl > max_bytes as u64 {
            return Err(static_response(
                StatusCode::PAYLOAD_TOO_LARGE,
                "application/json",
                PAYLOAD_TOO_LARGE_BODY,
            ));
        }
    }
    let limited = Limited::new(req.into_body(), max_bytes);
    match tokio::time::timeout(BODY_READ_TIMEOUT, limited.collect()).await {
        Ok(Ok(collected)) => Ok(collected.to_bytes()),
        Ok(Err(err)) => {
            if err.downcast_ref::<LengthLimitError>().is_some() {
                Err(static_response(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "application/json",
                    PAYLOAD_TOO_LARGE_BODY,
                ))
            } else {
                Err(static_response(
                    StatusCode::BAD_REQUEST,
                    "application/json",
                    BAD_REQUEST_BODY,
                ))
            }
        }
        Err(_) => Err(static_response(
            StatusCode::REQUEST_TIMEOUT,
            "application/json",
            REQUEST_TIMEOUT_BODY,
        )),
    }
}

fn check_ws_auth(req: &Request<Incoming>, state: &EngineState) -> Result<(), Response<Full<Bytes>>> {
    if !state.require_auth {
        return Ok(());
    }
    if check_auth(req.headers(), state).is_ok() {
        return Ok(());
    }
    if let Some(query) = req.uri().query() {
        for kv in query.split('&') {
            if let Some((k, v)) = kv.split_once('=') {
                if k == "api_key"
                    && state.oltp.authenticate_request(Some(v), None).is_some()
                {
                    return Ok(());
                }
            }
        }
    }
    Err(static_response(
        StatusCode::UNAUTHORIZED,
        "application/json",
        AUTH_REQUIRED_BODY,
    ))
}

fn extract_json_str<'a>(data: &'a [u8], key: &[u8]) -> Option<&'a str> {
    let pos = data.windows(key.len()).position(|w| w == key)?;
    let mut i = pos + key.len();
    while i < data.len() && matches!(data[i], b' ' | b'\t' | b'\n' | b'\r' | b':') {
        i += 1;
    }
    if i >= data.len() || data[i] != b'"' {
        return None;
    }
    i += 1;
    let start = i;
    while i < data.len() && data[i] != b'"' {
        i += 1;
    }
    std::str::from_utf8(data.get(start..i)?).ok()
}

fn check_auth(
    headers: &hyper::HeaderMap,
    state: &EngineState,
) -> Result<Option<String>, Response<Full<Bytes>>> {
    let x_api_key = headers.get("x-api-key").and_then(|v| v.to_str().ok());
    let authorization = headers.get("authorization").and_then(|v| v.to_str().ok());
    if state.require_auth {
        match state.oltp.authenticate_request(x_api_key, authorization) {
            Some(client) => Ok(Some(client.id)),
            None => Err(static_response(
                StatusCode::UNAUTHORIZED,
                "application/json",
                AUTH_REQUIRED_BODY,
            )),
        }
    } else {
        Ok(x_api_key.and_then(|k| state.oltp.resolve_client_by_api_key(k)))
    }
}

#[inline]
fn worker_inflight_stats(workers: &[WorkerHandle]) -> (u64, u64, u64) {
    if workers.is_empty() {
        return (0, 0, 0);
    }
    let mut min_v = u64::MAX;
    let mut max_v = 0u64;
    let mut total = 0u64;
    for w in workers {
        let inf = w.inflight();
        if inf < min_v {
            min_v = inf;
        }
        if inf > max_v {
            max_v = inf;
        }
        total = total.saturating_add(inf);
    }
    (min_v, max_v, total)
}

#[inline]
fn worker_can_accept_n(state: &EngineState, worker_idx: usize, add: u64, is_high: bool) -> bool {
    let inf = state.workers[worker_idx].inflight();
    let cap = if is_high {
        state.max_inflight_per_worker
    } else {
        // Reserve top 20% exclusively for high-priority sends and webhooks.
        (state.max_inflight_per_worker.saturating_mul(4) / 5).max(1)
    };
    inf.saturating_add(add) <= cap
}

#[inline]
fn worker_can_accept(state: &EngineState, worker_idx: usize, is_high: bool) -> bool {
    worker_can_accept_n(state, worker_idx, 1, is_high)
}

async fn try_debit_prepaid_guarded<'a>(
    state: &'a EngineState,
    account_id: &str,
    units: i64,
) -> Result<Option<CreditDebitGuard<'a>>, Response<Full<Bytes>>> {
    if !state.enforce_credit_lease {
        return Ok(None);
    }
    let Some(ref mgr) = state.credit_leases else {
        return Ok(None);
    };
    // Only enforce prepaid credit leases for Prepaid billing regimes (never block Postpaid/Invoiced).
    let regime = state
        .oltp
        .clients
        .get(account_id)
        .map(|c| billing::parse_regime(&c.billing_regime))
        .unwrap_or(BillingRegime::Prepaid);
    if regime != BillingRegime::Prepaid {
        return Ok(None);
    }
    match mgr.try_debit_guarded(account_id, units).await {
        Some(guard) => Ok(Some(guard)),
        None => {
            state
                .metrics
                .insufficient_credits
                .fetch_add(units.max(0) as u64, Ordering::Relaxed);
            Err(static_response(
                StatusCode::PAYMENT_REQUIRED,
                "application/json",
                INSUFFICIENT_CREDITS_BODY,
            ))
        }
    }
}

fn is_ready(state: &EngineState) -> (bool, bool, bool, bool, bool) {
    let draining = state.draining.load(Ordering::Acquire);
    let wal_done = state.wal_replay_remaining.load(Ordering::Acquire) == 0;
    let worker_count = state.workers.len().min(64);
    let expected_mask = if worker_count == 0 {
        0u64
    } else if worker_count == 64 {
        u64::MAX
    } else {
        (1u64 << worker_count) - 1
    };
    let smpp_ok = !state.smpp_required
        || (state.smpp_connected_mask.load(Ordering::Acquire) & expected_mask) == expected_mask;
    let oauth_ok = !state.oauth_required || state.oauth.has_credentials_configured();
    let ready = !draining && wal_done && smpp_ok && oauth_ok;
    (ready, draining, wal_done, smpp_ok, oauth_ok)
}

#[inline]
fn aggregate_wal_stats(workers: &[WorkerHandle]) -> wal::WalStats {
    let mut agg = wal::WalStats::default();
    for w in workers {
        let s = w.wal_stats();
        agg.records_written = agg.records_written.saturating_add(s.records_written);
        agg.blocks_written = agg.blocks_written.saturating_add(s.blocks_written);
        agg.raw_bytes_written = agg.raw_bytes_written.saturating_add(s.raw_bytes_written);
        agg.compressed_bytes_written = agg
            .compressed_bytes_written
            .saturating_add(s.compressed_bytes_written);
        agg.fsync_count = agg.fsync_count.saturating_add(s.fsync_count);
        agg.salvaged_tail_blocks = agg
            .salvaged_tail_blocks
            .saturating_add(s.salvaged_tail_blocks);
        agg.segments_rotated = agg.segments_rotated.saturating_add(s.segments_rotated);
        agg.segments_pruned = agg.segments_pruned.saturating_add(s.segments_pruned);
    }
    agg
}

struct LatencySnapshot {
    samples: u64,
    sum_ms: f64,
    p50_ms: f64,
    p95_ms: f64,
    p99_ms: f64,
    p999_ms: f64,
    buckets: [(&'static str, u64); 8],
}

fn snapshot_ingest_latency(hist_mtx: &Mutex<Histogram<u64>>) -> LatencySnapshot {
    let h = hist_mtx.lock().unwrap();
    let samples = h.len();
    let sum_ms = if samples > 0 {
        (h.mean() * samples as f64) / 1000.0
    } else {
        0.0
    };
    let count_le = |ms: f64| -> u64 {
        let us = (ms * 1000.0) as u64;
        h.count_between(0, us)
    };
    LatencySnapshot {
        samples,
        sum_ms,
        p50_ms: h.value_at_quantile(0.50) as f64 / 1000.0,
        p95_ms: h.value_at_quantile(0.95) as f64 / 1000.0,
        p99_ms: h.value_at_quantile(0.99) as f64 / 1000.0,
        p999_ms: h.value_at_quantile(0.999) as f64 / 1000.0,
        buckets: [
            ("0.5", count_le(0.5)),
            ("1", count_le(1.0)),
            ("2", count_le(2.0)),
            ("5", count_le(5.0)),
            ("10", count_le(10.0)),
            ("25", count_le(25.0)),
            ("50", count_le(50.0)),
            ("100", count_le(100.0)),
        ],
    }
}

fn format_prometheus_metrics(state: &EngineState) -> String {
    use std::fmt::Write as _;
    let m = &state.metrics;
    let cbq = m.callback_queue.snapshot();
    let lat = snapshot_ingest_latency(&state.latency_hist);
    let wal_s = aggregate_wal_stats(&state.workers);
    let (w_min, w_max, w_total) = worker_inflight_stats(&state.workers);
    let (ready, draining, wal_done, smpp_ok, oauth_ok) = is_ready(state);

    let mut out = String::with_capacity(4096);
    let _ = write!(
        out,
        "# HELP motor_rcs_accepted_total Total messages accepted into durable WAL.\n\
# TYPE motor_rcs_accepted_total counter\n\
motor_rcs_accepted_total {}\n\
# HELP motor_rcs_dispatched_rbm_total Total messages accepted by RBM gateway.\n\
# TYPE motor_rcs_dispatched_rbm_total counter\n\
motor_rcs_dispatched_rbm_total {}\n\
# HELP motor_rcs_delivered_rcs_total Total RCS DELIVERED receipts.\n\
# TYPE motor_rcs_delivered_rcs_total counter\n\
motor_rcs_delivered_rcs_total {}\n\
# HELP motor_rcs_read_rcs_total Total RCS READ receipts.\n\
# TYPE motor_rcs_read_rcs_total counter\n\
motor_rcs_read_rcs_total {}\n\
# HELP motor_rcs_inbound_mo_total Total inbound MO customer messages.\n\
# TYPE motor_rcs_inbound_mo_total counter\n\
motor_rcs_inbound_mo_total {}\n\
# HELP motor_rcs_clicks_total Total rich suggestion button click events.\n\
# TYPE motor_rcs_clicks_total counter\n\
motor_rcs_clicks_total {}\n\
# HELP motor_rcs_fallback_sms_total Total messages transitioned to SMS fallback.\n\
# TYPE motor_rcs_fallback_sms_total counter\n\
motor_rcs_fallback_sms_total {}\n\
# HELP motor_rcs_sent_sms_total Total SMS fallback messages confirmed by SMSC.\n\
# TYPE motor_rcs_sent_sms_total counter\n\
motor_rcs_sent_sms_total {}\n\
# HELP motor_rcs_delivered_sms_total Total SMS DELIVRD delivery receipts.\n\
# TYPE motor_rcs_delivered_sms_total counter\n\
motor_rcs_delivered_sms_total {}\n\
# HELP motor_rcs_sms_failed_total Total SMS submission or DLR failures.\n\
# TYPE motor_rcs_sms_failed_total counter\n\
motor_rcs_sms_failed_total {}\n\
# HELP motor_rcs_sms_multipart_segments_total Total multipart SMS segments emitted.\n\
# TYPE motor_rcs_sms_multipart_segments_total counter\n\
motor_rcs_sms_multipart_segments_total {}\n\
# HELP motor_rcs_fallback_whatsapp_total Total messages routed to WhatsApp fallback.\n\
# TYPE motor_rcs_fallback_whatsapp_total counter\n\
motor_rcs_fallback_whatsapp_total {}\n\
# HELP motor_rcs_fallback_email_total Total messages routed to Email fallback.\n\
# TYPE motor_rcs_fallback_email_total counter\n\
motor_rcs_fallback_email_total {}\n\
# HELP motor_rcs_rbm_revokes_sent_total Total RBM DELETE revocations sent prior to fallback.\n\
# TYPE motor_rcs_rbm_revokes_sent_total counter\n\
motor_rcs_rbm_revokes_sent_total {}\n\
# HELP motor_rcs_neg_cap_cache_hits_total Total RBM round-trips skipped via negative capability cache.\n\
# TYPE motor_rcs_neg_cap_cache_hits_total counter\n\
motor_rcs_neg_cap_cache_hits_total {}\n\
# HELP motor_rcs_late_rcs_discarded_total Late RCS receipts discarded after SMS fallback.\n\
# TYPE motor_rcs_late_rcs_discarded_total counter\n\
motor_rcs_late_rcs_discarded_total {}\n\
# HELP motor_rcs_failed_total Total permanently failed messages.\n\
# TYPE motor_rcs_failed_total counter\n\
motor_rcs_failed_total {}\n\
# HELP motor_rcs_rbm_errors_total Total upstream RBM dispatch errors.\n\
# TYPE motor_rcs_rbm_errors_total counter\n\
motor_rcs_rbm_errors_total {}\n\
# HELP motor_rcs_dlq_enqueued_total Total messages enqueued for DLQ backoff retry.\n\
# TYPE motor_rcs_dlq_enqueued_total counter\n\
motor_rcs_dlq_enqueued_total {}\n\
# HELP motor_rcs_dlq_pending Current messages pending retry in DLQ heaps.\n\
# TYPE motor_rcs_dlq_pending gauge\n\
motor_rcs_dlq_pending {}\n\
# HELP motor_rcs_duplicate_idempotency_total Requests rejected as duplicate Idempotency-Key.\n\
# TYPE motor_rcs_duplicate_idempotency_total counter\n\
motor_rcs_duplicate_idempotency_total {}\n\
# HELP motor_rcs_duplicate_deliveries_total Prevented duplicate channel deliveries.\n\
# TYPE motor_rcs_duplicate_deliveries_total counter\n\
motor_rcs_duplicate_deliveries_total {}\n\
# HELP motor_rcs_optout_blocked_total Outbound messages blocked by opt-out registry.\n\
# TYPE motor_rcs_optout_blocked_total counter\n\
motor_rcs_optout_blocked_total {}\n\
# HELP motor_rcs_optout_auto_total Automatic opt-outs registered from keywords or webhooks.\n\
# TYPE motor_rcs_optout_auto_total counter\n\
motor_rcs_optout_auto_total {}\n\
# HELP motor_rcs_hmac_invalid_total Webhooks rejected for invalid HMAC-SHA512 signature.\n\
# TYPE motor_rcs_hmac_invalid_total counter\n\
motor_rcs_hmac_invalid_total {}\n\
# HELP motor_rcs_oidc_auth_ok_total Webhooks authenticated via Google Pub/Sub OIDC.\n\
# TYPE motor_rcs_oidc_auth_ok_total counter\n\
motor_rcs_oidc_auth_ok_total {}\n\
# HELP motor_rcs_oidc_auth_failed_total Webhooks rejected by OIDC verifier.\n\
# TYPE motor_rcs_oidc_auth_failed_total counter\n\
motor_rcs_oidc_auth_failed_total {}\n\
# HELP motor_rcs_rate_limited_total Messages rejected by per-tenant token bucket.\n\
# TYPE motor_rcs_rate_limited_total counter\n\
motor_rcs_rate_limited_total {}\n\
# HELP motor_rcs_tenant_inflight_limited_total Messages rejected by per-tenant in-flight cap.\n\
# TYPE motor_rcs_tenant_inflight_limited_total counter\n\
motor_rcs_tenant_inflight_limited_total {}\n\
# HELP motor_rcs_insufficient_credits_total Messages rejected with HTTP 402 insufficient credits.\n\
# TYPE motor_rcs_insufficient_credits_total counter\n\
motor_rcs_insufficient_credits_total {}\n\
# HELP motor_rcs_ring_full_total Messages rejected with HTTP 503 worker backpressure.\n\
# TYPE motor_rcs_ring_full_total counter\n\
motor_rcs_ring_full_total {}\n\
# HELP motor_rcs_wal_errors_total WAL write or corruption errors.\n\
# TYPE motor_rcs_wal_errors_total counter\n\
motor_rcs_wal_errors_total {}\n\
# HELP motor_rcs_wal_replayed_total Pending WAL records replayed after restart.\n\
# TYPE motor_rcs_wal_replayed_total counter\n\
motor_rcs_wal_replayed_total {}\n\
# HELP motor_rcs_wal_records_written_total Total WAL records persisted across all shards.\n\
# TYPE motor_rcs_wal_records_written_total counter\n\
motor_rcs_wal_records_written_total {}\n\
# HELP motor_rcs_wal_blocks_written_total Total LZ4 WAL blocks flushed.\n\
# TYPE motor_rcs_wal_blocks_written_total counter\n\
motor_rcs_wal_blocks_written_total {}\n\
# HELP motor_rcs_wal_fsyncs_total Total fdatasync calls completed by WAL threads.\n\
# TYPE motor_rcs_wal_fsyncs_total counter\n\
motor_rcs_wal_fsyncs_total {}\n\
# HELP motor_rcs_wal_raw_bytes_total Uncompressed WAL bytes written.\n\
# TYPE motor_rcs_wal_raw_bytes_total counter\n\
motor_rcs_wal_raw_bytes_total {}\n\
# HELP motor_rcs_wal_compressed_bytes_total LZ4 compressed WAL bytes written.\n\
# TYPE motor_rcs_wal_compressed_bytes_total counter\n\
motor_rcs_wal_compressed_bytes_total {}\n\
# HELP motor_rcs_wal_segments_rotated_total WAL segment rotations performed.\n\
# TYPE motor_rcs_wal_segments_rotated_total counter\n\
motor_rcs_wal_segments_rotated_total {}\n\
# HELP motor_rcs_wal_segments_pruned_total Sealed WAL segments reclaimed.\n\
# TYPE motor_rcs_wal_segments_pruned_total counter\n\
motor_rcs_wal_segments_pruned_total {}\n\
# HELP motor_rcs_billing_basic_total Basic billable messages recorded.\n\
# TYPE motor_rcs_billing_basic_total counter\n\
motor_rcs_billing_basic_total {}\n\
# HELP motor_rcs_billing_single_total Single (rich/long) billable messages recorded.\n\
# TYPE motor_rcs_billing_single_total counter\n\
motor_rcs_billing_single_total {}\n\
# HELP motor_rcs_billing_sessions_total 24h conversational sessions opened.\n\
# TYPE motor_rcs_billing_sessions_total counter\n\
motor_rcs_billing_sessions_total {}\n\
# HELP motor_rcs_conversation_active Current active 24h conversational windows.\n\
# TYPE motor_rcs_conversation_active gauge\n\
motor_rcs_conversation_active {}\n\
# HELP motor_rcs_telemetry_flushed_total ClickHouse telemetry rows flushed.\n\
# TYPE motor_rcs_telemetry_flushed_total counter\n\
motor_rcs_telemetry_flushed_total {}\n\
# HELP motor_rcs_telemetry_dropped_total ClickHouse telemetry rows dropped on backpressure.\n\
# TYPE motor_rcs_telemetry_dropped_total counter\n\
motor_rcs_telemetry_dropped_total {}\n\
# HELP motor_rcs_telemetry_flush_errors_total ClickHouse batch flush failures.\n\
# TYPE motor_rcs_telemetry_flush_errors_total counter\n\
motor_rcs_telemetry_flush_errors_total {}\n\
# HELP motor_rcs_client_callbacks_enqueued_total Tenant callbacks enqueued.\n\
# TYPE motor_rcs_client_callbacks_enqueued_total counter\n\
motor_rcs_client_callbacks_enqueued_total {}\n\
# HELP motor_rcs_client_callbacks_delivered_total Tenant callbacks delivered.\n\
# TYPE motor_rcs_client_callbacks_delivered_total counter\n\
motor_rcs_client_callbacks_delivered_total {}\n\
# HELP motor_rcs_client_callbacks_failed_total Tenant callbacks permanently failed.\n\
# TYPE motor_rcs_client_callbacks_failed_total counter\n\
motor_rcs_client_callbacks_failed_total {}\n\
# HELP motor_rcs_client_callbacks_dropped_total Tenant callbacks dropped on queue cap.\n\
# TYPE motor_rcs_client_callbacks_dropped_total counter\n\
motor_rcs_client_callbacks_dropped_total {}\n\
# HELP motor_rcs_client_callbacks_cb_short_circuited_total Tenant callbacks short-circuited by open circuit breaker.\n\
# TYPE motor_rcs_client_callbacks_cb_short_circuited_total counter\n\
motor_rcs_client_callbacks_cb_short_circuited_total {}\n\
# HELP motor_rcs_client_callbacks_ssrf_blocked_total Outbound callbacks blocked by SSRF filter.\n\
# TYPE motor_rcs_client_callbacks_ssrf_blocked_total counter\n\
motor_rcs_client_callbacks_ssrf_blocked_total {}\n\
# HELP motor_rcs_client_callbacks_per_host_dropped_total Callbacks dropped due to per-host queue saturation.\n\
# TYPE motor_rcs_client_callbacks_per_host_dropped_total counter\n\
motor_rcs_client_callbacks_per_host_dropped_total {}\n\
# HELP motor_rcs_callback_queue_p99_ms p99 webhook ring wait latency in milliseconds.\n\
# TYPE motor_rcs_callback_queue_p99_ms gauge\n\
motor_rcs_callback_queue_p99_ms {:.3}\n\
# HELP motor_rcs_ingest_latency_p50_ms Ingest + WAL commit p50 latency in milliseconds.\n\
# TYPE motor_rcs_ingest_latency_p50_ms gauge\n\
motor_rcs_ingest_latency_p50_ms {:.3}\n\
# HELP motor_rcs_ingest_latency_p99_ms Ingest + WAL commit p99 latency in milliseconds.\n\
# TYPE motor_rcs_ingest_latency_p99_ms gauge\n\
motor_rcs_ingest_latency_p99_ms {:.3}\n\
# HELP motor_rcs_ingest_latency_p999_ms Ingest + WAL commit p99.9 latency in milliseconds.\n\
# TYPE motor_rcs_ingest_latency_p999_ms gauge\n\
motor_rcs_ingest_latency_p999_ms {:.3}\n\
# HELP motor_rcs_worker_inflight_min Minimum in-flight FSM messages across workers.\n\
# TYPE motor_rcs_worker_inflight_min gauge\n\
motor_rcs_worker_inflight_min {}\n\
# HELP motor_rcs_worker_inflight_max Maximum in-flight FSM messages across workers.\n\
# TYPE motor_rcs_worker_inflight_max gauge\n\
motor_rcs_worker_inflight_max {}\n\
# HELP motor_rcs_worker_inflight_total Total in-flight FSM messages across all workers.\n\
# TYPE motor_rcs_worker_inflight_total gauge\n\
motor_rcs_worker_inflight_total {}\n\
# HELP motor_rcs_ready Overall readiness state (1=ready, 0=not ready).\n\
# TYPE motor_rcs_ready gauge\n\
motor_rcs_ready {}\n\
# HELP motor_rcs_draining Graceful shutdown draining flag.\n\
# TYPE motor_rcs_draining gauge\n\
motor_rcs_draining {}\n\
# HELP motor_rcs_wal_replay_done WAL startup replay completion flag.\n\
# TYPE motor_rcs_wal_replay_done gauge\n\
motor_rcs_wal_replay_done {}\n\
# HELP motor_rcs_smpp_connected All required worker SMPP sessions bound flag.\n\
# TYPE motor_rcs_smpp_connected gauge\n\
motor_rcs_smpp_connected {}\n\
# HELP motor_rcs_oauth_ok OAuth2 RBM credential readiness flag.\n\
# TYPE motor_rcs_oauth_ok gauge\n\
motor_rcs_oauth_ok {}\n\
# HELP motor_rcs_rss_mb Process resident set size in MiB.\n\
# TYPE motor_rcs_rss_mb gauge\n\
motor_rcs_rss_mb {:.2}\n",
        m.accepted.load(Ordering::Relaxed),
        m.dispatched_rbm.load(Ordering::Relaxed),
        m.delivered_rcs.load(Ordering::Relaxed),
        m.read_rcs.load(Ordering::Relaxed),
        m.inbound_mo.load(Ordering::Relaxed),
        m.clicks.load(Ordering::Relaxed),
        m.fallback_sms.load(Ordering::Relaxed),
        m.sent_sms.load(Ordering::Relaxed),
        m.delivered_sms.load(Ordering::Relaxed),
        m.sms_failed.load(Ordering::Relaxed),
        m.sms_multipart_segments.load(Ordering::Relaxed),
        state.fallback_dispatcher.fallback_whatsapp.load(Ordering::Relaxed),
        state.fallback_dispatcher.fallback_email.load(Ordering::Relaxed),
        m.rbm_revokes_sent.load(Ordering::Relaxed),
        m.neg_cap_cache_hits.load(Ordering::Relaxed),
        m.late_rcs_discarded.load(Ordering::Relaxed),
        m.failed.load(Ordering::Relaxed),
        m.rbm_errors.load(Ordering::Relaxed),
        m.dlq_enqueued.load(Ordering::Relaxed),
        m.dlq_pending.load(Ordering::Relaxed),
        m.duplicate_idempotency.load(Ordering::Relaxed),
        m.duplicate_deliveries.load(Ordering::Relaxed),
        m.optout_blocked.load(Ordering::Relaxed),
        m.optout_auto.load(Ordering::Relaxed),
        m.hmac_invalid.load(Ordering::Relaxed),
        m.oidc_auth_ok.load(Ordering::Relaxed),
        m.oidc_auth_failed.load(Ordering::Relaxed),
        m.rate_limited.load(Ordering::Relaxed),
        m.tenant_inflight_limited.load(Ordering::Relaxed),
        m.insufficient_credits.load(Ordering::Relaxed),
        m.ring_full.load(Ordering::Relaxed),
        m.wal_errors.load(Ordering::Relaxed),
        m.wal_replayed.load(Ordering::Relaxed),
        wal_s.records_written,
        wal_s.blocks_written,
        wal_s.fsync_count,
        wal_s.raw_bytes_written,
        wal_s.compressed_bytes_written,
        wal_s.segments_rotated,
        wal_s.segments_pruned,
        state.billing.basic.load(Ordering::Relaxed),
        state.billing.single.load(Ordering::Relaxed),
        state.billing.sessions.load(Ordering::Relaxed),
        m.conversation_active.load(Ordering::Relaxed),
        state.telemetry.flushed.load(Ordering::Relaxed),
        state.telemetry.dropped.load(Ordering::Relaxed),
        state.telemetry.flush_errors.load(Ordering::Relaxed),
        state.callback_dispatcher.enqueued.load(Ordering::Relaxed),
        state.callback_dispatcher.delivered.load(Ordering::Relaxed),
        state.callback_dispatcher.failed.load(Ordering::Relaxed),
        state.callback_dispatcher.dropped.load(Ordering::Relaxed),
        state.callback_dispatcher.cb_short_circuited.load(Ordering::Relaxed),
        state.callback_dispatcher.ssrf_blocked.load(Ordering::Relaxed),
        state.callback_dispatcher.per_host_dropped.load(Ordering::Relaxed),
        cbq.p99_ms,
        lat.p50_ms,
        lat.p99_ms,
        lat.p999_ms,
        w_min,
        w_max,
        w_total,
        ready as u8,
        draining as u8,
        wal_done as u8,
        smpp_ok as u8,
        oauth_ok as u8,
        read_rss_mb(),
    );

    // Prometheus histogram for ingest + WAL commit latency
    out.push_str("# HELP motor_rcs_ingest_latency_ms Ingest + WAL commit latency distribution in milliseconds.\n");
    out.push_str("# TYPE motor_rcs_ingest_latency_ms histogram\n");
    for (le, count) in lat.buckets {
        let _ = writeln!(
            out,
            "motor_rcs_ingest_latency_ms_bucket{{le=\"{le}\"}} {count}"
        );
    }
    let _ = writeln!(
        out,
        "motor_rcs_ingest_latency_ms_bucket{{le=\"+Inf\"}} {}",
        lat.samples
    );
    let _ = writeln!(out, "motor_rcs_ingest_latency_ms_sum {:.3}", lat.sum_ms);
    let _ = writeln!(out, "motor_rcs_ingest_latency_ms_count {}", lat.samples);

    // Per-worker labeled in-flight gauge
    out.push_str("# HELP motor_rcs_worker_inflight Current in-flight FSM messages per worker shard.\n");
    out.push_str("# TYPE motor_rcs_worker_inflight gauge\n");
    for w in &state.workers {
        let _ = writeln!(
            out,
            "motor_rcs_worker_inflight{{worker=\"{}\"}} {}",
            w.id,
            w.inflight()
        );
    }
    out
}

#[inline]
fn is_high_priority_header(headers: &hyper::HeaderMap) -> bool {
    headers
        .get("x-priority")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|s| s.trim().eq_ignore_ascii_case("high"))
}

fn parse_webhook_target(v: &serde_json::Value) -> Option<WebhookTarget> {
    if let Some(url) = v.as_str() {
        let trimmed = url.trim();
        if !trimmed.is_empty() {
            return Some(WebhookTarget {
                url: trimmed.to_string(),
                headers: std::collections::HashMap::new(),
            });
        }
        return None;
    }
    serde_json::from_value::<WebhookTarget>(v.clone())
        .ok()
        .filter(|t| !t.url.trim().is_empty())
}

fn parse_fallback_channel_str(s: &str) -> FallbackChannel {
    match s.trim().to_ascii_lowercase().as_str() {
        "none" => FallbackChannel::None,
        "whatsapp" => FallbackChannel::Whatsapp,
        "email" => FallbackChannel::Email,
        _ => FallbackChannel::Sms,
    }
}

fn parse_rich_send(
    raw: &Bytes,
    msg_id: &str,
    default_account_id: &str,
    authed: bool,
    oltp: &OltpCache,
) -> Result<(String, Bytes, Box<SendMessageMeta>, bool), (StatusCode, String)> {
    let v: serde_json::Value = serde_json::from_slice(raw)
        .map_err(|e| (StatusCode::UNPROCESSABLE_ENTITY, format!("invalid_json: {e}")))?;

    let raw_msisdn = v
        .get("msisdn")
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| (StatusCode::UNPROCESSABLE_ENTITY, "missing_msisdn".to_string()))?;
    let msisdn = phone::normalize_msisdn_br(raw_msisdn).unwrap_or_else(|| raw_msisdn.to_string());

    let ext_id = v
        .get("ext_id")
        .and_then(serde_json::Value::as_str)
        .map(ToOwned::to_owned);
    let high_prio = v
        .get("priority")
        .and_then(serde_json::Value::as_str)
        .is_some_and(|s| s.trim().eq_ignore_ascii_case("high"));
    let agent_id = v
        .get("agent_id")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("agent-default")
        .to_string();
    let campaign_id = v
        .get("campaign_id")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("camp-default")
        .to_string();
    // Prevent cross-tenant account_id spoofing when request is authenticated.
    let account_id = if authed {
        default_account_id.to_string()
    } else {
        v.get("account_id")
            .and_then(serde_json::Value::as_str)
            .unwrap_or(default_account_id)
            .to_string()
    };

    // Enforce agent ownership when authenticated and the referenced agent exists in OLTP cache.
    let (agent_enabled_fallback, agent_gw_id, sms_sender_id) =
        if let Some(agent) = oltp.agents.get(&agent_id) {
            if authed && agent.account_id != account_id {
                return Err((
                    StatusCode::FORBIDDEN,
                    format!("agent_id {agent_id} does not belong to authenticated account"),
                ));
            }
            (
                agent.enabled_fallback,
                agent.gw_id.clone(),
                agent.sms_sender_id.clone(),
            )
        } else {
            (true, agent_id.clone(), None)
        };
    let webhook = v.get("webhook").and_then(parse_webhook_target);

    let has_fallback_fields = v.get("fallback_channel").is_some()
        || v.get("fallback_body").is_some()
        || v.get("fallback_text").is_some()
        || v.get("fallback_sms").is_some()
        || v.get("fallback_template_id").is_some()
        || v.get("enabled_fallback").is_some();

    let transliterate_sms = v
        .get("transliterate_sms")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(true);

    let fallback_policy = if has_fallback_fields {
        let enabled_fallback = v
            .get("enabled_fallback")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(true);
        let channel = v
            .get("fallback_channel")
            .and_then(serde_json::Value::as_str)
            .map(parse_fallback_channel_str)
            .unwrap_or(FallbackChannel::Sms);
        let fallback_body = v
            .get("fallback_text")
            .or_else(|| v.get("fallback_body"))
            .or_else(|| v.get("fallback_sms"))
            .and_then(serde_json::Value::as_str)
            .map(ToOwned::to_owned);
        let fallback_template_id = v
            .get("fallback_template_id")
            .and_then(serde_json::Value::as_str)
            .map(ToOwned::to_owned);
        Some(FallbackPolicy {
            enabled_fallback,
            channel,
            fallback_body,
            fallback_template_id,
        })
    } else {
        None
    };

    let has_canonical = v.get("type").is_some()
        || v.get("card").is_some()
        || v.get("carousel").is_some()
        || v.get("media").is_some()
        || v.get("suggestions").is_some();

    let (out_payload, billing_type, is_plain_text, text_len) = if has_canonical {
        let canonical: CanonicalMessage = serde_json::from_value(v).map_err(|e| {
            (
                StatusCode::UNPROCESSABLE_ENTITY,
                format!("invalid_canonical_message: {e}"),
            )
        })?;
        let translated = rbm_payload::translate_to_rbm(msg_id, &canonical)
            .map_err(|e| (StatusCode::UNPROCESSABLE_ENTITY, e.to_string()))?;
        let payload_bytes = serde_json::to_vec(&translated)
            .map(Bytes::from)
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("serialize_error: {e}")))?;

        let has_suggestions = canonical
            .suggestions
            .as_ref()
            .is_some_and(|s| !s.is_empty());
        let inferred_type = canonical.msg_type.as_deref().unwrap_or_else(|| {
            if canonical.carousel.is_some() {
                "carousel"
            } else if canonical.card.is_some() {
                "card"
            } else if canonical.media.is_some() {
                "media"
            } else {
                "text"
            }
        });
        let text_len = canonical
            .text
            .as_deref()
            .map(|t| t.chars().count())
            .unwrap_or(0);
        let is_plain_text = canonical.card.is_none()
            && canonical.carousel.is_none()
            && canonical.media.is_none()
            && !has_suggestions;
        let bt = billing::classify_message(false, inferred_type, text_len, has_suggestions);
        (payload_bytes, bt, is_plain_text, text_len)
    } else {
        let text = v
            .get("text")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("");
        let text_len = text.chars().count();
        let canonical = CanonicalMessage {
            text: Some(text.to_string()),
            ttl: v
                .get("ttl")
                .and_then(serde_json::Value::as_str)
                .map(ToOwned::to_owned),
            ..Default::default()
        };
        let translated = rbm_payload::translate_to_rbm(msg_id, &canonical)
            .map_err(|e| (StatusCode::UNPROCESSABLE_ENTITY, e.to_string()))?;
        let payload_bytes = serde_json::to_vec(&translated)
            .map(Bytes::from)
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("serialize_error: {e}")))?;
        let bt = billing::classify_message(false, "text", text_len, false);
        (payload_bytes, bt, true, text_len)
    };

    let meta = Box::new(SendMessageMeta {
        account_id,
        agent_id,
        agent_gw_id,
        campaign_id,
        ext_id,
        webhook,
        fallback_policy,
        billing_type,
        agent_enabled_fallback,
        sms_sender_id,
        is_plain_text,
        text_len,
        transliterate_sms,
    });

    Ok((msisdn, out_payload, meta, high_prio))
}

async fn run_ws_session(ws_stream: WebSocketStream<TokioIo<hyper::upgrade::Upgraded>>, state: Arc<EngineState>) {
    let mut ws = ws_stream;
    let mut rx = state.demo_bus.subscribe();
    let mut ticker = tokio::time::interval(Duration::from_secs(1));
    let mut prev_accepted = state.metrics.accepted.load(Ordering::Relaxed);

    loop {
        tokio::select! {
            _ = ticker.tick() => {
                let accepted = state.metrics.accepted.load(Ordering::Relaxed);
                let tps = accepted.saturating_sub(prev_accepted);
                prev_accepted = accepted;

                let fallback = state.metrics.fallback_sms.load(Ordering::Relaxed);
                let fallback_pct = if accepted > 0 {
                    (fallback as f64 / accepted as f64) * 100.0
                } else {
                    0.0
                };
                let dlq_size = state.metrics.dlq_pending.load(Ordering::Relaxed);
                let dlq_enqueued = state.metrics.dlq_enqueued.load(Ordering::Relaxed);
                let rss_mb = read_rss_mb();
                let (ready, draining, wal_done, smpp_ok, oauth_ok) = is_ready(&state);
                let wal_s = aggregate_wal_stats(&state.workers);
                let cb_open = state.callback_dispatcher.cb_short_circuited.load(Ordering::Relaxed);
                let ssrf_blocked = state.callback_dispatcher.ssrf_blocked.load(Ordering::Relaxed);

                let (p50, p95, p99, p999) = {
                    let h = state.latency_hist.lock().unwrap();
                    (
                        h.value_at_quantile(0.50) as f64 / 1000.0,
                        h.value_at_quantile(0.95) as f64 / 1000.0,
                        h.value_at_quantile(0.99) as f64 / 1000.0,
                        h.value_at_quantile(0.999) as f64 / 1000.0,
                    )
                };

                let payload = format!(
                    r#"{{"type":"metrics","tps":{tps},"fallback_pct":{fallback_pct:.2},"dlq_size":{dlq_size},"dlq_enqueued":{dlq_enqueued},"rss_mb":{rss_mb:.2},"p50_ms":{p50:.3},"p95_ms":{p95:.3},"p99_ms":{p99:.3},"p999_ms":{p999:.3},"accepted":{accepted},"delivered_rcs":{},"read_rcs":{},"fallback_sms":{fallback},"delivered_sms":{},"ready":{ready},"draining":{draining},"wal_replay_done":{wal_done},"smpp_connected":{smpp_ok},"oauth_ok":{oauth_ok},"cb_short_circuited":{cb_open},"ssrf_blocked":{ssrf_blocked},"wal_fsyncs":{},"wal_records_written":{}}}"#,
                    state.metrics.delivered_rcs.load(Ordering::Relaxed),
                    state.metrics.read_rcs.load(Ordering::Relaxed),
                    state.metrics.delivered_sms.load(Ordering::Relaxed),
                    wal_s.fsync_count,
                    wal_s.records_written,
                );
                if ws.send(WsMessage::Text(payload.into())).await.is_err() {
                    break;
                }
            }
            ev = rx.recv() => {
                match ev {
                    Ok(msg) => {
                        if ws.send(WsMessage::Text(msg.into())).await.is_err() {
                            break;
                        }
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(_) => break,
                }
            }
        }
    }
}

async fn handle_http(
    req: Request<Incoming>,
    state: Arc<EngineState>,
) -> Result<Response<Full<Bytes>>, Infallible> {
    if req.method() == Method::OPTIONS {
        return Ok(cors_response_with_origin(
            StatusCode::NO_CONTENT,
            "text/plain",
            Bytes::new(),
            state.cors_origin.as_deref(),
        ));
    }

    match (req.method(), req.uri().path()) {
        (&Method::GET, "/ws") => {
            if let Err(resp) = check_ws_auth(&req, &state) {
                return Ok(resp);
            }
            let ws_key = req
                .headers()
                .get("sec-websocket-key")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_string();
            if ws_key.is_empty() {
                return Ok(static_response(
                    StatusCode::BAD_REQUEST,
                    "text/plain",
                    b"missing sec-websocket-key",
                ));
            }
            let accept_val = derive_accept_key(ws_key.as_bytes());
            let st = Arc::clone(&state);
            tokio::spawn(async move {
                if let Ok(upgraded) = hyper::upgrade::on(req).await {
                    let ws = WebSocketStream::from_raw_socket(
                        TokioIo::new(upgraded),
                        Role::Server,
                        None,
                    )
                    .await;
                    run_ws_session(ws, st).await;
                }
            });

            Ok(Response::builder()
                .status(StatusCode::SWITCHING_PROTOCOLS)
                .header("upgrade", "websocket")
                .header("connection", "Upgrade")
                .header("sec-websocket-accept", accept_val)
                .body(Full::new(Bytes::new()))
                .unwrap())
        }
        (&Method::GET, "/health") | (&Method::GET, "/health/live") => {
            Ok(static_response(StatusCode::OK, "text/plain", HEALTH_BODY))
        }
        (&Method::GET, "/health/ready") => {
            let (ready, draining, wal_done, smpp_ok, oauth_ok) = is_ready(&state);
            let status = if ready {
                StatusCode::OK
            } else {
                StatusCode::SERVICE_UNAVAILABLE
            };
            let body = format!(
                r#"{{"ready":{ready},"draining":{draining},"wal_replay_done":{wal_done},"smpp_connected":{smpp_ok},"oauth_ok":{oauth_ok}}}"#
            );
            Ok(cors_response(status, "application/json", Bytes::from(body)))
        }
        (&Method::GET, "/metrics/prometheus") => Ok(cors_response(
            StatusCode::OK,
            "text/plain; version=0.0.4; charset=utf-8",
            Bytes::from(format_prometheus_metrics(&state)),
        )),
        (&Method::GET, "/metrics") => {
            let wants_prom = req
                .headers()
                .get("accept")
                .and_then(|v| v.to_str().ok())
                .is_some_and(|a| {
                    a.contains("text/plain") || a.contains("application/openmetrics-text")
                });
            if wants_prom {
                return Ok(cors_response(
                    StatusCode::OK,
                    "text/plain; version=0.0.4; charset=utf-8",
                    Bytes::from(format_prometheus_metrics(&state)),
                ));
            }
            let cbq = state.metrics.callback_queue.snapshot();
            let lat = snapshot_ingest_latency(&state.latency_hist);
            let wal_s = aggregate_wal_stats(&state.workers);
            let (w_min, w_max, w_total) = worker_inflight_stats(&state.workers);
            let (ready, draining, wal_done, smpp_ok, oauth_ok) = is_ready(&state);
            let body = format!(
                r#"{{"accepted":{},"dispatched_rbm":{},"delivered_rcs":{},"read_rcs":{},"inbound_mo":{},"conversation_sessions_opened":{},"conversation_multi_turn":{},"conversation_active":{},"ingest_latency_p50_ms":{:.3},"ingest_latency_p95_ms":{:.3},"ingest_latency_p99_ms":{:.3},"ingest_latency_p999_ms":{:.3},"callback_queue_samples":{},"callback_queue_avg_ms":{:.3},"callback_queue_p50_ms":{:.3},"callback_queue_p95_ms":{:.3},"callback_queue_p99_ms":{:.3},"callback_queue_p999_ms":{:.3},"callback_queue_max_ms":{:.3},"fallback_sms":{},"sent_sms":{},"delivered_sms":{},"sms_failed":{},"sms_multipart_segments":{},"rbm_revokes_sent":{},"neg_cap_cache_hits":{},"late_rcs_discarded":{},"hmac_invalid":{},"oidc_auth_ok":{},"oidc_auth_failed":{},"dlq_enqueued":{},"dlq_pending":{},"failed":{},"duplicate_deliveries":{},"rbm_errors":{},"ring_full":{},"wal_errors":{},"wal_replayed":{},"wal_records_written":{},"wal_blocks_written":{},"wal_fsyncs":{},"wal_raw_bytes":{},"wal_compressed_bytes":{},"wal_segments_rotated":{},"wal_segments_pruned":{},"duplicate_idempotency":{},"rate_limited":{},"tenant_inflight_limited":{},"insufficient_credits":{},"high_prio_processed":{},"clicks":{},"optout_blocked":{},"optout_auto":{},"billing_basic":{},"billing_single":{},"billing_sessions":{},"client_callbacks_enqueued":{},"client_callbacks_delivered":{},"client_callbacks_failed":{},"client_callbacks_dropped":{},"client_callbacks_cb_short_circuited":{},"client_callbacks_ssrf_blocked":{},"client_callbacks_per_host_dropped":{},"telemetry_flushed":{},"telemetry_dropped":{},"telemetry_flush_errors":{},"worker_inflight_min":{},"worker_inflight_max":{},"worker_inflight_total":{},"fallback_whatsapp":{},"fallback_email":{},"ready":{},"draining":{},"wal_replay_done":{},"smpp_connected":{},"oauth_ok":{},"rss_mb":{:.2}}}"#,
                state.metrics.accepted.load(Ordering::Relaxed),
                state.metrics.dispatched_rbm.load(Ordering::Relaxed),
                state.metrics.delivered_rcs.load(Ordering::Relaxed),
                state.metrics.read_rcs.load(Ordering::Relaxed),
                state.metrics.inbound_mo.load(Ordering::Relaxed),
                state.metrics.conversation_sessions_opened.load(Ordering::Relaxed),
                state.metrics.conversation_multi_turn.load(Ordering::Relaxed),
                state.metrics.conversation_active.load(Ordering::Relaxed),
                lat.p50_ms,
                lat.p95_ms,
                lat.p99_ms,
                lat.p999_ms,
                cbq.samples,
                cbq.avg_ms,
                cbq.p50_ms,
                cbq.p95_ms,
                cbq.p99_ms,
                cbq.p999_ms,
                cbq.max_ms,
                state.metrics.fallback_sms.load(Ordering::Relaxed),
                state.metrics.sent_sms.load(Ordering::Relaxed),
                state.metrics.delivered_sms.load(Ordering::Relaxed),
                state.metrics.sms_failed.load(Ordering::Relaxed),
                state.metrics.sms_multipart_segments.load(Ordering::Relaxed),
                state.metrics.rbm_revokes_sent.load(Ordering::Relaxed),
                state.metrics.neg_cap_cache_hits.load(Ordering::Relaxed),
                state.metrics.late_rcs_discarded.load(Ordering::Relaxed),
                state.metrics.hmac_invalid.load(Ordering::Relaxed),
                state.metrics.oidc_auth_ok.load(Ordering::Relaxed),
                state.metrics.oidc_auth_failed.load(Ordering::Relaxed),
                state.metrics.dlq_enqueued.load(Ordering::Relaxed),
                state.metrics.dlq_pending.load(Ordering::Relaxed),
                state.metrics.failed.load(Ordering::Relaxed),
                state.metrics.duplicate_deliveries.load(Ordering::Relaxed),
                state.metrics.rbm_errors.load(Ordering::Relaxed),
                state.metrics.ring_full.load(Ordering::Relaxed),
                state.metrics.wal_errors.load(Ordering::Relaxed),
                state.metrics.wal_replayed.load(Ordering::Relaxed),
                wal_s.records_written,
                wal_s.blocks_written,
                wal_s.fsync_count,
                wal_s.raw_bytes_written,
                wal_s.compressed_bytes_written,
                wal_s.segments_rotated,
                wal_s.segments_pruned,
                state.metrics.duplicate_idempotency.load(Ordering::Relaxed),
                state.metrics.rate_limited.load(Ordering::Relaxed),
                state.metrics.tenant_inflight_limited.load(Ordering::Relaxed),
                state.metrics.insufficient_credits.load(Ordering::Relaxed),
                state.metrics.high_prio_processed.load(Ordering::Relaxed),
                state.metrics.clicks.load(Ordering::Relaxed),
                state.metrics.optout_blocked.load(Ordering::Relaxed),
                state.metrics.optout_auto.load(Ordering::Relaxed),
                state.billing.basic.load(Ordering::Relaxed),
                state.billing.single.load(Ordering::Relaxed),
                state.billing.sessions.load(Ordering::Relaxed),
                state.callback_dispatcher.enqueued.load(Ordering::Relaxed),
                state.callback_dispatcher.delivered.load(Ordering::Relaxed),
                state.callback_dispatcher.failed.load(Ordering::Relaxed),
                state.callback_dispatcher.dropped.load(Ordering::Relaxed),
                state.callback_dispatcher.cb_short_circuited.load(Ordering::Relaxed),
                state.callback_dispatcher.ssrf_blocked.load(Ordering::Relaxed),
                state.callback_dispatcher.per_host_dropped.load(Ordering::Relaxed),
                state.telemetry.flushed.load(Ordering::Relaxed),
                state.telemetry.dropped.load(Ordering::Relaxed),
                state.telemetry.flush_errors.load(Ordering::Relaxed),
                w_min,
                w_max,
                w_total,
                state.fallback_dispatcher.fallback_whatsapp.load(Ordering::Relaxed),
                state.fallback_dispatcher.fallback_email.load(Ordering::Relaxed),
                ready,
                draining,
                wal_done,
                smpp_ok,
                oauth_ok,
                read_rss_mb(),
            );
            Ok(cors_response(
                StatusCode::OK,
                "application/json",
                Bytes::from(body),
            ))
        }
        (&Method::GET, "/v1/billing/summary") => {
            let authed_client = match check_auth(req.headers(), &state) {
                Ok(c) => c,
                Err(resp) => return Ok(resp),
            };
            let summary = match authed_client.as_deref() {
                Some(acct) => state.billing.snapshot_json_for(acct),
                None => state.billing.snapshot_json(),
            };
            Ok(cors_response(
                StatusCode::OK,
                "application/json",
                Bytes::from(summary),
            ))
        }
        (&Method::GET, "/v1/optouts") => {
            let authed_client = match check_auth(req.headers(), &state) {
                Ok(c) => c,
                Err(resp) => return Ok(resp),
            };
            let list = match authed_client.as_deref() {
                Some(acct) => state.optouts.list_for(acct),
                None => state.optouts.list(),
            };
            let json = serde_json::to_vec(&list).unwrap_or_else(|_| b"[]".to_vec());
            Ok(cors_response(
                StatusCode::OK,
                "application/json",
                Bytes::from(json),
            ))
        }
        (&Method::POST, "/v1/optouts") => {
            let authed_client = match check_auth(req.headers(), &state) {
                Ok(c) => c,
                Err(resp) => return Ok(resp),
            };
            let body_bytes =
                match collect_body_limited(req, MAX_SINGLE_MSG_BODY_BYTES).await {
                    Ok(b) => b,
                    Err(resp) => return Ok(resp),
                };
            let Ok(v) = serde_json::from_slice::<serde_json::Value>(&body_bytes) else {
                return Ok(static_response(
                    StatusCode::BAD_REQUEST,
                    "application/json",
                    br#"{"error":"invalid_json"}"#,
                ));
            };
            let Some(msisdn) = v
                .get("msisdn")
                .and_then(serde_json::Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            else {
                return Ok(static_response(
                    StatusCode::BAD_REQUEST,
                    "application/json",
                    BAD_REQUEST_BODY,
                ));
            };
            let reason = v
                .get("reason")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("manual");
            match authed_client.as_deref() {
                Some(acct) => state.optouts.opt_out_for(acct, msisdn, reason),
                None => state.optouts.opt_out(msisdn, reason),
            }
            Ok(static_response(
                StatusCode::OK,
                "application/json",
                WEBHOOK_OK_BODY,
            ))
        }
        (&Method::DELETE, "/v1/optouts") => {
            let authed_client = match check_auth(req.headers(), &state) {
                Ok(c) => c,
                Err(resp) => return Ok(resp),
            };
            let body_bytes =
                match collect_body_limited(req, MAX_SINGLE_MSG_BODY_BYTES).await {
                    Ok(b) => b,
                    Err(resp) => return Ok(resp),
                };
            let Ok(v) = serde_json::from_slice::<serde_json::Value>(&body_bytes) else {
                return Ok(static_response(
                    StatusCode::BAD_REQUEST,
                    "application/json",
                    br#"{"error":"invalid_json"}"#,
                ));
            };
            let Some(msisdn) = v
                .get("msisdn")
                .and_then(serde_json::Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            else {
                return Ok(static_response(
                    StatusCode::BAD_REQUEST,
                    "application/json",
                    BAD_REQUEST_BODY,
                ));
            };
            let removed = match authed_client.as_deref() {
                Some(acct) => state.optouts.opt_in_for(acct, msisdn),
                None => state.optouts.opt_in(msisdn),
            };
            Ok(cors_response(
                StatusCode::OK,
                "application/json",
                Bytes::from(format!(r#"{{"status":"OK","removed":{removed}}}"#)),
            ))
        }
        (&Method::GET, "/v1/agents") => {
            let authed_client = match check_auth(req.headers(), &state) {
                Ok(c) => c,
                Err(resp) => return Ok(resp),
            };
            let agents: Vec<serde_json::Value> = state
                .oltp
                .list_agents()
                .into_iter()
                .filter(|a| authed_client.as_deref().is_none_or(|cid| a.account_id == cid))
                .map(|a| {
                    serde_json::json!({
                        "id": a.id,
                        "account_id": a.account_id,
                        "gw_id": a.gw_id,
                        "name": a.name,
                        "provider": a.provider,
                        "enabled_fallback": a.enabled_fallback,
                        "sms_sender_id": a.sms_sender_id,
                        "billing_config": a.billing_config,
                        "active": a.active,
                    })
                })
                .collect();
            let json = serde_json::to_vec(&agents).unwrap_or_else(|_| b"[]".to_vec());
            Ok(cors_response(
                StatusCode::OK,
                "application/json",
                Bytes::from(json),
            ))
        }
        (&Method::GET, "/v1/brands") => {
            let authed_client = match check_auth(req.headers(), &state) {
                Ok(c) => c,
                Err(resp) => return Ok(resp),
            };
            let brands: Vec<serde_json::Value> = state
                .oltp
                .list_brands()
                .into_iter()
                .filter(|b| authed_client.as_deref().is_none_or(|cid| b.account_id == cid))
                .map(|b| {
                    serde_json::json!({
                        "id": b.id,
                        "account_id": b.account_id,
                        "name": b.name,
                        "display_name": b.display_name,
                    })
                })
                .collect();
            let json = serde_json::to_vec(&brands).unwrap_or_else(|_| b"[]".to_vec());
            Ok(cors_response(
                StatusCode::OK,
                "application/json",
                Bytes::from(json),
            ))
        }
        (&Method::GET, "/v1/analytics/history") => {
            if let Err(resp) = check_auth(req.headers(), &state) {
                return Ok(resp);
            }
            let json = match state.clickhouse_addr.clone() {
                Some(addr) => {
                    let user = state.clickhouse_user.clone();
                    let pass = state.clickhouse_password.clone();
                    tokio::task::spawn_blocking(move || query_clickhouse_history(&addr, &user, &pass))
                        .await
                        .unwrap_or_else(|_| r#"{"counts":[],"stats":[]}"#.to_string())
                }
                None => r#"{"counts":[],"stats":[]}"#.to_string(),
            };
            Ok(cors_response(
                StatusCode::OK,
                "application/json",
                Bytes::from(json),
            ))
        }
        (&Method::POST, "/v1/demo/send") => {
            if !state.enable_demo_endpoints {
                return Ok(static_response(
                    StatusCode::NOT_FOUND,
                    "application/json",
                    NOT_FOUND_BODY,
                ));
            }
            if state.draining.load(Ordering::Acquire) {
                return Ok(static_response(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "application/json",
                    DRAINING_BODY,
                ));
            }
            let body_bytes =
                match collect_body_limited(req, MAX_SINGLE_MSG_BODY_BYTES).await {
                    Ok(b) => b,
                    Err(resp) => return Ok(resp),
                };
            let Some(msisdn_bytes) = extract_msisdn(&body_bytes) else {
                return Ok(static_response(
                    StatusCode::BAD_REQUEST,
                    "application/json",
                    BAD_REQUEST_BODY,
                ));
            };
            let msisdn = String::from_utf8_lossy(msisdn_bytes).into_owned();
            let seq = next_msg_seq_batched(&state.next_msg_seq);
            let msg_id = format!("demo-{seq}");

            let worker_idx = worker_id_for_msisdn(msisdn_bytes, state.workers.len());
            if state.workers[worker_idx].inflight() >= state.max_inflight_per_worker {
                state.metrics.ring_full.fetch_add(1, Ordering::Relaxed);
                return Ok(static_response(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "application/json",
                    OVERLOADED_BODY,
                ));
            }
            let (tx, rx) = oneshot::channel();
            let cmd = WorkerCommand::SendMessage(Box::new(SendMessageCmd {
                msg_id: msg_id.clone(),
                msisdn: msisdn.clone(),
                payload: body_bytes,
                meta: None,
                idem_hash: None,
                tenant_permit: None,
                wal_ack: tx,
            }));

            if state.workers[worker_idx].try_enqueue(cmd).is_err() {
                return Ok(static_response(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "application/json",
                    OVERLOADED_BODY,
                ));
            }
            match rx.await {
                Ok(Ok(())) => Ok(cors_response(
                    StatusCode::ACCEPTED,
                    "application/json",
                    Bytes::from(format!(
                        r#"{{"status":"ACCEPTED","messageId":"{msg_id}","msisdn":"{msisdn}"}}"#
                    )),
                )),
                _ => Ok(static_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "application/json",
                    WAL_ERR_BODY,
                )),
            }
        }
        (&Method::POST, "/v1/demo/read") => {
            if !state.enable_demo_endpoints {
                return Ok(static_response(
                    StatusCode::NOT_FOUND,
                    "application/json",
                    NOT_FOUND_BODY,
                ));
            }
            let body_bytes =
                match collect_body_limited(req, MAX_SINGLE_MSG_BODY_BYTES).await {
                    Ok(b) => b,
                    Err(resp) => return Ok(resp),
                };
            let Some(msisdn_bytes) = extract_msisdn(&body_bytes) else {
                return Ok(static_response(
                    StatusCode::BAD_REQUEST,
                    "application/json",
                    BAD_REQUEST_BODY,
                ));
            };
            let msg_id = extract_json_str(&body_bytes, b"\"messageId\"")
                .unwrap_or("unknown")
                .to_string();
            let worker_idx = worker_id_for_msisdn(msisdn_bytes, state.workers.len());
            let _ = state.workers[worker_idx].try_enqueue_high(WorkerCommand::RbmWebhook {
                msg_id,
                event: RbmWebhookEvent::Read,
                enqueued_us: monotonic_now_us(),
            });
            Ok(static_response(
                StatusCode::OK,
                "application/json",
                WEBHOOK_OK_BODY,
            ))
        }
        (&Method::POST, "/v1/demo/cellular-b") => {
            if !state.enable_demo_endpoints {
                return Ok(static_response(
                    StatusCode::NOT_FOUND,
                    "application/json",
                    NOT_FOUND_BODY,
                ));
            }
            let body_bytes =
                match collect_body_limited(req, MAX_SINGLE_MSG_BODY_BYTES).await {
                    Ok(b) => b,
                    Err(resp) => return Ok(resp),
                };
            let body_str = String::from_utf8_lossy(&body_bytes);
            let online = body_str.contains("true");
            let cap = if online { "RcsActive" } else { "OfflineTimeout" };
            let rbm_addr = state.rbm_addr;
            let res = tokio::task::spawn_blocking(move || {
                set_rbm_number_capability(rbm_addr, "+5511999990002", cap)
            })
            .await;

            match res {
                Ok(Ok(resp_body)) => Ok(cors_response(
                    StatusCode::OK,
                    "application/json",
                    Bytes::from(resp_body),
                )),
                _ => Ok(static_response(
                    StatusCode::BAD_GATEWAY,
                    "application/json",
                    br#"{"error":"rbm_mock_unreachable"}"#,
                )),
            }
        }
        (&Method::POST, "/v1/webhooks/rbm") => {
            let sig_header_present = req.headers().contains_key("x-goog-signature");
            let sig_decoded = req
                .headers()
                .get("x-goog-signature")
                .and_then(|v| v.to_str().ok())
                .and_then(decode_hmac_signature_hex);

            // Fast-fail authentication headers BEFORE reading the HTTP body (anti-DoS).
            let mut oidc_verified = false;
            if let Some(ref verifier) = state.oidc_verifier {
                let auth_hdr = req.headers().get("authorization").and_then(|v| v.to_str().ok());
                match verifier.verify_bearer_header(auth_hdr) {
                    Ok(_) => {
                        oidc_verified = true;
                        state.metrics.oidc_auth_ok.fetch_add(1, Ordering::Relaxed);
                    }
                    Err(_) => {
                        state.metrics.oidc_auth_failed.fetch_add(1, Ordering::Relaxed);
                        return Ok(static_response(
                            StatusCode::UNAUTHORIZED,
                            "application/json",
                            OIDC_UNAUTHORIZED_BODY,
                        ));
                    }
                }
            }
            if (!oidc_verified || sig_header_present) && sig_decoded.is_none() {
                state.metrics.hmac_invalid.fetch_add(1, Ordering::Relaxed);
                return Ok(static_response(
                    StatusCode::UNAUTHORIZED,
                    "application/json",
                    UNAUTHORIZED_BODY,
                ));
            }

            let body_bytes =
                match collect_body_limited(req, MAX_WEBHOOK_BODY_BYTES)
                    .await
                {
                    Ok(b) => b,
                    Err(resp) => return Ok(resp),
                };

            if !oidc_verified || sig_header_present {
                let sig_bytes = sig_decoded.expect("validated before body read");
                if !verify_hmac_sha512_decoded(&state.hmac_template, &body_bytes, &sig_bytes) {
                    state.metrics.hmac_invalid.fetch_add(1, Ordering::Relaxed);
                    return Ok(static_response(
                        StatusCode::UNAUTHORIZED,
                        "application/json",
                        UNAUTHORIZED_BODY,
                    ));
                }
            }

            let is_pubsub = pubsub::is_pubsub_envelope(&body_bytes);
            if is_pubsub {
                // Deduplicate Pub/Sub push retries by envelope `message.messageId` if present.
                if let Some(ps_id) = extract_json_str(&body_bytes, b"\"messageId\"") {
                    if !ps_id.is_empty() && !state.webhook_dedup.check_and_insert(ps_id.as_bytes())
                    {
                        return Ok(static_response(
                            StatusCode::OK,
                            "application/json",
                            WEBHOOK_OK_BODY,
                        ));
                    }
                }
            }
            let direct_event = if !is_pubsub {
                extract_json_str(&body_bytes, b"\"eventType\"")
            } else {
                None
            };
            let use_fast_path = !is_pubsub
                && matches!(
                    direct_event,
                    Some("DELIVERED") | Some("READ") | Some("USER_MESSAGE")
                );

            if use_fast_path {
                let Some(msisdn) = extract_msisdn(&body_bytes) else {
                    return Ok(static_response(
                        StatusCode::BAD_REQUEST,
                        "application/json",
                        BAD_REQUEST_BODY,
                    ));
                };
                let msisdn_hash = xxhash_rust::xxh3::xxh3_64(msisdn);
                let worker_idx = worker_id_for_hash(msisdn_hash, state.workers.len());
                if direct_event == Some("USER_MESSAGE") {
                    let text = extract_json_str(&body_bytes, b"\"text\"").map(str::to_string);
                    let agent_id = extract_json_str(&body_bytes, b"\"agentId\"").map(str::to_string);
                    if let Some(ref t) = text {
                        if phone::is_optout_keyword(t) {
                            let msisdn_str = String::from_utf8_lossy(msisdn);
                            if !state.optouts.is_opted_out(&msisdn_str) {
                                state.optouts.opt_out(&msisdn_str, "keyword");
                                state.metrics.optout_auto.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                    }
                    let payload = if text.is_some() || agent_id.is_some() {
                        Some(Box::new(UserMessagePayload { text, agent_id }))
                    } else {
                        None
                    };
                    if state.workers[worker_idx]
                        .try_enqueue_high(WorkerCommand::UserMessage {
                            msisdn_hash,
                            enqueued_us: monotonic_now_us(),
                            payload,
                        })
                        .is_err()
                    {
                        state.metrics.ring_full.fetch_add(1, Ordering::Relaxed);
                        return Ok(static_response(
                            StatusCode::SERVICE_UNAVAILABLE,
                            "application/json",
                            OVERLOADED_BODY,
                        ));
                    }
                    return Ok(static_response(
                        StatusCode::OK,
                        "application/json",
                        WEBHOOK_OK_BODY,
                    ));
                }
                let msg_id = extract_json_str(&body_bytes, b"\"messageId\"")
                    .unwrap_or("unknown")
                    .to_string();
                let event = match direct_event {
                    Some("READ") => RbmWebhookEvent::Read,
                    _ => RbmWebhookEvent::Delivered,
                };

                if state.workers[worker_idx]
                    .try_enqueue_high(WorkerCommand::RbmWebhook {
                        msg_id,
                        event,
                        enqueued_us: monotonic_now_us(),
                    })
                    .is_err()
                {
                    state.metrics.ring_full.fetch_add(1, Ordering::Relaxed);
                    return Ok(static_response(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "application/json",
                        OVERLOADED_BODY,
                    ));
                }
                return Ok(static_response(
                    StatusCode::OK,
                    "application/json",
                    WEBHOOK_OK_BODY,
                ));
            }

            let parsed = match pubsub::parse_rbm_webhook(&body_bytes) {
                Ok(ev) => ev,
                Err(err) => {
                    let err_json = serde_json::json!({ "error": err.to_string() }).to_string();
                    return Ok(cors_response(
                        StatusCode::BAD_REQUEST,
                        "application/json",
                        Bytes::from(err_json),
                    ));
                }
            };

            let route_worker = |msisdn: &str| -> (u64, usize) {
                if msisdn.is_empty() {
                    (0, 0)
                } else {
                    let h = xxhash_rust::xxh3::xxh3_64(msisdn.as_bytes());
                    (h, worker_id_for_hash(h, state.workers.len()))
                }
            };

            let enqueue_res = match parsed {
                ParsedRbmEvent::Delivered { msg_id, msisdn } => {
                    let (_, worker_idx) = route_worker(&msisdn);
                    state.workers[worker_idx]
                        .try_enqueue_high(WorkerCommand::RbmWebhook {
                            msg_id,
                            event: RbmWebhookEvent::Delivered,
                            enqueued_us: monotonic_now_us(),
                        })
                        .map_err(|_| ())
                }
                ParsedRbmEvent::Read { msg_id, msisdn } => {
                    let (_, worker_idx) = route_worker(&msisdn);
                    state.workers[worker_idx]
                        .try_enqueue_high(WorkerCommand::RbmWebhook {
                            msg_id,
                            event: RbmWebhookEvent::Read,
                            enqueued_us: monotonic_now_us(),
                        })
                        .map_err(|_| ())
                }
                ParsedRbmEvent::TtlExpired { msg_id, msisdn } => {
                    let (_, worker_idx) = route_worker(&msisdn);
                    state.workers[worker_idx]
                        .try_enqueue_high(WorkerCommand::TtlExpired {
                            msg_id,
                            enqueued_us: monotonic_now_us(),
                        })
                        .map_err(|_| ())
                }
                ParsedRbmEvent::Click {
                    msg_id,
                    msisdn,
                    button_type,
                    label,
                } => {
                    let (msisdn_hash, worker_idx) = route_worker(&msisdn);
                    state.workers[worker_idx]
                        .try_enqueue_high(WorkerCommand::Click(Box::new(ClickCommand {
                            msg_id,
                            msisdn_hash,
                            button_type,
                            label,
                            enqueued_us: monotonic_now_us(),
                        })))
                        .map_err(|_| ())
                }
                ParsedRbmEvent::UserMessage {
                    msisdn,
                    agent_id,
                    text,
                    file_url,
                    file_mime: _,
                    location_query,
                } => {
                    if let Some(ref t) = text {
                        if phone::is_optout_keyword(t) && !state.optouts.is_opted_out(&msisdn) {
                            state.optouts.opt_out(&msisdn, "keyword");
                            state.metrics.optout_auto.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                    let (msisdn_hash, worker_idx) = route_worker(&msisdn);
                    let data_text = text.or(file_url).or(location_query);
                    let payload = if data_text.is_some() || agent_id.is_some() {
                        Some(Box::new(UserMessagePayload {
                            text: data_text,
                            agent_id,
                        }))
                    } else {
                        None
                    };
                    state.workers[worker_idx]
                        .try_enqueue_high(WorkerCommand::UserMessage {
                            msisdn_hash,
                            enqueued_us: monotonic_now_us(),
                            payload,
                        })
                        .map_err(|_| ())
                }
                ParsedRbmEvent::Unsubscribed { msisdn } => {
                    if !msisdn.is_empty() && !state.optouts.is_opted_out(&msisdn) {
                        state.optouts.opt_out(&msisdn, "webhook");
                        state.metrics.optout_auto.fetch_add(1, Ordering::Relaxed);
                    }
                    Ok(())
                }
                ParsedRbmEvent::Subscribed { msisdn } => {
                    if !msisdn.is_empty() {
                        state.optouts.opt_in(&msisdn);
                    }
                    Ok(())
                }
                ParsedRbmEvent::Typing { .. } | ParsedRbmEvent::Ignored => Ok(()),
            };

            if enqueue_res.is_err() {
                state.metrics.ring_full.fetch_add(1, Ordering::Relaxed);
                return Ok(static_response(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "application/json",
                    OVERLOADED_BODY,
                ));
            }

            Ok(static_response(
                StatusCode::OK,
                "application/json",
                WEBHOOK_OK_BODY,
            ))
        }
        (&Method::POST, "/v1/messages/batch") => {
            if state.draining.load(Ordering::Acquire) {
                return Ok(static_response(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "application/json",
                    DRAINING_BODY,
                ));
            }
            let authed_client = match check_auth(req.headers(), &state) {
                Ok(c) => c,
                Err(resp) => return Ok(resp),
            };
            let is_authed = authed_client.is_some();
            let default_account = authed_client.as_deref().unwrap_or("default");
            let x_priority_high = is_high_priority_header(req.headers());
            let batch_idem_hash = req
                .headers()
                .get("idempotency-key")
                .map(|v| RotatingIdempotencyFilter::hash_key(v.as_bytes()));
            let sample = (state.next_msg_seq.load(Ordering::Relaxed) & 63) == 0;
            let t0 = if sample { Some(Instant::now()) } else { None };
            let body_bytes =
                match collect_body_limited(req, MAX_BATCH_BODY_BYTES)
                    .await
                {
                    Ok(b) => b,
                    Err(resp) => return Ok(resp),
                };

            let check_optouts = !state.optouts.is_empty();
            let num_workers = state.workers.len();
            let mut per_worker: Vec<Vec<BatchMessage>> = (0..num_workers)
                .map(|_| Vec::new())
                .collect();
            let mut total_msgs = 0usize;

            for raw_line in body_bytes.split(|&b| b == b'\n') {
                if total_msgs >= MAX_BATCH_LINES {
                    return Ok(static_response(
                        StatusCode::PAYLOAD_TOO_LARGE,
                        "application/json",
                        PAYLOAD_TOO_LARGE_BODY,
                    ));
                }
                let mut start = 0usize;
                let mut end = raw_line.len();
                while start < end && matches!(raw_line[start], b' ' | b'\t' | b'\r') {
                    start += 1;
                }
                while end > start && matches!(raw_line[end - 1], b' ' | b'\t' | b'\r') {
                    end -= 1;
                }
                let line = &raw_line[start..end];
                if line.is_empty() {
                    continue;
                }
                let scan = rbm_payload::scan_fast_message(line);
                if scan.is_rich {
                    let msg_id = scan.id.map(str::to_string).unwrap_or_else(|| {
                        let seq = next_msg_seq_batched(&state.next_msg_seq);
                        format!("msg-{seq}")
                    });
                    let line_bytes = Bytes::copy_from_slice(line);
                    let Ok((msisdn, out_payload, meta, _high_prio)) =
                        parse_rich_send(&line_bytes, &msg_id, default_account, is_authed, &state.oltp)
                    else {
                        continue;
                    };
                    if check_optouts && state.optouts.is_opted_out_for(default_account, &msisdn) {
                        state.metrics.optout_blocked.fetch_add(1, Ordering::Relaxed);
                        continue;
                    }
                    let worker_idx = worker_id_for_msisdn(msisdn.as_bytes(), num_workers);
                    per_worker[worker_idx].push(BatchMessage {
                        msg_id,
                        msisdn,
                        payload: out_payload,
                        meta: Some(meta),
                        idem_hash: None,
                        tenant_permit: None,
                    });
                    total_msgs += 1;
                } else {
                    let Some(msisdn_bytes) = scan.msisdn else {
                        continue;
                    };
                    let msisdn = if phone::is_already_e164_normalized(msisdn_bytes) {
                        String::from_utf8_lossy(msisdn_bytes).into_owned()
                    } else {
                        let raw_s = String::from_utf8_lossy(msisdn_bytes);
                        phone::normalize_msisdn_br(&raw_s).unwrap_or_else(|| raw_s.into_owned())
                    };
                    if check_optouts && state.optouts.is_opted_out_for(default_account, &msisdn) {
                        state.metrics.optout_blocked.fetch_add(1, Ordering::Relaxed);
                        continue;
                    }
                    let msg_id = scan.id.map(str::to_string).unwrap_or_else(|| {
                        let seq = next_msg_seq_batched(&state.next_msg_seq);
                        format!("msg-{seq}")
                    });
                    let worker_idx = worker_id_for_msisdn(msisdn.as_bytes(), num_workers);
                    // Copy line bytes so individual FSM entries do not pin the multi-MB batch buffer.
                    per_worker[worker_idx].push(BatchMessage {
                        msg_id,
                        msisdn,
                        payload: Bytes::copy_from_slice(line),
                        meta: None,
                        idem_hash: None,
                        tenant_permit: None,
                    });
                    total_msgs += 1;
                }
            }

            if total_msgs == 0 {
                return Ok(static_response(
                    StatusCode::BAD_REQUEST,
                    "application/json",
                    BAD_REQUEST_BODY,
                ));
            }

            // Enforce per-tenant TPS rate limit across batch size before any state mutation.
            let edge_divisor = state.edge_threads.max(1) as f64;
            let tenant_tps = state
                .oltp
                .clients
                .get(default_account)
                .map(|c| c.rate_limit_tps.max(1) as f64)
                .unwrap_or(state.rate_limit_tps);
            let effective_tps = (tenant_tps.min(state.rate_limit_tps) / edge_divisor).max(1.0);
            let effective_burst = (tenant_tps.min(state.rate_limit_burst) / edge_divisor).max(1.0);
            let allowed = LOCAL_LIMITER.with(|cell| {
                let mut opt = cell.borrow_mut();
                let limiter = opt.get_or_insert_with(|| {
                    ThreadLocalRateLimiter::new(state.rate_limit_burst, state.rate_limit_tps)
                });
                limiter.allow_cost_with_rate(
                    default_account.as_bytes(),
                    total_msgs as f64,
                    effective_burst,
                    effective_tps,
                )
            });
            if !allowed {
                state
                    .metrics
                    .rate_limited
                    .fetch_add(total_msgs as u64, Ordering::Relaxed);
                return Ok(static_response(
                    StatusCode::TOO_MANY_REQUESTS,
                    "application/json",
                    RATE_LIMIT_BODY,
                ));
            }

            // Pre-validate backpressure across ALL target workers BEFORE debiting credits or enqueueing.
            for (worker_idx, items) in per_worker.iter().enumerate() {
                if !items.is_empty()
                    && !worker_can_accept_n(&state, worker_idx, items.len() as u64, x_priority_high)
                {
                    state
                        .metrics
                        .ring_full
                        .fetch_add(total_msgs as u64, Ordering::Relaxed);
                    return Ok(static_response(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "application/json",
                        OVERLOADED_BODY,
                    ));
                }
            }

            let Some(mut batch_tenant_permit) = TenantInflightPermit::try_acquire(
                &state.tenant_inflight,
                default_account,
                total_msgs as u64,
                state.max_inflight_per_tenant,
            ) else {
                state
                    .metrics
                    .tenant_inflight_limited
                    .fetch_add(total_msgs as u64, Ordering::Relaxed);
                return Ok(static_response(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "application/json",
                    TENANT_INFLIGHT_BODY,
                ));
            };

            let credit_guard =
                match try_debit_prepaid_guarded(&state, default_account, total_msgs as i64).await {
                    Ok(g) => g,
                    Err(resp) => return Ok(resp),
                };

            let idem_guard = if let Some(h) = batch_idem_hash {
                match state.idempotency.reserve_hash(h) {
                    Some(g) => Some(g),
                    None => {
                        state
                            .metrics
                            .duplicate_idempotency
                            .fetch_add(1, Ordering::Relaxed);
                        return Ok(static_response(
                            StatusCode::CONFLICT,
                            "application/json",
                            DUPLICATE_BODY,
                        ));
                    }
                }
            } else {
                None
            };

            let mut acks = Vec::with_capacity(num_workers);
            for (worker_idx, mut items) in per_worker.into_iter().enumerate() {
                if items.is_empty() {
                    continue;
                }
                let item_count = items.len() as u64;
                for item in &mut items {
                    item.tenant_permit = batch_tenant_permit.split_one();
                }
                let (tx, rx) = oneshot::channel();
                let cmd = WorkerCommand::SendBatch { items, wal_ack: tx };
                let enqueue_res = if x_priority_high {
                    state.workers[worker_idx].try_enqueue_high(cmd)
                } else {
                    state.workers[worker_idx].try_enqueue(cmd)
                };
                if enqueue_res.is_err() {
                    state.metrics.ring_full.fetch_add(item_count, Ordering::Relaxed);
                    // Dropping credit_guard & idem_guard automatically refunds/rolls back.
                    return Ok(static_response(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "application/json",
                        OVERLOADED_BODY,
                    ));
                }
                acks.push(rx);
            }

            let mut all_ok = true;
            for rx in acks {
                if !matches!(rx.await, Ok(Ok(()))) {
                    all_ok = false;
                }
            }

            if all_ok {
                if let Some(g) = credit_guard {
                    g.commit();
                }
                if let Some(g) = idem_guard {
                    g.commit();
                }
                if let Some(start) = t0 {
                    let us = start.elapsed().as_micros().clamp(1, 60_000_000) as u64;
                    if let Ok(mut h) = state.latency_hist.try_lock() {
                        let _ = h.record(us);
                    }
                }
                Ok(static_response(
                    StatusCode::ACCEPTED,
                    "application/json",
                    ACCEPTED_BODY,
                ))
            } else {
                Ok(static_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "application/json",
                    WAL_ERR_BODY,
                ))
            }
        }
        (&Method::POST, "/v1/messages") => {
            if state.draining.load(Ordering::Acquire) {
                return Ok(static_response(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "application/json",
                    DRAINING_BODY,
                ));
            }
            let seq = next_msg_seq_batched(&state.next_msg_seq);
            let t0 = if (seq & 63) == 0 {
                Some(Instant::now())
            } else {
                None
            };
            let resolved_client = match check_auth(req.headers(), &state) {
                Ok(c) => c,
                Err(resp) => return Ok(resp),
            };
            let is_authed = resolved_client.is_some();
            let x_priority_high = is_high_priority_header(req.headers());
            // Compute hash upfront without reserving yet so 429/400/422/503/402 never poison retries.
            let idem_hash = req
                .headers()
                .get("idempotency-key")
                .map(|v| RotatingIdempotencyFilter::hash_key(v.as_bytes()));

            let default_account = resolved_client.as_deref().unwrap_or("default");
            let client_id: &[u8] = default_account.as_bytes();
            let edge_divisor = state.edge_threads.max(1) as f64;
            let tenant_tps = state
                .oltp
                .clients
                .get(default_account)
                .map(|c| c.rate_limit_tps.max(1) as f64)
                .unwrap_or(state.rate_limit_tps);
            let effective_tps = (tenant_tps.min(state.rate_limit_tps) / edge_divisor).max(1.0);
            let effective_burst = (tenant_tps.min(state.rate_limit_burst) / edge_divisor).max(1.0);
            let allowed = LOCAL_LIMITER.with(|cell| {
                let mut opt = cell.borrow_mut();
                let limiter = opt.get_or_insert_with(|| {
                    ThreadLocalRateLimiter::new(state.rate_limit_burst, state.rate_limit_tps)
                });
                limiter.allow_with_rate(client_id, effective_burst, effective_tps)
            });
            if !allowed {
                state.metrics.rate_limited.fetch_add(1, Ordering::Relaxed);
                return Ok(static_response(
                    StatusCode::TOO_MANY_REQUESTS,
                    "application/json",
                    RATE_LIMIT_BODY,
                ));
            }

            let body_bytes =
                match collect_body_limited(req, MAX_SINGLE_MSG_BODY_BYTES)
                    .await
                {
                    Ok(b) => b,
                    Err(resp) => return Ok(resp),
                };

            let scan = rbm_payload::scan_fast_message(&body_bytes);
            let (msg_id, msisdn, out_payload, meta, body_high_prio) = if scan.is_rich {
                let msg_id = extract_json_str(&body_bytes, b"\"id\"")
                    .map(|s| s.to_string())
                    .unwrap_or_else(|| format!("msg-{seq}"));
                match parse_rich_send(&body_bytes, &msg_id, default_account, is_authed, &state.oltp) {
                    Ok((msisdn, out_payload, meta, high_prio)) => {
                        (msg_id, msisdn, out_payload, Some(meta), high_prio)
                    }
                    Err((status, err)) => {
                        let err_json = serde_json::json!({ "error": err }).to_string();
                        return Ok(cors_response(
                            status,
                            "application/json",
                            Bytes::from(err_json),
                        ));
                    }
                }
            } else {
                let msisdn_bytes = match scan.msisdn {
                    Some(m) => m,
                    None => {
                        return Ok(static_response(
                            StatusCode::BAD_REQUEST,
                            "application/json",
                            BAD_REQUEST_BODY,
                        ));
                    }
                };
                let msisdn = if phone::is_already_e164_normalized(msisdn_bytes) {
                    String::from_utf8_lossy(msisdn_bytes).into_owned()
                } else {
                    let raw_s = String::from_utf8_lossy(msisdn_bytes);
                    phone::normalize_msisdn_br(&raw_s).unwrap_or_else(|| raw_s.into_owned())
                };
                let msg_id = scan
                    .id
                    .map(str::to_string)
                    .unwrap_or_else(|| format!("msg-{seq}"));
                (msg_id, msisdn, body_bytes, None, false)
            };

            if !state.optouts.is_empty() && state.optouts.is_opted_out_for(default_account, &msisdn) {
                state.metrics.optout_blocked.fetch_add(1, Ordering::Relaxed);
                return Ok(static_response(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "application/json",
                    OPTOUT_BLOCKED_BODY,
                ));
            }

            let is_high = x_priority_high || body_high_prio;
            let worker_idx = worker_id_for_msisdn(msisdn.as_bytes(), state.workers.len());
            if !worker_can_accept(&state, worker_idx, is_high) {
                state.metrics.ring_full.fetch_add(1, Ordering::Relaxed);
                return Ok(static_response(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "application/json",
                    OVERLOADED_BODY,
                ));
            }
            let Some(tenant_permit) = TenantInflightPermit::try_acquire(
                &state.tenant_inflight,
                default_account,
                1,
                state.max_inflight_per_tenant,
            ) else {
                state
                    .metrics
                    .tenant_inflight_limited
                    .fetch_add(1, Ordering::Relaxed);
                return Ok(static_response(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "application/json",
                    TENANT_INFLIGHT_BODY,
                ));
            };

            let credit_guard =
                match try_debit_prepaid_guarded(&state, default_account, 1).await {
                    Ok(g) => g,
                    Err(resp) => return Ok(resp),
                };

            // Reserve idempotency key AFTER all pre-WAL validations/rate-limit/backpressure/credit checks.
            let idem_guard = if let Some(h) = idem_hash {
                match state.idempotency.reserve_hash(h) {
                    Some(g) => Some(g),
                    None => {
                        state
                            .metrics
                            .duplicate_idempotency
                            .fetch_add(1, Ordering::Relaxed);
                        return Ok(static_response(
                            StatusCode::CONFLICT,
                            "application/json",
                            DUPLICATE_BODY,
                        ));
                    }
                }
            } else {
                None
            };

            let (tx, rx) = oneshot::channel();
            let cmd = WorkerCommand::SendMessage(Box::new(SendMessageCmd {
                msg_id,
                msisdn,
                payload: out_payload,
                meta,
                idem_hash,
                tenant_permit: Some(tenant_permit),
                wal_ack: tx,
            }));

            let enqueue_res = if is_high {
                state.workers[worker_idx].try_enqueue_high(cmd)
            } else {
                state.workers[worker_idx].try_enqueue(cmd)
            };
            if enqueue_res.is_err() {
                state.metrics.ring_full.fetch_add(1, Ordering::Relaxed);
                return Ok(static_response(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "application/json",
                    OVERLOADED_BODY,
                ));
            }

            match rx.await {
                Ok(Ok(())) => {
                    if let Some(g) = credit_guard {
                        g.commit();
                    }
                    if let Some(g) = idem_guard {
                        g.commit();
                    }
                    if let Some(start) = t0 {
                        let us = start.elapsed().as_micros().clamp(1, 60_000_000) as u64;
                        if let Ok(mut h) = state.latency_hist.try_lock() {
                            let _ = h.record(us);
                        }
                    }
                    Ok(static_response(
                        StatusCode::ACCEPTED,
                        "application/json",
                        ACCEPTED_BODY,
                    ))
                }
                _ => Ok(static_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "application/json",
                    WAL_ERR_BODY,
                )),
            }
        }
        _ => Ok(static_response(
            StatusCode::NOT_FOUND,
            "application/json",
            NOT_FOUND_BODY,
        )),
    }
}

/// Runs the HTTP/2 + HTTP/1.1 + WebSocket server until `shutdown` resolves.
/// When `drain_duration` is non-zero, performs asymmetric graceful shutdown:
/// immediately marks `state.draining = true` (returning `503` on ingest and
/// `/health/ready`) while continuing to serve `POST /v1/webhooks/rbm` until
/// all in-flight worker messages finish or `drain_duration` elapses.
pub async fn serve_until_asymmetric<F>(
    listener: TcpListener,
    state: Arc<EngineState>,
    shutdown: F,
    drain_duration: Duration,
) -> anyhow::Result<()>
where
    F: std::future::Future<Output = ()>,
{
    tokio::pin!(shutdown);
    let conn_sem = Arc::new(Semaphore::new(state.max_connections.max(1)));
    let mut drain_deadline: Option<tokio::time::Instant> = None;
    let mut drain_poll = tokio::time::interval(Duration::from_millis(100));
    drain_poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        if let Some(deadline) = drain_deadline {
            tokio::select! {
                _ = tokio::time::sleep_until(deadline) => {
                    tracing::info!("shutdown drain deadline elapsed; closing HTTP edge server");
                    break;
                }
                _ = drain_poll.tick() => {
                    let (_, _, total) = worker_inflight_stats(&state.workers);
                    if total == 0 {
                        tracing::info!("all in-flight messages drained; closing HTTP edge server");
                        break;
                    }
                }
                accepted = listener.accept() => {
                    let (stream, _peer) = accepted?;
                    let Ok(permit) = Arc::clone(&conn_sem).try_acquire_owned() else {
                        drop(stream);
                        continue;
                    };
                    let _ = stream.set_nodelay(true);
                    let io = TokioIo::new(stream);
                    let st = Arc::clone(&state);
                    tokio::spawn(async move {
                        let _permit = permit;
                        let mut builder = auto::Builder::new(TokioExecutor::new());
                        builder
                            .http1()
                            .timer(TokioTimer::new())
                            .header_read_timeout(Duration::from_secs(5));
                        builder
                            .http2()
                            .timer(TokioTimer::new())
                            .max_concurrent_streams(256)
                            .initial_stream_window_size(64 * 1024)
                            .initial_connection_window_size(512 * 1024);
                        let svc = service_fn(move |req| handle_http(req, Arc::clone(&st)));
                        let _ = builder.serve_connection_with_upgrades(io, svc).await;
                    });
                }
            }
        } else {
            tokio::select! {
                _ = &mut shutdown => {
                    state.draining.store(true, Ordering::Release);
                    if drain_duration.is_zero() {
                        tracing::info!("HTTP edge server received shutdown signal; stopping accept loop");
                        break;
                    }
                    let (_, _, total) = worker_inflight_stats(&state.workers);
                    if total == 0 {
                        tracing::info!("HTTP edge server draining: 0 in-flight, exiting immediately");
                        break;
                    }
                    tracing::info!(
                        drain_secs = drain_duration.as_secs(),
                        inflight = total,
                        "asymmetric graceful shutdown started: ingest 503, webhooks open"
                    );
                    drain_deadline = Some(tokio::time::Instant::now() + drain_duration);
                }
                accepted = listener.accept() => {
                    let (stream, _peer) = accepted?;
                    let Ok(permit) = Arc::clone(&conn_sem).try_acquire_owned() else {
                        drop(stream);
                        continue;
                    };
                    let _ = stream.set_nodelay(true);
                    let io = TokioIo::new(stream);
                    let st = Arc::clone(&state);

                    tokio::spawn(async move {
                        let _permit = permit;
                        let mut builder = auto::Builder::new(TokioExecutor::new());
                        builder
                            .http1()
                            .timer(TokioTimer::new())
                            .header_read_timeout(Duration::from_secs(5));
                        builder
                            .http2()
                            .timer(TokioTimer::new())
                            .max_concurrent_streams(256)
                            .initial_stream_window_size(64 * 1024)
                            .initial_connection_window_size(512 * 1024);

                        let svc = service_fn(move |req| handle_http(req, Arc::clone(&st)));
                        if let Err(err) = builder
                            .serve_connection_with_upgrades(io, svc)
                            .await
                        {
                            tracing::debug!(error = %err, "engine HTTP connection closed");
                        }
                    });
                }
            }
        }
    }
    Ok(())
}

/// Runs the HTTP/2 + HTTP/1.1 + WebSocket server until `shutdown` resolves.
pub async fn serve_until<F>(
    listener: TcpListener,
    state: Arc<EngineState>,
    shutdown: F,
) -> anyhow::Result<()>
where
    F: std::future::Future<Output = ()>,
{
    serve_until_asymmetric(listener, state, shutdown, Duration::ZERO).await
}

/// Runs the HTTP/2 + HTTP/1.1 + WebSocket server on an already-bound [`TcpListener`].
pub async fn serve(listener: TcpListener, state: Arc<EngineState>) -> anyhow::Result<()> {
    serve_until(listener, state, std::future::pending::<()>()).await
}

/// Binds a TCP listener to `addr`.
pub async fn bind_listener(addr: SocketAddr) -> anyhow::Result<(TcpListener, SocketAddr)> {
    let listener = TcpListener::bind(addr).await?;
    let local = listener.local_addr()?;
    Ok((listener, local))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::worker::{spawn_workers, WorkerConfig};
    use hyper::client::conn::http2 as client_http2;
    use std::time::{SystemTime, UNIX_EPOCH};
    use wal::WalConfig;

    #[tokio::test]
    async fn end_to_end_ingest_wal_and_rbm_dispatch() {
        let (rbm_listener, rbm_addr) = bind_listener("127.0.0.1:0".parse().unwrap()).await.unwrap();
        let rbm_hits = Arc::new(AtomicU64::new(0));
        let rbm_hits_srv = Arc::clone(&rbm_hits);

        tokio::spawn(async move {
            loop {
                let (stream, _) = rbm_listener.accept().await.unwrap();
                let _ = stream.set_nodelay(true);
                let hits = Arc::clone(&rbm_hits_srv);
                tokio::spawn(async move {
                    let svc = service_fn(move |req: Request<Incoming>| {
                        let hits = Arc::clone(&hits);
                        async move {
                            let _ = req.into_body().collect().await;
                            hits.fetch_add(1, Ordering::Relaxed);
                            Ok::<_, Infallible>(Response::new(Full::new(Bytes::from_static(b"ok"))))
                        }
                    });
                    let _ = auto::Builder::new(TokioExecutor::new())
                        .serve_connection(TokioIo::new(stream), svc)
                        .await;
                });
            }
        });

        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let wal_dir = std::env::temp_dir().join(format!("motor_rcs_engine_test_{nanos}"));

        let metrics = Arc::new(EngineMetrics::default());
        let workers = spawn_workers(
            2,
            &WorkerConfig {
                ring_capacity: 1024,
                wal_dir: wal_dir.clone(),
                wal_config: WalConfig {
                    sync_on_flush: false,
                    flush_interval: Duration::from_millis(2),
                    ..Default::default()
                },
                rbm_addr,
                rbm_endpoint: None,
                rbm_pool_size: 2,
                oauth: None,
                smpp_addr: None,
                rcs_timeout: Duration::from_secs(30),
                telemetry: None,
                demo_bus: None,
                optouts: None,
                callback_dispatcher: None,
                fallback_dispatcher: None,
                billing: None,
                wal_replay: false,
                capability_cache: None,
                idempotency: None,
                server_ready: None,
                wal_replay_remaining: None,
                smpp_connected_mask: None,
                tenant_inflight: None,
            },
            Arc::clone(&metrics),
        )
        .unwrap();

        let (eng_listener, eng_addr) = bind_listener("127.0.0.1:0".parse().unwrap()).await.unwrap();
        let state = Arc::new(EngineState::new(
            workers,
            Arc::clone(&metrics),
            "motor-rcs-rbm-secret".to_string(),
        ));
        tokio::spawn(async move {
            let _ = serve(eng_listener, state).await;
        });

        let stream = tokio::net::TcpStream::connect(eng_addr).await.unwrap();
        stream.set_nodelay(true).unwrap();
        let (mut sender, conn) = client_http2::handshake(TokioExecutor::new(), TokioIo::new(stream))
            .await
            .unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });

        let req = Request::builder()
            .method(Method::POST)
            .uri("/v1/messages")
            .header("content-type", "application/json")
            .body(Full::new(Bytes::from_static(
                br#"{"msisdn":"+5511999990001","text":"hello rcs"}"#,
            )))
            .unwrap();

        let resp = sender.send_request(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::ACCEPTED);
        assert_eq!(metrics.accepted.load(Ordering::Relaxed), 1);

        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(rbm_hits.load(Ordering::Relaxed), 1);

        let idem = uuid::Uuid::now_v7().to_string();
        let req1 = Request::builder()
            .method(Method::POST)
            .uri("/v1/messages")
            .header("content-type", "application/json")
            .header("idempotency-key", &idem)
            .body(Full::new(Bytes::from_static(
                br#"{"msisdn":"+5511999990001","text":"idem"}"#,
            )))
            .unwrap();
        assert_eq!(sender.send_request(req1).await.unwrap().status(), StatusCode::ACCEPTED);

        let req2 = Request::builder()
            .method(Method::POST)
            .uri("/v1/messages")
            .header("content-type", "application/json")
            .header("idempotency-key", &idem)
            .body(Full::new(Bytes::from_static(
                br#"{"msisdn":"+5511999990001","text":"idem"}"#,
            )))
            .unwrap();
        assert_eq!(sender.send_request(req2).await.unwrap().status(), StatusCode::CONFLICT);
        assert_eq!(metrics.duplicate_idempotency.load(Ordering::Relaxed), 1);

        let bad_wh = Request::builder()
            .method(Method::POST)
            .uri("/v1/webhooks/rbm")
            .header("x-goog-signature", "deadbeef")
            .body(Full::new(Bytes::from_static(
                br#"{"messageId":"m1","msisdn":"+5511999990001","eventType":"DELIVERED"}"#,
            )))
            .unwrap();
        assert_eq!(
            sender.send_request(bad_wh).await.unwrap().status(),
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(metrics.hmac_invalid.load(Ordering::Relaxed), 1);

        // Oversized payload (>64 KiB) rejected with 413 Payload Too Large
        let big_body = Bytes::from(vec![b'x'; MAX_SINGLE_MSG_BODY_BYTES + 1024]);
        let big_req = Request::builder()
            .method(Method::POST)
            .uri("/v1/messages")
            .header("content-type", "application/json")
            .body(Full::new(big_body))
            .unwrap();
        assert_eq!(
            sender.send_request(big_req).await.unwrap().status(),
            StatusCode::PAYLOAD_TOO_LARGE
        );

        let _ = std::fs::remove_dir_all(&wal_dir);
    }
}
