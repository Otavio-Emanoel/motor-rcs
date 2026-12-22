//! `engine-core`: High-throughput Shared-Nothing RCS/SMS messaging engine.

pub mod demo;
pub mod dlq;
pub mod fsm;
pub mod idempotency;
pub mod oltp;
pub mod rate_limit;
pub mod rbm_pool;
pub mod ring;
pub mod routing;
pub mod telemetry;
pub mod worker;

use std::cell::RefCell;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use futures_util::SinkExt;
use hdrhistogram::Histogram;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto;
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio_tungstenite::tungstenite::handshake::derive_accept_key;
use tokio_tungstenite::tungstenite::protocol::Role;
use tokio_tungstenite::tungstenite::Message as WsMessage;
use tokio_tungstenite::WebSocketStream;

use crate::demo::{query_clickhouse_history, read_rss_mb, set_rbm_number_capability, DemoEventBus};
use crate::fsm::{make_hmac_template, verify_hmac_sha512_with_template};
use crate::idempotency::RotatingIdempotencyFilter;
use crate::oltp::OltpCache;
use crate::rate_limit::ThreadLocalRateLimiter;
use crate::routing::{extract_msisdn, worker_id_for_msisdn};
use crate::worker::{BatchMessage, EngineMetrics, RbmWebhookEvent, WorkerCommand, WorkerHandle};

static ACCEPTED_BODY: &[u8] = br#"{"status":"ACCEPTED"}"#;
static WEBHOOK_OK_BODY: &[u8] = br#"{"status":"OK"}"#;
static UNAUTHORIZED_BODY: &[u8] = br#"{"error":"invalid_hmac_signature"}"#;
static BAD_REQUEST_BODY: &[u8] = br#"{"error":"missing_msisdn"}"#;
static DUPLICATE_BODY: &[u8] = br#"{"error":"duplicate_idempotency_key"}"#;
static RATE_LIMIT_BODY: &[u8] = br#"{"error":"rate_limit_exceeded"}"#;
static OVERLOADED_BODY: &[u8] = br#"{"error":"ring_buffer_full"}"#;
static WAL_ERR_BODY: &[u8] = br#"{"error":"wal_persistence_error"}"#;
static NOT_FOUND_BODY: &[u8] = br#"{"error":"not_found"}"#;
static HEALTH_BODY: &[u8] = b"ok";

thread_local! {
    static LOCAL_LIMITER: RefCell<Option<ThreadLocalRateLimiter>> = const { RefCell::new(None) };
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
    pub hmac_secret: Vec<u8>,
    pub hmac_template: hmac::Hmac<sha2::Sha512>,
    pub next_msg_seq: AtomicU64,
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
            hmac_template: make_hmac_template(hmac_secret.as_bytes()),
            hmac_secret: hmac_secret.into_bytes(),
            next_msg_seq: AtomicU64::new(1),
        }
    }
}

fn cors_response(
    status: StatusCode,
    content_type: &'static str,
    body: Bytes,
) -> Response<Full<Bytes>> {
    Response::builder()
        .status(status)
        .header("content-type", content_type)
        .header("access-control-allow-origin", "*")
        .header("access-control-allow-methods", "GET, POST, OPTIONS")
        .header("access-control-allow-headers", "*")
        .body(Full::new(body))
        .unwrap()
}

fn static_response(
    status: StatusCode,
    content_type: &'static str,
    body: &'static [u8],
) -> Response<Full<Bytes>> {
    cors_response(status, content_type, Bytes::from_static(body))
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
                let dlq_size = state.metrics.dlq_enqueued.load(Ordering::Relaxed);
                let rss_mb = read_rss_mb();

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
                    r#"{{"type":"metrics","tps":{tps},"fallback_pct":{fallback_pct:.2},"dlq_size":{dlq_size},"rss_mb":{rss_mb:.2},"p50_ms":{p50:.3},"p95_ms":{p95:.3},"p99_ms":{p99:.3},"p999_ms":{p999:.3},"accepted":{accepted},"delivered_rcs":{},"read_rcs":{},"fallback_sms":{fallback},"delivered_sms":{}}}"#,
                    state.metrics.delivered_rcs.load(Ordering::Relaxed),
                    state.metrics.read_rcs.load(Ordering::Relaxed),
                    state.metrics.delivered_sms.load(Ordering::Relaxed),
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
        return Ok(cors_response(StatusCode::NO_CONTENT, "text/plain", Bytes::new()));
    }

    match (req.method(), req.uri().path()) {
        (&Method::GET, "/ws") => {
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
        (&Method::GET, "/health") => Ok(static_response(StatusCode::OK, "text/plain", HEALTH_BODY)),
        (&Method::GET, "/metrics") => {
            let cbq = state.metrics.callback_queue.snapshot();
            let body = format!(
                r#"{{"accepted":{},"dispatched_rbm":{},"delivered_rcs":{},"read_rcs":{},"inbound_mo":{},"conversation_sessions_opened":{},"conversation_multi_turn":{},"conversation_active":{},"callback_queue_samples":{},"callback_queue_avg_ms":{:.3},"callback_queue_p50_ms":{:.3},"callback_queue_p95_ms":{:.3},"callback_queue_p99_ms":{:.3},"callback_queue_p999_ms":{:.3},"callback_queue_max_ms":{:.3},"fallback_sms":{},"sent_sms":{},"delivered_sms":{},"late_rcs_discarded":{},"hmac_invalid":{},"dlq_enqueued":{},"failed":{},"duplicate_deliveries":{},"rbm_errors":{},"ring_full":{},"wal_errors":{},"duplicate_idempotency":{},"rate_limited":{},"rss_mb":{:.2}}}"#,
                state.metrics.accepted.load(Ordering::Relaxed),
                state.metrics.dispatched_rbm.load(Ordering::Relaxed),
                state.metrics.delivered_rcs.load(Ordering::Relaxed),
                state.metrics.read_rcs.load(Ordering::Relaxed),
                state.metrics.inbound_mo.load(Ordering::Relaxed),
                state.metrics.conversation_sessions_opened.load(Ordering::Relaxed),
                state.metrics.conversation_multi_turn.load(Ordering::Relaxed),
                state.metrics.conversation_active.load(Ordering::Relaxed),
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
                state.metrics.late_rcs_discarded.load(Ordering::Relaxed),
                state.metrics.hmac_invalid.load(Ordering::Relaxed),
                state.metrics.dlq_enqueued.load(Ordering::Relaxed),
                state.metrics.failed.load(Ordering::Relaxed),
                state.metrics.duplicate_deliveries.load(Ordering::Relaxed),
                state.metrics.rbm_errors.load(Ordering::Relaxed),
                state.metrics.ring_full.load(Ordering::Relaxed),
                state.metrics.wal_errors.load(Ordering::Relaxed),
                state.metrics.duplicate_idempotency.load(Ordering::Relaxed),
                state.metrics.rate_limited.load(Ordering::Relaxed),
                read_rss_mb(),
            );
            Ok(cors_response(
                StatusCode::OK,
                "application/json",
                Bytes::from(body),
            ))
        }
        (&Method::GET, "/v1/analytics/history") => {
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
            let body_bytes = match req.into_body().collect().await {
                Ok(c) => c.to_bytes(),
                Err(_) => {
                    return Ok(static_response(
                        StatusCode::BAD_REQUEST,
                        "application/json",
                        BAD_REQUEST_BODY,
                    ));
                }
            };
            let Some(msisdn_bytes) = extract_msisdn(&body_bytes) else {
                return Ok(static_response(
                    StatusCode::BAD_REQUEST,
                    "application/json",
                    BAD_REQUEST_BODY,
                ));
            };
            let msisdn = String::from_utf8_lossy(msisdn_bytes).into_owned();
            let seq = state.next_msg_seq.fetch_add(1, Ordering::Relaxed);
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
            let cmd = WorkerCommand::SendMessage {
                msg_id: msg_id.clone(),
                msisdn: msisdn.clone(),
                payload: body_bytes,
                wal_ack: tx,
            };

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
            let body_bytes = match req.into_body().collect().await {
                Ok(c) => c.to_bytes(),
                Err(_) => Bytes::new(),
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
            let _ = state.workers[worker_idx].try_enqueue(WorkerCommand::RbmWebhook {
                msg_id,
                event: RbmWebhookEvent::Read,
                enqueued_at: Instant::now(),
            });
            Ok(static_response(
                StatusCode::OK,
                "application/json",
                WEBHOOK_OK_BODY,
            ))
        }
        (&Method::POST, "/v1/demo/cellular-b") => {
            let body_bytes = match req.into_body().collect().await {
                Ok(c) => c.to_bytes(),
                Err(_) => Bytes::new(),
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
            let sig = req
                .headers()
                .get("x-goog-signature")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_string();

            let body_bytes = match req.into_body().collect().await {
                Ok(c) => c.to_bytes(),
                Err(_) => {
                    return Ok(static_response(
                        StatusCode::BAD_REQUEST,
                        "application/json",
                        BAD_REQUEST_BODY,
                    ));
                }
            };

            if !verify_hmac_sha512_with_template(&state.hmac_template, &body_bytes, &sig) {
                state.metrics.hmac_invalid.fetch_add(1, Ordering::Relaxed);
                return Ok(static_response(
                    StatusCode::UNAUTHORIZED,
                    "application/json",
                    UNAUTHORIZED_BODY,
                ));
            }

            let Some(msisdn) = extract_msisdn(&body_bytes) else {
                return Ok(static_response(
                    StatusCode::BAD_REQUEST,
                    "application/json",
                    BAD_REQUEST_BODY,
                ));
            };
            let msisdn_hash = xxhash_rust::xxh3::xxh3_64(msisdn);
            let worker_idx = (msisdn_hash as usize) % state.workers.len();
            let event_str = extract_json_str(&body_bytes, b"\"eventType\"");
            if event_str == Some("USER_MESSAGE") {
                let _ = state.workers[worker_idx].try_enqueue(WorkerCommand::UserMessage {
                    msisdn_hash,
                    enqueued_at: Instant::now(),
                });
                return Ok(static_response(
                    StatusCode::OK,
                    "application/json",
                    WEBHOOK_OK_BODY,
                ));
            }
            let msg_id = extract_json_str(&body_bytes, b"\"messageId\"")
                .unwrap_or("unknown")
                .to_string();
            let event = match event_str {
                Some("READ") => RbmWebhookEvent::Read,
                _ => RbmWebhookEvent::Delivered,
            };

            let _ = state.workers[worker_idx].try_enqueue(WorkerCommand::RbmWebhook {
                msg_id,
                event,
                enqueued_at: Instant::now(),
            });
            Ok(static_response(
                StatusCode::OK,
                "application/json",
                WEBHOOK_OK_BODY,
            ))
        }
        (&Method::POST, "/v1/messages/batch") => {
            let sample = (state.next_msg_seq.load(Ordering::Relaxed) & 63) == 0;
            let t0 = if sample { Some(Instant::now()) } else { None };
            let body_bytes = match req.into_body().collect().await {
                Ok(collected) => collected.to_bytes(),
                Err(_) => {
                    return Ok(static_response(
                        StatusCode::BAD_REQUEST,
                        "application/json",
                        BAD_REQUEST_BODY,
                    ));
                }
            };

            let num_workers = state.workers.len();
            let mut per_worker: Vec<Vec<BatchMessage>> = (0..num_workers)
                .map(|_| Vec::new())
                .collect();
            let mut total_msgs = 0usize;

            for raw_line in body_bytes.split(|&b| b == b'\n') {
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
                let Some(msisdn_bytes) = extract_msisdn(line) else {
                    continue;
                };
                let msisdn = String::from_utf8_lossy(msisdn_bytes).into_owned();
                let msg_id = extract_json_str(line, b"\"id\"")
                    .map(|s| s.to_string())
                    .unwrap_or_else(|| {
                        let seq = state.next_msg_seq.fetch_add(1, Ordering::Relaxed);
                        format!("msg-{seq}")
                    });
                let worker_idx = worker_id_for_msisdn(msisdn_bytes, num_workers);
                per_worker[worker_idx].push(BatchMessage {
                    msg_id,
                    msisdn,
                    payload: body_bytes.slice_ref(line),
                });
                total_msgs += 1;
            }

            if total_msgs == 0 {
                return Ok(static_response(
                    StatusCode::BAD_REQUEST,
                    "application/json",
                    BAD_REQUEST_BODY,
                ));
            }

            let mut acks = Vec::with_capacity(num_workers);
            for (worker_idx, items) in per_worker.into_iter().enumerate() {
                if items.is_empty() {
                    continue;
                }
                if state.workers[worker_idx].inflight() >= state.max_inflight_per_worker {
                    state.metrics.ring_full.fetch_add(items.len() as u64, Ordering::Relaxed);
                    return Ok(static_response(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "application/json",
                        OVERLOADED_BODY,
                    ));
                }
                let (tx, rx) = oneshot::channel();
                if state.workers[worker_idx]
                    .try_enqueue(WorkerCommand::SendBatch { items, wal_ack: tx })
                    .is_err()
                {
                    state.metrics.ring_full.fetch_add(1, Ordering::Relaxed);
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
            let seq = state.next_msg_seq.fetch_add(1, Ordering::Relaxed);
            let t0 = if (seq & 63) == 0 {
                Some(Instant::now())
            } else {
                None
            };
            if let Some(idem_key) = req.headers().get("idempotency-key") {
                if !state.idempotency.check_and_insert(idem_key.as_bytes()) {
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

            let resolved_client = req
                .headers()
                .get("x-api-key")
                .and_then(|v| v.to_str().ok())
                .and_then(|k| state.oltp.resolve_client_by_api_key(k));
            let client_id_owned;
            let client_id: &[u8] = if let Some(cid) = resolved_client {
                client_id_owned = cid;
                client_id_owned.as_bytes()
            } else {
                req.headers()
                    .get("x-client-id")
                    .map(|v| v.as_bytes())
                    .unwrap_or(b"default")
            };
            let allowed = LOCAL_LIMITER.with(|cell| {
                let mut opt = cell.borrow_mut();
                let limiter = opt.get_or_insert_with(|| {
                    ThreadLocalRateLimiter::new(state.rate_limit_burst, state.rate_limit_tps)
                });
                limiter.allow(client_id)
            });
            if !allowed {
                state.metrics.rate_limited.fetch_add(1, Ordering::Relaxed);
                return Ok(static_response(
                    StatusCode::TOO_MANY_REQUESTS,
                    "application/json",
                    RATE_LIMIT_BODY,
                ));
            }

            let body_bytes = match req.into_body().collect().await {
                Ok(collected) => collected.to_bytes(),
                Err(_) => {
                    return Ok(static_response(
                        StatusCode::BAD_REQUEST,
                        "application/json",
                        BAD_REQUEST_BODY,
                    ));
                }
            };

            let msisdn_bytes = match extract_msisdn(&body_bytes) {
                Some(m) => m,
                None => {
                    return Ok(static_response(
                        StatusCode::BAD_REQUEST,
                        "application/json",
                        BAD_REQUEST_BODY,
                    ));
                }
            };
            let msisdn = String::from_utf8_lossy(msisdn_bytes).into_owned();
            let msg_id = extract_json_str(&body_bytes, b"\"id\"")
                .map(|s| s.to_string())
                .unwrap_or_else(|| format!("msg-{seq}"));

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
            let cmd = WorkerCommand::SendMessage {
                msg_id,
                msisdn,
                payload: body_bytes,
                wal_ack: tx,
            };

            if state.workers[worker_idx].try_enqueue(cmd).is_err() {
                state.metrics.ring_full.fetch_add(1, Ordering::Relaxed);
                return Ok(static_response(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "application/json",
                    OVERLOADED_BODY,
                ));
            }

            match rx.await {
                Ok(Ok(())) => {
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

/// Runs the HTTP/2 + HTTP/1.1 + WebSocket server on an already-bound [`TcpListener`].
pub async fn serve(listener: TcpListener, state: Arc<EngineState>) -> anyhow::Result<()> {
    loop {
        let (stream, _peer) = listener.accept().await?;
        let _ = stream.set_nodelay(true);
        let io = TokioIo::new(stream);
        let state = Arc::clone(&state);

        tokio::spawn(async move {
            let mut builder = auto::Builder::new(TokioExecutor::new());
            builder
                .http2()
                .max_concurrent_streams(4096)
                .initial_stream_window_size(1024 * 1024)
                .initial_connection_window_size(8 * 1024 * 1024);

            let svc = service_fn(move |req| handle_http(req, Arc::clone(&state)));
            if let Err(err) = builder
                .serve_connection_with_upgrades(io, svc)
                .await
            {
                tracing::debug!(error = %err, "engine HTTP connection closed");
            }
        });
    }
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
                rbm_pool_size: 2,
                smpp_addr: None,
                rcs_timeout: Duration::from_secs(30),
                telemetry: None,
                demo_bus: None,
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

        let _ = std::fs::remove_dir_all(&wal_dir);
    }
}
