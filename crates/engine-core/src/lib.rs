//! `engine-core`: High-throughput Shared-Nothing RCS/SMS messaging engine.

pub mod idempotency;
pub mod rate_limit;
pub mod rbm_pool;
pub mod ring;
pub mod routing;
pub mod worker;

use std::cell::RefCell;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::server::conn::http2;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::{TokioExecutor, TokioIo};
use tokio::net::TcpListener;
use tokio::sync::oneshot;

use crate::idempotency::RotatingIdempotencyFilter;
use crate::rate_limit::ThreadLocalRateLimiter;
use crate::routing::{extract_msisdn, worker_id_for_msisdn};
use crate::worker::{EngineMetrics, QueuedMessage, WorkerHandle};

static ACCEPTED_BODY: &[u8] = br#"{"status":"ACCEPTED"}"#;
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

/// Shared state for the HTTP/2 ingestion edge server.
pub struct EngineState {
    pub workers: Vec<WorkerHandle>,
    pub metrics: Arc<EngineMetrics>,
    pub idempotency: Arc<RotatingIdempotencyFilter>,
    pub rate_limit_burst: f64,
    pub rate_limit_tps: f64,
}

impl EngineState {
    /// Creates an [`EngineState`] with default idempotency filter and high default rate limit.
    pub fn new(workers: Vec<WorkerHandle>, metrics: Arc<EngineMetrics>) -> Self {
        Self {
            workers,
            metrics,
            idempotency: Arc::new(RotatingIdempotencyFilter::new(
                500_000,
                0.001,
                Duration::from_secs(300),
            )),
            rate_limit_burst: 500_000.0,
            rate_limit_tps: 500_000.0,
        }
    }
}

fn static_response(status: StatusCode, content_type: &'static str, body: &'static [u8]) -> Response<Full<Bytes>> {
    Response::builder()
        .status(status)
        .header("content-type", content_type)
        .body(Full::new(Bytes::from_static(body)))
        .unwrap()
}

async fn handle_http(
    req: Request<Incoming>,
    state: Arc<EngineState>,
) -> Result<Response<Full<Bytes>>, Infallible> {
    match (req.method(), req.uri().path()) {
        (&Method::GET, "/health") => Ok(static_response(StatusCode::OK, "text/plain", HEALTH_BODY)),
        (&Method::GET, "/metrics") => {
            let body = format!(
                r#"{{"accepted":{},"dispatched_rbm":{},"rbm_errors":{},"ring_full":{},"wal_errors":{},"duplicate_idempotency":{},"rate_limited":{}}}"#,
                state.metrics.accepted.load(Ordering::Relaxed),
                state.metrics.dispatched_rbm.load(Ordering::Relaxed),
                state.metrics.rbm_errors.load(Ordering::Relaxed),
                state.metrics.ring_full.load(Ordering::Relaxed),
                state.metrics.wal_errors.load(Ordering::Relaxed),
                state.metrics.duplicate_idempotency.load(Ordering::Relaxed),
                state.metrics.rate_limited.load(Ordering::Relaxed),
            );
            Ok(Response::builder()
                .status(StatusCode::OK)
                .header("content-type", "application/json")
                .body(Full::new(Bytes::from(body)))
                .unwrap())
        }
        (&Method::POST, "/v1/messages") => {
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

            let client_id = req
                .headers()
                .get("x-client-id")
                .map(|v| v.as_bytes())
                .unwrap_or(b"default");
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

            let msisdn = match extract_msisdn(&body_bytes) {
                Some(m) => m,
                None => {
                    return Ok(static_response(
                        StatusCode::BAD_REQUEST,
                        "application/json",
                        BAD_REQUEST_BODY,
                    ));
                }
            };

            let worker_idx = worker_id_for_msisdn(msisdn, state.workers.len());
            let (tx, rx) = oneshot::channel();
            let msg = QueuedMessage {
                payload: body_bytes,
                wal_ack: tx,
            };

            if state.workers[worker_idx].try_enqueue(msg).is_err() {
                state.metrics.ring_full.fetch_add(1, Ordering::Relaxed);
                return Ok(static_response(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "application/json",
                    OVERLOADED_BODY,
                ));
            }

            match rx.await {
                Ok(Ok(())) => Ok(static_response(
                    StatusCode::ACCEPTED,
                    "application/json",
                    ACCEPTED_BODY,
                )),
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

/// Runs the HTTP/2 ingestion server on an already-bound [`TcpListener`].
pub async fn serve(listener: TcpListener, state: Arc<EngineState>) -> anyhow::Result<()> {
    loop {
        let (stream, _peer) = listener.accept().await?;
        let _ = stream.set_nodelay(true);
        let io = TokioIo::new(stream);
        let state = Arc::clone(&state);

        tokio::spawn(async move {
            let mut builder = http2::Builder::new(TokioExecutor::new());
            builder
                .max_concurrent_streams(4096)
                .initial_stream_window_size(1024 * 1024)
                .initial_connection_window_size(8 * 1024 * 1024);

            let svc = service_fn(move |req| handle_http(req, Arc::clone(&state)));
            if let Err(err) = builder.serve_connection(io, svc).await {
                tracing::debug!(error = %err, "engine HTTP/2 connection closed");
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
    use std::time::{Duration, SystemTime, UNIX_EPOCH};
    use wal::WalConfig;

    #[tokio::test]
    async fn end_to_end_ingest_wal_and_rbm_dispatch() {
        let (rbm_listener, rbm_addr) = bind_listener("127.0.0.1:0".parse().unwrap()).await.unwrap();
        let rbm_hits = Arc::new(std::sync::atomic::AtomicU64::new(0));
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
                    let _ = http2::Builder::new(TokioExecutor::new())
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
            },
            Arc::clone(&metrics),
        )
        .unwrap();

        let (eng_listener, eng_addr) = bind_listener("127.0.0.1:0".parse().unwrap()).await.unwrap();
        let state = Arc::new(EngineState::new(workers, Arc::clone(&metrics)));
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

        // Duplicate Idempotency-Key must be rejected with 409 Conflict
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

        let _ = std::fs::remove_dir_all(&wal_dir);
    }
}
