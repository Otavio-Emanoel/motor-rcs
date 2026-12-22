//! High-throughput HTTP/2 RBM Mock Server with RAM number capability table,
//! HMAC-SHA512 signed webhooks (`DELIVERED` / `READ`), and Chaos Engineering.

use std::collections::HashMap;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use bytes::Bytes;
use hmac::{Hmac, Mac};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::client::conn::http2::{self as client_http2, SendRequest};
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto;
use sha2::Sha512;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Mutex;

type HmacSha512 = Hmac<Sha512>;

static ACCEPTED_JSON: &[u8] = br#"{"status":"ACCEPTED","channel":"RCS"}"#;
static HEALTH_OK: &[u8] = b"ok";
static NOT_FOUND: &[u8] = br#"{"error":"not_found"}"#;
static NO_RCS_JSON: &[u8] = br#"{"error":"rcs_not_supported"}"#;
static ERR_429_JSON: &[u8] = br#"{"error":"rate_limited"}"#;
static ERR_503_JSON: &[u8] = br#"{"error":"service_unavailable"}"#;

/// Capability state of a destination MSISDN in the in-memory directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NumberCapability {
    RcsActive,
    NoRcs,
    OfflineTimeout,
}

/// Runtime chaos and webhook configuration for `rbm-mock`.
#[derive(Debug, Clone)]
pub struct ChaosConfig {
    pub artificial_latency_ms: u64,
    pub error_429_rate: f64,
    pub error_503_rate: f64,
    pub drop_ack_rate: f64,
    pub late_ack_rate: f64,
    pub late_ack_delay_ms: u64,
    pub webhook_target: Option<String>,
    pub hmac_secret: String,
    pub send_read_receipt: bool,
    pub read_rate: f64,
    pub reply_rate: f64,
    pub multi_reply_rate: f64,
}

impl Default for ChaosConfig {
    fn default() -> Self {
        Self {
            artificial_latency_ms: 0,
            error_429_rate: 0.0,
            error_503_rate: 0.0,
            drop_ack_rate: 0.0,
            late_ack_rate: 0.0,
            late_ack_delay_ms: 500,
            webhook_target: None,
            hmac_secret: "motor-rcs-rbm-secret".to_string(),
            send_read_receipt: false,
            read_rate: 0.0,
            reply_rate: 0.0,
            multi_reply_rate: 0.0,
        }
    }
}

/// Shared state and atomic counters for the RBM mock server.
pub struct MockState {
    pub accepted_requests: AtomicU64,
    pub injected_errors: AtomicU64,
    pub webhooks_sent: AtomicU64,
    pub numbers: RwLock<HashMap<String, NumberCapability>>,
    has_custom_numbers: AtomicBool,
    pub chaos: RwLock<Arc<ChaosConfig>>,
    hmac_template: RwLock<(String, HmacSha512)>,
    resolved_webhook: RwLock<Option<(String, SocketAddr)>>,
    webhook_pool: Vec<Mutex<Option<SendRequest<Full<Bytes>>>>>,
    rng_counter: AtomicU64,
}

impl MockState {
    pub fn new(chaos: ChaosConfig) -> Self {
        let mut pool = Vec::with_capacity(8);
        for _ in 0..8 {
            pool.push(Mutex::new(None));
        }
        let tmpl = HmacSha512::new_from_slice(chaos.hmac_secret.as_bytes())
            .expect("HMAC accepts any key size");
        let secret_copy = chaos.hmac_secret.clone();
        Self {
            accepted_requests: AtomicU64::new(0),
            injected_errors: AtomicU64::new(0),
            webhooks_sent: AtomicU64::new(0),
            numbers: RwLock::new(HashMap::new()),
            has_custom_numbers: AtomicBool::new(false),
            chaos: RwLock::new(Arc::new(chaos)),
            hmac_template: RwLock::new((secret_copy, tmpl)),
            resolved_webhook: RwLock::new(None),
            webhook_pool: pool,
            rng_counter: AtomicU64::new(1),
        }
    }

    fn sign_with_cache(&self, secret: &str, payload: &[u8]) -> String {
        let mut mac = {
            let guard = self.hmac_template.read().unwrap();
            if guard.0 == secret {
                guard.1.clone()
            } else {
                drop(guard);
                let fresh = HmacSha512::new_from_slice(secret.as_bytes())
                    .expect("HMAC accepts any key size");
                *self.hmac_template.write().unwrap() = (secret.to_string(), fresh.clone());
                fresh
            }
        };
        mac.update(payload);
        let result = mac.finalize().into_bytes();
        hex_encode_64(&result)
    }

    pub fn set_number(&self, msisdn: impl Into<String>, cap: NumberCapability) {
        self.numbers.write().unwrap().insert(msisdn.into(), cap);
        self.has_custom_numbers.store(true, Ordering::Release);
    }

    async fn resolve_webhook_target(&self, target_str: &str) -> Option<SocketAddr> {
        if let Some((cached_str, addr)) = self.resolved_webhook.read().unwrap().as_ref() {
            if cached_str == target_str {
                return Some(*addr);
            }
        }
        let addr = tokio::net::lookup_host(target_str).await.ok()?.next()?;
        *self.resolved_webhook.write().unwrap() = Some((target_str.to_string(), addr));
        Some(addr)
    }

    fn next_unit_f64(&self) -> f64 {
        let mut x = self.rng_counter.fetch_add(1, Ordering::Relaxed);
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        let v = x.wrapping_mul(0x2545_F491_4F6C_DD1D);
        (v >> 11) as f64 / ((1u64 << 53) as f64)
    }
}

#[inline]
fn hex_encode_64(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = Vec::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize]);
        out.push(HEX[(b & 0x0f) as usize]);
    }
    // SAFETY: `HEX` contains strictly ASCII hex digits.
    unsafe { String::from_utf8_unchecked(out) }
}

/// Computes lowercase hex-encoded HMAC-SHA512 signature for `payload`.
pub fn sign_hmac_sha512(secret: &[u8], payload: &[u8]) -> String {
    let mut mac = HmacSha512::new_from_slice(secret).expect("HMAC accepts any key size");
    mac.update(payload);
    let result = mac.finalize().into_bytes();
    hex_encode_64(&result)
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

async fn dispatch_webhook(
    state: Arc<MockState>,
    target_str: &str,
    secret: &str,
    msg_id: &str,
    msisdn: &str,
    event_type: &'static str,
) {
    let Some(target) = state.resolve_webhook_target(target_str).await else {
        return;
    };
    let body_bytes = Bytes::from(format!(
        r#"{{"messageId":"{msg_id}","msisdn":"{msisdn}","eventType":"{event_type}"}}"#
    ));
    let sig = state.sign_with_cache(secret, &body_bytes);

    let slot_idx = (state.rng_counter.fetch_add(1, Ordering::Relaxed) as usize) % state.webhook_pool.len();
    let mut sender = {
        let mut slot = state.webhook_pool[slot_idx].lock().await;
        let need_conn = match slot.as_ref() {
            Some(s) => s.is_closed(),
            None => true,
        };
        if need_conn {
            if let Ok(s) = connect_h2(target).await {
                *slot = Some(s);
            }
        }
        match slot.as_ref() {
            Some(s) => s.clone(),
            None => return,
        }
    };

    if sender.ready().await.is_err() {
        if let Ok(fresh) = connect_h2(target).await {
            let mut slot = state.webhook_pool[slot_idx].lock().await;
            *slot = Some(fresh.clone());
            sender = fresh;
            if sender.ready().await.is_err() {
                return;
            }
        } else {
            return;
        }
    }

    let req = Request::builder()
        .method(Method::POST)
        .uri("/v1/webhooks/rbm")
        .header("content-type", "application/json")
        .header("x-goog-signature", sig)
        .body(Full::new(body_bytes))
        .unwrap();

    if let Ok(resp) = sender.send_request(req).await {
        let mut b = resp.into_body();
        while let Some(Ok(_)) = b.frame().await {}
        state.webhooks_sent.fetch_add(1, Ordering::Relaxed);
    }
}

async fn connect_h2(target: SocketAddr) -> anyhow::Result<SendRequest<Full<Bytes>>> {
    let stream = TcpStream::connect(target).await?;
    stream.set_nodelay(true)?;
    let (sender, conn) = client_http2::Builder::new(TokioExecutor::new())
        .initial_stream_window_size(1024 * 1024)
        .initial_connection_window_size(8 * 1024 * 1024)
        .handshake(TokioIo::new(stream))
        .await?;
    tokio::spawn(async move {
        let _ = conn.await;
    });
    Ok(sender)
}

async fn handle_request(
    req: Request<Incoming>,
    state: Arc<MockState>,
) -> Result<Response<Full<Bytes>>, Infallible> {
    match (req.method(), req.uri().path()) {
        (&Method::GET, "/health") => Ok(Response::builder()
            .status(StatusCode::OK)
            .header("content-type", "text/plain")
            .body(Full::new(Bytes::from_static(HEALTH_OK)))
            .unwrap()),
        (&Method::GET, "/metrics") => {
            let body = format!(
                r#"{{"accepted_requests":{},"injected_errors":{},"webhooks_sent":{}}}"#,
                state.accepted_requests.load(Ordering::Relaxed),
                state.injected_errors.load(Ordering::Relaxed),
                state.webhooks_sent.load(Ordering::Relaxed),
            );
            Ok(Response::builder()
                .status(StatusCode::OK)
                .header("content-type", "application/json")
                .body(Full::new(Bytes::from(body)))
                .unwrap())
        }
        (&Method::POST, "/admin/numbers") => {
            let body_bytes = match req.into_body().collect().await {
                Ok(c) => c.to_bytes(),
                Err(_) => Bytes::new(),
            };
            let msisdn = extract_json_str(&body_bytes, b"\"msisdn\"")
                .unwrap_or("")
                .to_string();
            let cap_str = extract_json_str(&body_bytes, b"\"capability\"").unwrap_or("RcsActive");
            let cap = match cap_str {
                "OfflineTimeout" => NumberCapability::OfflineTimeout,
                "NoRcs" => NumberCapability::NoRcs,
                _ => NumberCapability::RcsActive,
            };
            if msisdn.is_empty() {
                return Ok(Response::builder()
                    .status(StatusCode::BAD_REQUEST)
                    .header("content-type", "application/json")
                    .body(Full::new(Bytes::from_static(br#"{"error":"missing_msisdn"}"#)))
                    .unwrap());
            }
            state.set_number(msisdn.clone(), cap);
            let resp_body = format!(r#"{{"msisdn":"{msisdn}","capability":"{cap_str}"}}"#);
            Ok(Response::builder()
                .status(StatusCode::OK)
                .header("content-type", "application/json")
                .body(Full::new(Bytes::from(resp_body)))
                .unwrap())
        }
        (&Method::POST, _) => {
            let header_msg_id = req
                .headers()
                .get("x-message-id")
                .and_then(|v| v.to_str().ok())
                .map(|s| s.to_string());

            let body_bytes = match req.into_body().collect().await {
                Ok(c) => c.to_bytes(),
                Err(_) => Bytes::new(),
            };

            let chaos = Arc::clone(&*state.chaos.read().unwrap());
            if chaos.artificial_latency_ms > 0 {
                tokio::time::sleep(Duration::from_millis(chaos.artificial_latency_ms)).await;
            }

            let roll = state.next_unit_f64();
            if roll < chaos.error_429_rate {
                state.injected_errors.fetch_add(1, Ordering::Relaxed);
                return Ok(Response::builder()
                    .status(StatusCode::TOO_MANY_REQUESTS)
                    .header("content-type", "application/json")
                    .body(Full::new(Bytes::from_static(ERR_429_JSON)))
                    .unwrap());
            }
            if roll < chaos.error_429_rate + chaos.error_503_rate {
                state.injected_errors.fetch_add(1, Ordering::Relaxed);
                return Ok(Response::builder()
                    .status(StatusCode::SERVICE_UNAVAILABLE)
                    .header("content-type", "application/json")
                    .body(Full::new(Bytes::from_static(ERR_503_JSON)))
                    .unwrap());
            }

            let msisdn = extract_json_str(&body_bytes, b"\"msisdn\"")
                .unwrap_or("unknown")
                .to_string();
            let msg_id = header_msg_id
                .or_else(|| extract_json_str(&body_bytes, b"\"id\"").map(|s| s.to_string()))
                .unwrap_or_else(|| "msg-0".to_string());

            let cap = if state.has_custom_numbers.load(Ordering::Acquire) {
                state
                    .numbers
                    .read()
                    .unwrap()
                    .get(&msisdn)
                    .copied()
                    .unwrap_or(NumberCapability::RcsActive)
            } else {
                NumberCapability::RcsActive
            };

            if cap == NumberCapability::NoRcs {
                state.injected_errors.fetch_add(1, Ordering::Relaxed);
                return Ok(Response::builder()
                    .status(StatusCode::UNPROCESSABLE_ENTITY)
                    .header("content-type", "application/json")
                    .body(Full::new(Bytes::from_static(NO_RCS_JSON)))
                    .unwrap());
            }

            state.accepted_requests.fetch_add(1, Ordering::Relaxed);

            if let Some(ref target) = chaos.webhook_target {
                let ack_roll = state.next_unit_f64();
                let is_offline = cap == NumberCapability::OfflineTimeout;

                if !is_offline && ack_roll >= chaos.drop_ack_rate {
                    let is_late = ack_roll < chaos.drop_ack_rate + chaos.late_ack_rate;
                    let delay_ms = if is_late { chaos.late_ack_delay_ms } else { 0 };
                    let st = Arc::clone(&state);
                    let chaos_ref = Arc::clone(&chaos);
                    let target_ref = target.clone();
                    let send_read = if chaos.send_read_receipt {
                        true
                    } else if chaos.read_rate > 0.0 {
                        state.next_unit_f64() < chaos.read_rate
                    } else {
                        false
                    };
                    let reply_roll = if chaos.reply_rate > 0.0 || chaos.multi_reply_rate > 0.0 {
                        state.next_unit_f64()
                    } else {
                        1.0
                    };
                    let send_reply = reply_roll < chaos.reply_rate;
                    let send_multi_reply = reply_roll < chaos.multi_reply_rate;

                    tokio::spawn(async move {
                        if delay_ms > 0 {
                            tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                        }
                        dispatch_webhook(
                            Arc::clone(&st),
                            &target_ref,
                            &chaos_ref.hmac_secret,
                            &msg_id,
                            &msisdn,
                            "DELIVERED",
                        )
                        .await;
                        if send_read && !is_late {
                            dispatch_webhook(
                                Arc::clone(&st),
                                &target_ref,
                                &chaos_ref.hmac_secret,
                                &msg_id,
                                &msisdn,
                                "READ",
                            )
                            .await;
                        }
                        if send_reply && !is_late {
                            dispatch_webhook(
                                Arc::clone(&st),
                                &target_ref,
                                &chaos_ref.hmac_secret,
                                &msg_id,
                                &msisdn,
                                "USER_MESSAGE",
                            )
                            .await;
                            if send_multi_reply {
                                dispatch_webhook(
                                    st,
                                    &target_ref,
                                    &chaos_ref.hmac_secret,
                                    &msg_id,
                                    &msisdn,
                                    "USER_MESSAGE",
                                )
                                .await;
                            }
                        }
                    });
                } else if is_offline && chaos.late_ack_rate > 0.0 && ack_roll < chaos.late_ack_rate {
                    let st = Arc::clone(&state);
                    let chaos_ref = Arc::clone(&chaos);
                    let target_ref = target.clone();
                    let delay_ms = chaos.late_ack_delay_ms;
                    tokio::spawn(async move {
                        tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                        dispatch_webhook(
                            st,
                            &target_ref,
                            &chaos_ref.hmac_secret,
                            &msg_id,
                            &msisdn,
                            "DELIVERED",
                        )
                        .await;
                    });
                }
            }

            Ok(Response::builder()
                .status(StatusCode::ACCEPTED)
                .header("content-type", "application/json")
                .body(Full::new(Bytes::from_static(ACCEPTED_JSON)))
                .unwrap())
        }
        _ => Ok(Response::builder()
            .status(StatusCode::NOT_FOUND)
            .header("content-type", "application/json")
            .body(Full::new(Bytes::from_static(NOT_FOUND)))
            .unwrap()),
    }
}

/// Starts the HTTP/2 RBM mock server on an already-bound [`TcpListener`].
pub async fn serve(listener: TcpListener, state: Arc<MockState>) -> anyhow::Result<()> {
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

            let svc = service_fn(move |req| handle_request(req, Arc::clone(&state)));
            if let Err(err) = builder.serve_connection(io, svc).await {
                tracing::debug!(error = %err, "HTTP connection closed");
            }
        });
    }
}

/// Binds to `addr` and returns the local address along with the listener.
pub async fn bind_listener(addr: SocketAddr) -> anyhow::Result<(TcpListener, SocketAddr)> {
    let listener = TcpListener::bind(addr).await?;
    let local = listener.local_addr()?;
    Ok((listener, local))
}

#[cfg(test)]
mod tests {
    use super::*;
    use hyper::server::conn::http2;

    #[tokio::test]
    async fn responds_202_and_emits_signed_webhook() {
        let (wh_listener, wh_addr) = bind_listener("127.0.0.1:0".parse().unwrap()).await.unwrap();
        let (wh_tx, mut wh_rx) = tokio::sync::mpsc::channel::<(String, Bytes)>(8);
        tokio::spawn(async move {
            loop {
                let (stream, _) = wh_listener.accept().await.unwrap();
                let tx = wh_tx.clone();
                tokio::spawn(async move {
                    let svc = service_fn(move |req: Request<Incoming>| {
                        let tx = tx.clone();
                        async move {
                            let sig = req
                                .headers()
                                .get("x-goog-signature")
                                .and_then(|v| v.to_str().ok())
                                .unwrap_or("")
                                .to_string();
                            let body = req.into_body().collect().await.unwrap().to_bytes();
                            let _ = tx.send((sig, body)).await;
                            Ok::<_, Infallible>(Response::new(Full::new(Bytes::from_static(b"ok"))))
                        }
                    });
                    let _ = http2::Builder::new(TokioExecutor::new())
                        .serve_connection(TokioIo::new(stream), svc)
                        .await;
                });
            }
        });

        let chaos = ChaosConfig {
            webhook_target: Some(wh_addr.to_string()),
            hmac_secret: "test-secret".to_string(),
            ..Default::default()
        };
        let state = Arc::new(MockState::new(chaos));
        state.set_number("+5511000000000", NumberCapability::NoRcs);

        let (listener, addr) = bind_listener("127.0.0.1:0".parse().unwrap()).await.unwrap();
        let srv_state = Arc::clone(&state);
        tokio::spawn(async move {
            let _ = serve(listener, srv_state).await;
        });

        let mut sender = connect_h2(addr).await.unwrap();

        let req1 = Request::builder()
            .method(Method::POST)
            .uri("/v1/phones/+5511999990001/agentMessages")
            .body(Full::new(Bytes::from_static(
                br#"{"id":"m1","msisdn":"+5511999990001","text":"hi"}"#,
            )))
            .unwrap();
        assert_eq!(sender.send_request(req1).await.unwrap().status(), StatusCode::ACCEPTED);

        let (sig, wh_body) = tokio::time::timeout(Duration::from_secs(2), wh_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(sig, sign_hmac_sha512(b"test-secret", &wh_body));
        assert!(std::str::from_utf8(&wh_body).unwrap().contains("DELIVERED"));

        let req2 = Request::builder()
            .method(Method::POST)
            .uri("/v1/phones/+5511000000000/agentMessages")
            .body(Full::new(Bytes::from_static(
                br#"{"id":"m2","msisdn":"+5511000000000","text":"hi"}"#,
            )))
            .unwrap();
        assert_eq!(
            sender.send_request(req2).await.unwrap().status(),
            StatusCode::UNPROCESSABLE_ENTITY
        );
    }
}
