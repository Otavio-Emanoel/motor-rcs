//! High-throughput HTTP/2 RBM Mock Server with RAM number capability table,
//! HMAC-SHA512 signed webhooks (`DELIVERED` / `READ`), and Chaos Engineering.

use std::collections::HashMap;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine;
use bytes::Bytes;
use hmac::{Hmac, Mac};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::client::conn::http2::{self as client_http2, SendRequest};
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::conn::auto;
use sha2::Sha512;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Mutex, Semaphore};

const WEBHOOK_DNS_TTL: Duration = Duration::from_secs(30);
const WEBHOOK_CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
const WEBHOOK_REQUEST_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_CONCURRENT_WEBHOOK_TASKS: usize = 2_048;

type HmacSha512 = Hmac<Sha512>;

static ACCEPTED_JSON: &[u8] = br#"{"status":"ACCEPTED","channel":"RCS"}"#;
static HEALTH_OK: &[u8] = b"ok";
static NOT_FOUND: &[u8] = br#"{"error":"not_found"}"#;
static NO_RCS_JSON: &[u8] = br#"{"error":"rcs_not_supported"}"#;
static NO_RCS_404_JSON: &[u8] = br#"{"error":"User not reachable"}"#;
static ERR_429_JSON: &[u8] = br#"{"error":"rate_limited"}"#;
static ERR_503_JSON: &[u8] = br#"{"error":"service_unavailable"}"#;
static BRANDS_JSON: &[u8] = br#"[{"id":"brand-default","name":"Default Brand"}]"#;
static AGENTS_JSON: &[u8] =
    br#"[{"id":"agent-default","brandId":"brand-default","name":"Default Agent"}]"#;
static CAPABILITIES_MIN_ERR_JSON: &[u8] =
    br#"{"error":"Requested users amount shouldn't be less than 500"}"#;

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
    pub pubsub_envelope: bool,
    pub click_rate: f64,
    pub ttl_revoke_rate: f64,
    pub use_404_for_no_rcs: bool,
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
            pubsub_envelope: false,
            click_rate: 0.0,
            ttl_revoke_rate: 0.0,
            use_404_for_no_rcs: false,
        }
    }
}

/// Shared state and atomic counters for the RBM mock server.
pub struct MockState {
    pub accepted_requests: AtomicU64,
    pub injected_errors: AtomicU64,
    pub webhooks_sent: AtomicU64,
    pub revoked_messages: AtomicU64,
    pub numbers: RwLock<HashMap<String, NumberCapability>>,
    has_custom_numbers: AtomicBool,
    pub chaos: RwLock<Arc<ChaosConfig>>,
    hmac_template: RwLock<(String, HmacSha512)>,
    resolved_webhook: RwLock<Option<(String, SocketAddr, Instant)>>,
    webhook_pool: Vec<Mutex<Option<SendRequest<Full<Bytes>>>>>,
    webhook_sem: Arc<Semaphore>,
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
            revoked_messages: AtomicU64::new(0),
            numbers: RwLock::new(HashMap::new()),
            has_custom_numbers: AtomicBool::new(false),
            chaos: RwLock::new(Arc::new(chaos)),
            hmac_template: RwLock::new((secret_copy, tmpl)),
            resolved_webhook: RwLock::new(None),
            webhook_pool: pool,
            webhook_sem: Arc::new(Semaphore::new(MAX_CONCURRENT_WEBHOOK_TASKS)),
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
        let now = Instant::now();
        if let Some((cached_str, addr, expires_at)) = self.resolved_webhook.read().unwrap().as_ref()
        {
            if cached_str == target_str && *expires_at > now {
                return Some(*addr);
            }
        }
        let addr = tokio::time::timeout(
            WEBHOOK_CONNECT_TIMEOUT,
            tokio::net::lookup_host(target_str),
        )
        .await
        .ok()?
        .ok()?
        .next()?;
        *self.resolved_webhook.write().unwrap() =
            Some((target_str.to_string(), addr, Instant::now() + WEBHOOK_DNS_TTL));
        Some(addr)
    }

    fn invalidate_webhook_dns(&self) {
        *self.resolved_webhook.write().unwrap() = None;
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

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[inline]
fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn extract_msisdn_from_path(path: &str) -> Option<String> {
    let rest = path.strip_prefix("/v1/phones/")?;
    let seg = rest.split('/').next()?;
    if seg.is_empty() {
        return None;
    }
    Some(percent_decode(seg))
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

/// Builds the JSON webhook body in either direct format or Pub/Sub push envelope format.
pub fn build_webhook_body(
    msg_id: &str,
    msisdn: &str,
    event_type: &str,
    pubsub_envelope: bool,
) -> Bytes {
    if !pubsub_envelope {
        let json = match event_type {
            "CLICK" => serde_json::json!({
                "messageId": msg_id,
                "msisdn": msisdn,
                "eventType": "CLICK",
                "buttonType": "url",
                "label": "Saiba mais",
            }),
            "TTL_EXPIRATION_REVOKED" => serde_json::json!({
                "messageId": msg_id,
                "msisdn": msisdn,
                "eventType": "TTL_EXPIRATION_REVOKED",
            }),
            _ => {
                return Bytes::from(format!(
                    r#"{{"messageId":"{msg_id}","msisdn":"{msisdn}","eventType":"{event_type}"}}"#
                ));
            }
        };
        return Bytes::from(serde_json::to_vec(&json).expect("serialize direct webhook"));
    }

    let (attr_type, inner_str) = match event_type {
        "DELIVERED" | "READ" => (
            "event",
            format!(
                r#"{{"senderPhoneNumber":"{msisdn}","eventType":"{event_type}","messageId":"{msg_id}"}}"#
            ),
        ),
        "TTL_EXPIRATION_REVOKED" => (
            "server_event",
            format!(
                r#"{{"senderPhoneNumber":"{msisdn}","eventType":"TTL_EXPIRATION_REVOKED","messageId":"{msg_id}"}}"#
            ),
        ),
        "USER_MESSAGE" => (
            "message",
            format!(
                r#"{{"senderPhoneNumber":"{msisdn}","messageId":"{msg_id}","text":"Sim, quero saber mais!"}}"#
            ),
        ),
        "CLICK" => {
            let postback_str = format!(
                r#"{{"event":"click","type":"url","data":"Saiba mais","message_id":"{msg_id}"}}"#
            );
            let postback_b64 = BASE64_STANDARD.encode(postback_str.as_bytes());
            (
                "message",
                format!(
                    r#"{{"senderPhoneNumber":"{msisdn}","messageId":"{msg_id}","suggestionResponse":{{"type":"ACTION","text":"Saiba mais","postbackData":"{postback_b64}"}}}}"#
                ),
            )
        }
        _ => (
            "event",
            format!(
                r#"{{"senderPhoneNumber":"{msisdn}","eventType":"{event_type}","messageId":"{msg_id}"}}"#
            ),
        ),
    };

    let data_b64 = BASE64_STANDARD.encode(inner_str.as_bytes());
    Bytes::from(format!(
        r#"{{"message":{{"data":"{data_b64}","attributes":{{"type":"{attr_type}"}}}}}}"#
    ))
}

async fn dispatch_webhook(
    state: Arc<MockState>,
    target_str: &str,
    secret: &str,
    msg_id: &str,
    msisdn: &str,
    event_type: &'static str,
    pubsub_envelope: bool,
) {
    let Some(target) = state.resolve_webhook_target(target_str).await else {
        return;
    };
    let body_bytes = build_webhook_body(msg_id, msisdn, event_type, pubsub_envelope);
    let sig = state.sign_with_cache(secret, &body_bytes);

    let slot_idx =
        (state.rng_counter.fetch_add(1, Ordering::Relaxed) as usize) % state.webhook_pool.len();
    // Never hold pool mutex across async TCP/H2 connect.
    let existing = {
        let slot = state.webhook_pool[slot_idx].lock().await;
        match slot.as_ref() {
            Some(s) if !s.is_closed() => Some(s.clone()),
            _ => None,
        }
    };
    let mut sender = match existing {
        Some(s) => s,
        None => match connect_h2(target).await {
            Ok(fresh) => {
                *state.webhook_pool[slot_idx].lock().await = Some(fresh.clone());
                fresh
            }
            Err(_) => {
                state.invalidate_webhook_dns();
                return;
            }
        },
    };

    if sender.ready().await.is_err() {
        match connect_h2(target).await {
            Ok(fresh) => {
                *state.webhook_pool[slot_idx].lock().await = Some(fresh.clone());
                sender = fresh;
                if sender.ready().await.is_err() {
                    state.invalidate_webhook_dns();
                    return;
                }
            }
            Err(_) => {
                state.invalidate_webhook_dns();
                return;
            }
        }
    }

    let req = Request::builder()
        .method(Method::POST)
        .uri("/v1/webhooks/rbm")
        .header("content-type", "application/json")
        .header("x-goog-signature", sig)
        .body(Full::new(body_bytes))
        .unwrap();

    match tokio::time::timeout(WEBHOOK_REQUEST_TIMEOUT, sender.send_request(req)).await {
        Ok(Ok(resp)) => {
            let mut b = resp.into_body();
            while let Some(Ok(_)) = b.frame().await {}
            state.webhooks_sent.fetch_add(1, Ordering::Relaxed);
        }
        _ => {
            *state.webhook_pool[slot_idx].lock().await = None;
            state.invalidate_webhook_dns();
        }
    }
}

async fn connect_h2(target: SocketAddr) -> anyhow::Result<SendRequest<Full<Bytes>>> {
    let stream = tokio::time::timeout(WEBHOOK_CONNECT_TIMEOUT, TcpStream::connect(target))
        .await
        .map_err(|_| anyhow::anyhow!("webhook connect timeout"))??;
    stream.set_nodelay(true)?;
    let (sender, conn) = tokio::time::timeout(
        WEBHOOK_CONNECT_TIMEOUT,
        client_http2::Builder::new(TokioExecutor::new())
            .timer(TokioTimer::new())
            .keep_alive_interval(Duration::from_secs(20))
            .keep_alive_timeout(Duration::from_secs(10))
            .initial_stream_window_size(1024 * 1024)
            .initial_connection_window_size(8 * 1024 * 1024)
            .handshake(TokioIo::new(stream)),
    )
    .await
    .map_err(|_| anyhow::anyhow!("webhook h2 handshake timeout"))??;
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
                r#"{{"accepted_requests":{},"injected_errors":{},"webhooks_sent":{},"revoked_messages":{}}}"#,
                state.accepted_requests.load(Ordering::Relaxed),
                state.injected_errors.load(Ordering::Relaxed),
                state.webhooks_sent.load(Ordering::Relaxed),
                state.revoked_messages.load(Ordering::Relaxed),
            );
            Ok(Response::builder()
                .status(StatusCode::OK)
                .header("content-type", "application/json")
                .body(Full::new(Bytes::from(body)))
                .unwrap())
        }
        (&Method::GET, "/v1/brands") => Ok(Response::builder()
            .status(StatusCode::OK)
            .header("content-type", "application/json")
            .body(Full::new(Bytes::from_static(BRANDS_JSON)))
            .unwrap()),
        (&Method::GET, "/v1/agents") => Ok(Response::builder()
            .status(StatusCode::OK)
            .header("content-type", "application/json")
            .body(Full::new(Bytes::from_static(AGENTS_JSON)))
            .unwrap()),
        (&Method::POST, "/v1/capabilities") => {
            let body_bytes = match req.into_body().collect().await {
                Ok(c) => c.to_bytes(),
                Err(_) => Bytes::new(),
            };
            let parsed: Option<serde_json::Value> = serde_json::from_slice(&body_bytes).ok();
            let users = parsed
                .as_ref()
                .and_then(|v| v.get("users"))
                .and_then(|u| u.as_array());
            let Some(users) = users.filter(|arr| arr.len() >= 500) else {
                return Ok(Response::builder()
                    .status(StatusCode::BAD_REQUEST)
                    .header("content-type", "application/json")
                    .body(Full::new(Bytes::from_static(CAPABILITIES_MIN_ERR_JSON)))
                    .unwrap());
            };

            let has_custom = state.has_custom_numbers.load(Ordering::Acquire);
            let reachable: Vec<String> = if has_custom {
                let nums = state.numbers.read().unwrap();
                users
                    .iter()
                    .filter_map(|v| v.as_str())
                    .filter(|msisdn| {
                        nums.get(*msisdn)
                            .copied()
                            .unwrap_or(NumberCapability::RcsActive)
                            != NumberCapability::NoRcs
                    })
                    .map(|s| s.to_string())
                    .collect()
            } else {
                users
                    .iter()
                    .filter_map(|v| v.as_str().map(|s| s.to_string()))
                    .collect()
            };

            let resp = serde_json::json!({ "reachableUsers": reachable });
            let resp_bytes = serde_json::to_vec(&resp).unwrap_or_default();
            Ok(Response::builder()
                .status(StatusCode::OK)
                .header("content-type", "application/json")
                .body(Full::new(Bytes::from(resp_bytes)))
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
        (&Method::DELETE, path) if path.contains("/agentMessages/") => {
            state.revoked_messages.fetch_add(1, Ordering::Relaxed);
            Ok(Response::builder()
                .status(StatusCode::OK)
                .header("content-type", "application/json")
                .body(Full::new(Bytes::from_static(br#"{"status":"REVOKED"}"#)))
                .unwrap())
        }
        (&Method::POST, path) => {
            let path_msisdn = extract_msisdn_from_path(path);
            let query_msg_id = req.uri().query().and_then(|q| {
                q.split('&').find_map(|kv| {
                    let (k, v) = kv.split_once('=')?;
                    (k == "messageId" && !v.is_empty()).then(|| percent_decode(v))
                })
            });
            let header_msg_id = query_msg_id.or_else(|| {
                req.headers()
                    .get("x-message-id")
                    .and_then(|v| v.to_str().ok())
                    .map(|s| s.to_string())
            });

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

            let msisdn = path_msisdn
                .or_else(|| extract_json_str(&body_bytes, b"\"msisdn\"").map(str::to_string))
                .unwrap_or_else(|| "unknown".to_string());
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
                let (status, body) = if chaos.use_404_for_no_rcs {
                    (StatusCode::NOT_FOUND, NO_RCS_404_JSON)
                } else {
                    (StatusCode::UNPROCESSABLE_ENTITY, NO_RCS_JSON)
                };
                return Ok(Response::builder()
                    .status(status)
                    .header("content-type", "application/json")
                    .body(Full::new(Bytes::from_static(body)))
                    .unwrap());
            }

            state.accepted_requests.fetch_add(1, Ordering::Relaxed);

            if let Some(ref target) = chaos.webhook_target {
                let ack_roll = state.next_unit_f64();
                let is_offline = cap == NumberCapability::OfflineTimeout;
                let ttl_revoked = chaos.ttl_revoke_rate > 0.0
                    && state.next_unit_f64() < chaos.ttl_revoke_rate;

                if ttl_revoked {
                    if let Ok(permit) = Arc::clone(&state.webhook_sem).try_acquire_owned() {
                        let st = Arc::clone(&state);
                        let chaos_ref = Arc::clone(&chaos);
                        let target_ref = target.clone();
                        tokio::spawn(async move {
                            let _permit = permit;
                            dispatch_webhook(
                                st,
                                &target_ref,
                                &chaos_ref.hmac_secret,
                                &msg_id,
                                &msisdn,
                                "TTL_EXPIRATION_REVOKED",
                                chaos_ref.pubsub_envelope,
                            )
                            .await;
                        });
                    }
                } else if !is_offline && ack_roll >= chaos.drop_ack_rate {
                    let is_late = ack_roll < chaos.drop_ack_rate + chaos.late_ack_rate;
                    let delay_ms = if is_late { chaos.late_ack_delay_ms } else { 0 };
                    let send_read = if chaos.send_read_receipt {
                        true
                    } else if chaos.read_rate > 0.0 {
                        state.next_unit_f64() < chaos.read_rate
                    } else {
                        false
                    };
                    let send_click =
                        chaos.click_rate > 0.0 && state.next_unit_f64() < chaos.click_rate;
                    let reply_roll = if chaos.reply_rate > 0.0 || chaos.multi_reply_rate > 0.0 {
                        state.next_unit_f64()
                    } else {
                        1.0
                    };
                    let send_reply = reply_roll < chaos.reply_rate;
                    let send_multi_reply = reply_roll < chaos.multi_reply_rate;

                    if let Ok(permit) = Arc::clone(&state.webhook_sem).try_acquire_owned() {
                        let st = Arc::clone(&state);
                        let chaos_ref = Arc::clone(&chaos);
                        let target_ref = target.clone();
                        tokio::spawn(async move {
                            let _permit = permit;
                            if delay_ms > 0 {
                                tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                            }
                            let use_pubsub = chaos_ref.pubsub_envelope;
                            dispatch_webhook(
                                Arc::clone(&st),
                                &target_ref,
                                &chaos_ref.hmac_secret,
                                &msg_id,
                                &msisdn,
                                "DELIVERED",
                                use_pubsub,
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
                                    use_pubsub,
                                )
                                .await;
                            }
                            if send_click && !is_late {
                                dispatch_webhook(
                                    Arc::clone(&st),
                                    &target_ref,
                                    &chaos_ref.hmac_secret,
                                    &msg_id,
                                    &msisdn,
                                    "CLICK",
                                    use_pubsub,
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
                                    use_pubsub,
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
                                        use_pubsub,
                                    )
                                    .await;
                                }
                            }
                        });
                    }
                } else if is_offline && chaos.late_ack_rate > 0.0 && ack_roll < chaos.late_ack_rate {
                    if let Ok(permit) = Arc::clone(&state.webhook_sem).try_acquire_owned() {
                        let st = Arc::clone(&state);
                        let chaos_ref = Arc::clone(&chaos);
                        let target_ref = target.clone();
                        let delay_ms = chaos.late_ack_delay_ms;
                        tokio::spawn(async move {
                            let _permit = permit;
                            tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                            dispatch_webhook(
                                st,
                                &target_ref,
                                &chaos_ref.hmac_secret,
                                &msg_id,
                                &msisdn,
                                "DELIVERED",
                                chaos_ref.pubsub_envelope,
                            )
                            .await;
                        });
                    }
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

    fn decode_pubsub_inner(raw: &[u8]) -> (String, serde_json::Value) {
        let outer: serde_json::Value = serde_json::from_slice(raw).unwrap();
        let attr_type = outer["message"]["attributes"]["type"]
            .as_str()
            .unwrap()
            .to_string();
        let data_b64 = outer["message"]["data"].as_str().unwrap();
        let inner_bytes = BASE64_STANDARD.decode(data_b64).unwrap();
        let inner: serde_json::Value = serde_json::from_slice(&inner_bytes).unwrap();
        (attr_type, inner)
    }

    #[test]
    fn pubsub_envelope_encodes_events_and_messages() {
        let delivered = build_webhook_body("m-1", "+5511999990001", "DELIVERED", true);
        let (attr, inner) = decode_pubsub_inner(&delivered);
        assert_eq!(attr, "event");
        assert_eq!(inner["senderPhoneNumber"], "+5511999990001");
        assert_eq!(inner["eventType"], "DELIVERED");
        assert_eq!(inner["messageId"], "m-1");

        let read = build_webhook_body("m-1", "+5511999990001", "READ", true);
        let (attr, inner) = decode_pubsub_inner(&read);
        assert_eq!(attr, "event");
        assert_eq!(inner["eventType"], "READ");

        let user_msg = build_webhook_body("m-1", "+5511999990001", "USER_MESSAGE", true);
        let (attr, inner) = decode_pubsub_inner(&user_msg);
        assert_eq!(attr, "message");
        assert_eq!(inner["text"], "Sim, quero saber mais!");
        assert_eq!(inner["senderPhoneNumber"], "+5511999990001");
        assert_eq!(inner["messageId"], "m-1");
    }

    #[test]
    fn click_postback_and_ttl_revoked_formats() {
        let click_pubsub = build_webhook_body("m-click", "+5511999990002", "CLICK", true);
        let (attr, inner) = decode_pubsub_inner(&click_pubsub);
        assert_eq!(attr, "message");
        assert_eq!(inner["suggestionResponse"]["type"], "ACTION");
        assert_eq!(inner["suggestionResponse"]["text"], "Saiba mais");
        let pb_b64 = inner["suggestionResponse"]["postbackData"].as_str().unwrap();
        let pb_bytes = BASE64_STANDARD.decode(pb_b64).unwrap();
        let pb: serde_json::Value = serde_json::from_slice(&pb_bytes).unwrap();
        assert_eq!(pb["event"], "click");
        assert_eq!(pb["type"], "url");
        assert_eq!(pb["data"], "Saiba mais");
        assert_eq!(pb["message_id"], "m-click");

        let click_direct = build_webhook_body("m-click", "+5511999990002", "CLICK", false);
        let direct_val: serde_json::Value = serde_json::from_slice(&click_direct).unwrap();
        assert_eq!(direct_val["eventType"], "CLICK");
        assert_eq!(direct_val["buttonType"], "url");
        assert_eq!(direct_val["label"], "Saiba mais");
        assert_eq!(direct_val["messageId"], "m-click");
        assert_eq!(direct_val["msisdn"], "+5511999990002");

        let ttl_pubsub =
            build_webhook_body("m-ttl", "+5511999990003", "TTL_EXPIRATION_REVOKED", true);
        let (attr, inner) = decode_pubsub_inner(&ttl_pubsub);
        assert_eq!(attr, "server_event");
        assert_eq!(inner["eventType"], "TTL_EXPIRATION_REVOKED");
        assert_eq!(inner["senderPhoneNumber"], "+5511999990003");
        assert_eq!(inner["messageId"], "m-ttl");

        let ttl_direct =
            build_webhook_body("m-ttl", "+5511999990003", "TTL_EXPIRATION_REVOKED", false);
        let ttl_val: serde_json::Value = serde_json::from_slice(&ttl_direct).unwrap();
        assert_eq!(ttl_val["eventType"], "TTL_EXPIRATION_REVOKED");
        assert_eq!(ttl_val["messageId"], "m-ttl");
        assert_eq!(ttl_val["msisdn"], "+5511999990003");
    }

    #[tokio::test]
    async fn directory_endpoints_and_capabilities_min_500() {
        let state = Arc::new(MockState::new(ChaosConfig::default()));
        state.set_number("+5511900000000", NumberCapability::NoRcs);
        let (listener, addr) = bind_listener("127.0.0.1:0".parse().unwrap()).await.unwrap();
        let srv_state = Arc::clone(&state);
        tokio::spawn(async move {
            let _ = serve(listener, srv_state).await;
        });

        let mut sender = connect_h2(addr).await.unwrap();

        let brands_req = Request::builder()
            .method(Method::GET)
            .uri("/v1/brands")
            .body(Full::new(Bytes::new()))
            .unwrap();
        let brands_resp = sender.send_request(brands_req).await.unwrap();
        assert_eq!(brands_resp.status(), StatusCode::OK);
        let brands_body = brands_resp.into_body().collect().await.unwrap().to_bytes();
        let brands: serde_json::Value = serde_json::from_slice(&brands_body).unwrap();
        assert_eq!(brands[0]["id"], "brand-default");

        let agents_req = Request::builder()
            .method(Method::GET)
            .uri("/v1/agents")
            .body(Full::new(Bytes::new()))
            .unwrap();
        let agents_resp = sender.send_request(agents_req).await.unwrap();
        assert_eq!(agents_resp.status(), StatusCode::OK);
        let agents_body = agents_resp.into_body().collect().await.unwrap().to_bytes();
        let agents: serde_json::Value = serde_json::from_slice(&agents_body).unwrap();
        assert_eq!(agents[0]["id"], "agent-default");

        let small_users: Vec<String> = (0..499).map(|i| format!("+551190000{:04}", i)).collect();
        let small_body = serde_json::to_vec(&serde_json::json!({ "users": small_users })).unwrap();
        let cap_small_req = Request::builder()
            .method(Method::POST)
            .uri("/v1/capabilities")
            .body(Full::new(Bytes::from(small_body)))
            .unwrap();
        let cap_small_resp = sender.send_request(cap_small_req).await.unwrap();
        assert_eq!(cap_small_resp.status(), StatusCode::BAD_REQUEST);
        let small_err = cap_small_resp.into_body().collect().await.unwrap().to_bytes();
        let err_json: serde_json::Value = serde_json::from_slice(&small_err).unwrap();
        assert_eq!(
            err_json["error"],
            "Requested users amount shouldn't be less than 500"
        );

        let full_users: Vec<String> = (0..500).map(|i| format!("+551190000{:04}", i)).collect();
        let full_body = serde_json::to_vec(&serde_json::json!({ "users": full_users })).unwrap();
        let cap_ok_req = Request::builder()
            .method(Method::POST)
            .uri("/v1/capabilities")
            .body(Full::new(Bytes::from(full_body)))
            .unwrap();
        let cap_ok_resp = sender.send_request(cap_ok_req).await.unwrap();
        assert_eq!(cap_ok_resp.status(), StatusCode::OK);
        let ok_body = cap_ok_resp.into_body().collect().await.unwrap().to_bytes();
        let ok_json: serde_json::Value = serde_json::from_slice(&ok_body).unwrap();
        let reachable = ok_json["reachableUsers"].as_array().unwrap();
        assert_eq!(reachable.len(), 499);
    }

    #[tokio::test]
    async fn use_404_for_no_rcs_returns_not_found_and_ttl_overrides_delivery() {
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
            hmac_secret: "ttl-secret".to_string(),
            pubsub_envelope: true,
            ttl_revoke_rate: 1.0,
            read_rate: 1.0,
            click_rate: 1.0,
            reply_rate: 1.0,
            use_404_for_no_rcs: true,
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

        let no_rcs_req = Request::builder()
            .method(Method::POST)
            .uri("/v1/phones/+5511000000000/agentMessages")
            .body(Full::new(Bytes::from_static(
                br#"{"id":"m-404","msisdn":"+5511000000000","text":"hi"}"#,
            )))
            .unwrap();
        let no_rcs_resp = sender.send_request(no_rcs_req).await.unwrap();
        assert_eq!(no_rcs_resp.status(), StatusCode::NOT_FOUND);
        let no_rcs_body = no_rcs_resp.into_body().collect().await.unwrap().to_bytes();
        let no_rcs_json: serde_json::Value = serde_json::from_slice(&no_rcs_body).unwrap();
        assert_eq!(no_rcs_json["error"], "User not reachable");

        let ok_req = Request::builder()
            .method(Method::POST)
            .uri("/v1/phones/+5511999990009/agentMessages")
            .body(Full::new(Bytes::from_static(
                br#"{"id":"m-ttl","msisdn":"+5511999990009","text":"hi"}"#,
            )))
            .unwrap();
        assert_eq!(
            sender.send_request(ok_req).await.unwrap().status(),
            StatusCode::ACCEPTED
        );

        let (sig, wh_body) = tokio::time::timeout(Duration::from_secs(2), wh_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(sig, sign_hmac_sha512(b"ttl-secret", &wh_body));
        let (attr, inner) = decode_pubsub_inner(&wh_body);
        assert_eq!(attr, "server_event");
        assert_eq!(inner["eventType"], "TTL_EXPIRATION_REVOKED");
        assert!(
            tokio::time::timeout(Duration::from_millis(150), wh_rx.recv())
                .await
                .is_err(),
            "ttl revocation must suppress delivered/read/click/reply webhooks"
        );
    }
}
