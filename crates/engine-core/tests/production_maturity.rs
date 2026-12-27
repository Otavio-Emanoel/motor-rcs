//! End-to-end integration tests covering production-maturity features.

use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine as _;
use bytes::Bytes;
use engine_core::billing::{
    is_billable_outbound_status, settle_account, BillingCounts, BillingRegime, BillingTracker,
    BillingType, LedgerStatus, UnitPrices,
};
use engine_core::callback_dispatcher::{ClientCallbackDispatcher, WebhookTarget};
use engine_core::conversation_router::{ConversationRouter, OutboundContext};
use engine_core::fallback::{FallbackChannel, FallbackPolicy, MultichannelFallbackDispatcher};
use engine_core::oltp::OltpCache;
use engine_core::phone::{is_optout_keyword, normalize_dial_phone, OptOutRegistry};
use engine_core::pubsub::{parse_rbm_webhook, ParsedRbmEvent};
use engine_core::rbm_payload::encode_click_postback;
use engine_core::worker::{spawn_workers, EngineMetrics, WorkerConfig, WorkerCommand};
use engine_core::{bind_listener, serve_until, EngineState};
use hmac::{Hmac, Mac};
use http_body_util::{BodyExt, Full};
use hyper::client::conn::http1;
use hyper::{Method, Request, StatusCode};
use hyper_util::rt::TokioIo;
use sha2::Sha512;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use wal::{encode_completed, encode_pending, WalConfig, WalWriter};

fn sign_hex(secret: &[u8], body: &[u8]) -> String {
    type HmacSha512 = Hmac<Sha512>;
    let mut mac = HmacSha512::new_from_slice(secret).unwrap();
    mac.update(body);
    let bytes = mac.finalize().into_bytes();
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn temp_wal_dir(label: &str) -> std::path::PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("motor_rcs_it_{label}_{nanos}"));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

async fn send_h1(
    addr: std::net::SocketAddr,
    req: Request<Full<Bytes>>,
) -> (StatusCode, Bytes) {
    let stream = TcpStream::connect(addr).await.unwrap();
    let (mut sender, conn) = http1::handshake(TokioIo::new(stream)).await.unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let resp = sender.send_request(req).await.unwrap();
    let status = resp.status();
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    (status, body)
}

async fn spawn_mock_rbm() -> (std::net::SocketAddr, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_clone = Arc::clone(&hits);
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let h = Arc::clone(&hits_clone);
            tokio::spawn(async move {
                let svc = hyper::service::service_fn(move |req: Request<hyper::body::Incoming>| {
                    let h = Arc::clone(&h);
                    async move {
                        let _ = req.into_body().collect().await;
                        h.fetch_add(1, Ordering::Relaxed);
                        Ok::<_, std::convert::Infallible>(
                            hyper::Response::builder()
                                .status(StatusCode::ACCEPTED)
                                .body(Full::new(Bytes::from_static(br#"{"status":"ACCEPTED"}"#)))
                                .unwrap(),
                        )
                    }
                });
                let _ = hyper::server::conn::http2::Builder::new(
                    hyper_util::rt::TokioExecutor::new(),
                )
                .serve_connection(TokioIo::new(stream), svc)
                .await;
            });
        }
    });
    (addr, hits)
}

async fn spawn_callback_sink() -> (std::net::SocketAddr, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let received = Arc::new(Mutex::new(Vec::new()));
    let rec_clone = Arc::clone(&received);
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let rec = Arc::clone(&rec_clone);
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                if n > 0 {
                    rec.lock()
                        .unwrap()
                        .push(String::from_utf8_lossy(&buf[..n]).into_owned());
                }
                let _ = sock
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                    .await;
            });
        }
    });
    (addr, received)
}

#[tokio::test]
async fn auth_rich_payload_pubsub_optout_and_client_callback_end_to_end() {
    let (rbm_addr, rbm_hits) = spawn_mock_rbm().await;
    let (cb_addr, cb_received) = spawn_callback_sink().await;
    let wal_dir = temp_wal_dir("full_e2e");

    let metrics = Arc::new(EngineMetrics::default());
    let optouts = Arc::new(OptOutRegistry::new());
    let billing = Arc::new(BillingTracker::default());
    let cb_disp = ClientCallbackDispatcher::start(2);
    let fb_disp = MultichannelFallbackDispatcher::new(None, None);

    let workers = spawn_workers(
        1,
        &WorkerConfig {
            ring_capacity: 256,
            wal_dir: wal_dir.clone(),
            wal_config: WalConfig {
                block_size: 64 * 1024,
                max_batch_records: 16,
                flush_interval: Duration::from_millis(5),
                sync_on_flush: false,
                ..Default::default()
            },
            rbm_addr,
            rbm_endpoint: None,
            rbm_pool_size: 2,
            oauth: None,
            smpp_addr: None,
            rcs_timeout: Duration::from_secs(5),
            telemetry: None,
            demo_bus: None,
            optouts: Some(Arc::clone(&optouts)),
            callback_dispatcher: Some(Arc::clone(&cb_disp)),
            fallback_dispatcher: Some(Arc::clone(&fb_disp)),
            billing: Some(Arc::clone(&billing)),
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

    let secret = "integration-secret".to_string();
    let mut state = EngineState::with_config(
        workers,
        Arc::clone(&metrics),
        secret.clone(),
        OltpCache::with_defaults(),
        engine_core::demo::DemoEventBus::new(),
        rbm_addr,
        None,
        "motor".into(),
        "motor_password".into(),
    );
    state.require_auth = true;
    state.optouts = Arc::clone(&optouts);
    state.billing = Arc::clone(&billing);
    state.callback_dispatcher = Arc::clone(&cb_disp);
    state.fallback_dispatcher = Arc::clone(&fb_disp);
    let state = Arc::new(state);

    let (listener, addr) = bind_listener("127.0.0.1:0".parse().unwrap()).await.unwrap();
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let srv_state = Arc::clone(&state);
    let srv = tokio::spawn(async move {
        let _ = serve_until(listener, srv_state, async {
            let _ = shutdown_rx.await;
        })
        .await;
    });

    // 1. Require-auth rejects unauthenticated / bad key with 401
    let unauth = Request::builder()
        .method(Method::POST)
        .uri("/v1/messages")
        .header("content-type", "application/json")
        .body(Full::new(Bytes::from_static(
            br#"{"msisdn":"+5511999990001","text":"hi"}"#,
        )))
        .unwrap();
    assert_eq!(send_h1(addr, unauth).await.0, StatusCode::UNAUTHORIZED);

    let bad_auth = Request::builder()
        .method(Method::POST)
        .uri("/v1/messages")
        .header("x-api-key", "invalid")
        .body(Full::new(Bytes::from_static(
            br#"{"msisdn":"+5511999990001","text":"hi"}"#,
        )))
        .unwrap();
    assert_eq!(send_h1(addr, bad_auth).await.0, StatusCode::UNAUTHORIZED);

    // 2. Rich payload validation rejects copy_text > 1024 and invalid URL scheme with 422
    let long_copy = "a".repeat(1025);
    let bad_copy_body = format!(
        r#"{{"msisdn":"+5511999990001","type":"text","text":"ok","suggestions":[{{"type":"copy","text":"Copy","copy_text":"{long_copy}"}}]}}"#
    );
    let bad_copy_req = Request::builder()
        .method(Method::POST)
        .uri("/v1/messages")
        .header("x-api-key", "dev-key-default")
        .body(Full::new(Bytes::from(bad_copy_body)))
        .unwrap();
    assert_eq!(send_h1(addr, bad_copy_req).await.0, StatusCode::UNPROCESSABLE_ENTITY);

    let bad_url_req = Request::builder()
        .method(Method::POST)
        .uri("/v1/messages")
        .header("authorization", "Bearer dev-key-default")
        .body(Full::new(Bytes::from_static(
            br#"{"msisdn":"+5511999990001","type":"text","text":"ok","suggestions":[{"type":"url","text":"Bad","url":"ftp://example.com"}]}"#,
        )))
        .unwrap();
    assert_eq!(send_h1(addr, bad_url_req).await.0, StatusCode::UNPROCESSABLE_ENTITY);

    // 3. Valid high-priority rich card with webhook headers succeeds
    assert_eq!(normalize_dial_phone("5508001234567"), "08001234567");
    let rich_body = format!(
        r#"{{"id":"rich-1","msisdn":"11999990001","type":"card","priority":"high","ext_id":"ext-99","webhook":{{"url":"http://{cb_addr}/hook","headers":{{"X-Client-Secret":"topsecret"}}}},"card":{{"title":"Offer","description":"Details","orientation":"VERTICAL","media":{{"url":"https://example.com/a.png","height":"MEDIUM"}},"suggestions":[{{"type":"dial","text":"Call us","phone_number":"5508001234567"}},{{"type":"copy","text":"Copy","copy_text":"CODE123"}}]}}}}"#
    );
    let rich_req = Request::builder()
        .method(Method::POST)
        .uri("/v1/messages")
        .header("x-api-key", "dev-key-default")
        .body(Full::new(Bytes::from(rich_body)))
        .unwrap();
    assert_eq!(send_h1(addr, rich_req).await.0, StatusCode::ACCEPTED);
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert_eq!(rbm_hits.load(Ordering::Relaxed), 1);
    assert!(metrics.high_prio_processed.load(Ordering::Relaxed) >= 1);

    // 4. Pub/Sub DELIVERED + CLICK + USER_MESSAGE("pare")
    let postback = encode_click_postback("url", "Saiba mais", "rich-1");
    for (attr, inner) in [
        (
            "event",
            r#"{"senderPhoneNumber":"+5511999990001","eventType":"DELIVERED","messageId":"rich-1"}"#.to_string(),
        ),
        (
            "message",
            format!(
                r#"{{"senderPhoneNumber":"+5511999990001","messageId":"rich-1","suggestionResponse":{{"type":"ACTION","text":"Saiba mais","postbackData":"{postback}"}}}}"#
            ),
        ),
        (
            "message",
            r#"{"senderPhoneNumber":"+5511999990001","messageId":"mo-1","text":"pare"}"#.to_string(),
        ),
    ] {
        let b64 = base64::engine::general_purpose::STANDARD.encode(inner.as_bytes());
        let env = format!(r#"{{"message":{{"data":"{b64}","attributes":{{"type":"{attr}"}}}}}}"#);
        let sig = sign_hex(secret.as_bytes(), env.as_bytes());
        let wh = Request::builder()
            .method(Method::POST)
            .uri("/v1/webhooks/rbm")
            .header("x-goog-signature", sig)
            .body(Full::new(Bytes::from(env)))
            .unwrap();
        assert_eq!(send_h1(addr, wh).await.0, StatusCode::OK);
    }

    tokio::time::sleep(Duration::from_millis(200)).await;

    // Verify click, billing, auto opt-out, and custom header callback delivery
    assert!(is_optout_keyword(" PARE "));
    assert_eq!(metrics.clicks.load(Ordering::Relaxed), 1);
    assert!(metrics.optout_auto.load(Ordering::Relaxed) >= 1);
    assert!(optouts.is_opted_out("+5511999990001"));
    assert!(cb_disp.delivered.load(Ordering::Relaxed) >= 1);

    let captured = cb_received.lock().unwrap().join("\n");
    assert!(
        captured.to_ascii_lowercase().contains("x-client-secret: topsecret"),
        "expected custom webhook header in callback request, got:\n{captured}"
    );

    // 5. Subsequent send to opted-out recipient returns 422
    let blocked = Request::builder()
        .method(Method::POST)
        .uri("/v1/messages")
        .header("x-api-key", "dev-key-default")
        .body(Full::new(Bytes::from_static(
            br#"{"msisdn":"+5511999990001","text":"after optout"}"#,
        )))
        .unwrap();
    assert_eq!(send_h1(addr, blocked).await.0, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(metrics.optout_blocked.load(Ordering::Relaxed) >= 1);

    // 6. Billing summary, agents, brands endpoints respond with valid JSON
    let (bs, bbody) = send_h1(
        addr,
        Request::builder()
            .method(Method::GET)
            .uri("/v1/billing/summary")
            .header("x-api-key", "dev-key-default")
            .body(Full::new(Bytes::new()))
            .unwrap(),
    )
    .await;
    assert_eq!(bs, StatusCode::OK);
    let bjson: serde_json::Value = serde_json::from_slice(&bbody).unwrap();
    assert!(bjson["single"].as_u64().unwrap() >= 1);
    assert!(bjson["clicks"].as_u64().unwrap() >= 1);
    assert!(bjson["basic"].as_u64().unwrap() >= 1);
    assert!(bjson["sessions"].as_u64().unwrap() >= 1);

    let (ags, agbody) = send_h1(
        addr,
        Request::builder()
            .method(Method::GET)
            .uri("/v1/agents")
            .header("x-api-key", "dev-key-default")
            .body(Full::new(Bytes::new()))
            .unwrap(),
    )
    .await;
    assert_eq!(ags, StatusCode::OK);
    assert!(std::str::from_utf8(&agbody).unwrap().contains("agent-default"));

    let (brs, brbody) = send_h1(
        addr,
        Request::builder()
            .method(Method::GET)
            .uri("/v1/brands")
            .header("x-api-key", "dev-key-default")
            .body(Full::new(Bytes::new()))
            .unwrap(),
    )
    .await;
    assert_eq!(brs, StatusCode::OK);
    assert!(std::str::from_utf8(&brbody).unwrap().contains("brand-default"));

    let _ = shutdown_tx.send(());
    let _ = srv.await;
    drop(state);
    let _ = std::fs::remove_dir_all(&wal_dir);
}

#[tokio::test]
async fn wal_replay_recovers_unfinished_messages_on_worker_boot() {
    let (rbm_addr, rbm_hits) = spawn_mock_rbm().await;
    let wal_dir = temp_wal_dir("wal_replay");
    let wal_path = wal_dir.join("worker_0.wal");

    {
        let writer = WalWriter::open(
            &wal_path,
            WalConfig {
                block_size: 64 * 1024,
                max_batch_records: 16,
                flush_interval: Duration::from_millis(5),
                sync_on_flush: false,
                ..Default::default()
            },
        )
        .unwrap();
        let s1 = writer
            .enqueue_bytes(encode_pending(
                "m-done",
                "+5511999990001",
                br#"{"msisdn":"+5511999990001","text":"done"}"#,
            ))
            .unwrap();
        let _ = writer.enqueue_bytes(encode_completed("m-done")).unwrap();
        let s2 = writer
            .enqueue_bytes(encode_pending(
                "m-pending",
                "+5511999990002",
                br#"{"msisdn":"+5511999990002","text":"recover me"}"#,
            ))
            .unwrap();
        writer.wait_committed(s1.max(s2)).await.unwrap();
    }

    let metrics = Arc::new(EngineMetrics::default());
    let workers = spawn_workers(
        1,
        &WorkerConfig {
            ring_capacity: 64,
            wal_dir: wal_dir.clone(),
            wal_config: WalConfig {
                block_size: 64 * 1024,
                max_batch_records: 16,
                flush_interval: Duration::from_millis(5),
                sync_on_flush: false,
                ..Default::default()
            },
            rbm_addr,
            rbm_endpoint: None,
            rbm_pool_size: 1,
            oauth: None,
            smpp_addr: None,
            rcs_timeout: Duration::from_secs(5),
            telemetry: None,
            demo_bus: None,
            optouts: None,
            callback_dispatcher: None,
            fallback_dispatcher: None,
            billing: None,
            wal_replay: true,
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

    tokio::time::sleep(Duration::from_millis(150)).await;
    assert_eq!(metrics.wal_replayed.load(Ordering::Relaxed), 1);
    assert_eq!(rbm_hits.load(Ordering::Relaxed), 1);

    drop(workers);
    let _ = std::fs::remove_dir_all(&wal_dir);
}

#[test]
fn multi_tenant_routing_billing_settlement_and_pubsub_contracts() {
    // Shared RBM agent across two accounts routes reply to the exact owning account
    let mut router = ConversationRouter::new();
    let mut h1 = HashMap::new();
    h1.insert("X-Tenant".into(), "acc-a".into());
    let mut h2 = HashMap::new();
    h2.insert("X-Tenant".into(), "acc-b".into());
    router.record_outbound(
        42,
        OutboundContext {
            msg_id: "m1".into(),
            account_id: "acc-a".into(),
            agent_id: "shared-gw".into(),
            campaign_id: "c1".into(),
            ext_id: Some("e1".into()),
            webhook: Some(WebhookTarget {
                url: "http://127.0.0.1:9999/a".into(),
                headers: h1,
            }),
            sent_at_ms: 1,
        },
    );
    router.record_outbound(
        42,
        OutboundContext {
            msg_id: "m2".into(),
            account_id: "acc-b".into(),
            agent_id: "shared-gw".into(),
            campaign_id: "c2".into(),
            ext_id: Some("e2".into()),
            webhook: Some(WebhookTarget {
                url: "http://127.0.0.1:9999/b".into(),
                headers: h2,
            }),
            sent_at_ms: 2,
        },
    );
    let owner = router.resolve_inbound_owner(42, Some("shared-gw")).unwrap();
    assert_eq!(owner.account_id, "acc-b");

    // Invoiced regime never modifies prepaid balance
    assert!(is_billable_outbound_status("CLICK"));
    let mut bal = 1000;
    let prices = UnitPrices {
        basic_cents: Some(5),
        single_cents: Some(15),
        session_cents: Some(40),
    };
    let entries = settle_account(
        "acc-inv",
        BillingRegime::Invoiced,
        &prices,
        &mut bal,
        &BillingCounts {
            basic: 10,
            single: 2,
            sessions: 1,
        },
    );
    assert_eq!(bal, 1000);
    assert!(entries.iter().all(|e| e.status == LedgerStatus::Invoiced));
    assert_eq!(
        engine_core::fallback::resolve_fallback_channel(
            true,
            &FallbackPolicy {
                enabled_fallback: true,
                channel: FallbackChannel::None,
                fallback_body: None,
                fallback_template_id: None,
            },
            true,
            10,
        ),
        FallbackChannel::None
    );

    // Pub/Sub TTL revocation and unsubscribe parsing
    let ttl_b64 = base64::engine::general_purpose::STANDARD.encode(
        br#"{"senderPhoneNumber":"+5511999990001","eventType":"TTL_EXPIRATION_REVOKED","messageId":"m-ttl"}"#,
    );
    let ttl_env = format!(r#"{{"message":{{"data":"{ttl_b64}","attributes":{{"type":"server_event"}}}}}}"#);
    assert_eq!(
        parse_rbm_webhook(ttl_env.as_bytes()).unwrap(),
        ParsedRbmEvent::TtlExpired {
            msg_id: "m-ttl".into(),
            msisdn: "+5511999990001".into(),
        }
    );

    let unsub_b64 = base64::engine::general_purpose::STANDARD.encode(
        br#"{"senderPhoneNumber":"+5511999990001","eventType":"UNSUBSCRIBE"}"#,
    );
    let unsub_env = format!(r#"{{"message":{{"data":"{unsub_b64}","attributes":{{"type":"event"}}}}}}"#);
    assert_eq!(
        parse_rbm_webhook(unsub_env.as_bytes()).unwrap(),
        ParsedRbmEvent::Unsubscribed {
            msisdn: "+5511999990001".into(),
        }
    );
    // Silence unused import warnings
    let _ = std::mem::size_of::<WorkerCommand>();
    let _ = BillingType::Single;
}
