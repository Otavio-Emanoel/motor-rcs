//! Integration tests covering production hardening features:
//! - RBM DELETE revoke before SMS fallback & negative capability cache + MO invalidation
//! - WAL V2 `Idempotency-Key` hydration, `messageId` query reuse & `server_ready` barrier
//! - GSM-7/UCS-2 multipart SMS fallback via SMPP `submit_sm_advanced`
//! - Prepaid credit leasing (`402 Payment Required`)
//! - SSRF protection, outbound HMAC-SHA256 signing & Pub/Sub RS256 OIDC webhook auth
//! - `/health/live` vs `/health/ready`, asymmetric graceful shutdown & Prometheus metrics

use std::convert::Infallible;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use bytes::Bytes;
use engine_core::callback_dispatcher::{
    verify_outbound_callback_signature, ClientCallbackDispatcher, ClientCallbackJob, WebhookTarget,
};
use engine_core::capability_cache::NegativeCapabilityCache;
use engine_core::credit_lease::{CreditLeaseManager, InMemoryCreditRefiller};
use engine_core::idempotency::RotatingIdempotencyFilter;
use engine_core::oidc::{OidcConfig, OidcVerifier};
use engine_core::worker::{spawn_workers, EngineMetrics, WorkerConfig};
use engine_core::{bind_listener, serve, serve_until_asymmetric, EngineState};
use hmac::{Hmac, Mac};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::client::conn::http2 as client_http2;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto;
use rsa::pkcs1v15::Pkcs1v15Sign;
use rsa::traits::PublicKeyParts;
use rsa::{RsaPrivateKey, RsaPublicKey};
use sha2::{Digest, Sha256, Sha512};
use smpp_client::pdu::{
    encode_bind_transceiver_resp, encode_submit_sm_resp, read_cstr, read_pdu, write_pdu,
    CMD_BIND_TRANSCEIVER, CMD_BIND_TRANSCEIVER_RESP, CMD_ENQUIRE_LINK, CMD_ENQUIRE_LINK_RESP,
    CMD_SUBMIT_SM, CMD_SUBMIT_SM_RESP, ESME_ROK,
};
use tokio::net::TcpListener;
use tokio::sync::{watch, Mutex, Notify};
use wal::{encode_completed, encode_pending_with_idem, WalConfig, WalWriter};

fn unique_wal_dir(tag: &str) -> std::path::PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    std::env::temp_dir().join(format!("motor_rcs_hardening_{tag}_{nanos}"))
}

fn sign_hmac_sha512_hex(secret: &[u8], body: &[u8]) -> String {
    let mut mac = Hmac::<Sha512>::new_from_slice(secret).unwrap();
    mac.update(body);
    let bytes = mac.finalize().into_bytes();
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

async fn connect_h2(
    addr: std::net::SocketAddr,
) -> client_http2::SendRequest<Full<Bytes>> {
    let stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    stream.set_nodelay(true).unwrap();
    let (sender, conn) =
        client_http2::handshake(TokioExecutor::new(), TokioIo::new(stream))
            .await
            .unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    sender
}

#[tokio::test]
async fn revoke_before_fallback_and_negative_capability_cache_lifecycle() {
    let (rbm_listener, rbm_addr) = bind_listener("127.0.0.1:0".parse().unwrap()).await.unwrap();
    let post_hits = Arc::new(AtomicU64::new(0));
    let delete_hits = Arc::new(AtomicU64::new(0));
    let return_404 = Arc::new(AtomicBool::new(false));
    let captured_uris = Arc::new(Mutex::new(Vec::<String>::new()));

    let p_srv = Arc::clone(&post_hits);
    let d_srv = Arc::clone(&delete_hits);
    let f_srv = Arc::clone(&return_404);
    let u_srv = Arc::clone(&captured_uris);
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = rbm_listener.accept().await else {
                break;
            };
            let p = Arc::clone(&p_srv);
            let d = Arc::clone(&d_srv);
            let f = Arc::clone(&f_srv);
            let u = Arc::clone(&u_srv);
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<Incoming>| {
                    let p = Arc::clone(&p);
                    let d = Arc::clone(&d);
                    let f = Arc::clone(&f);
                    let u = Arc::clone(&u);
                    async move {
                        let method = req.method().clone();
                        let uri = req.uri().to_string();
                        let _ = req.into_body().collect().await;
                        if method == Method::DELETE {
                            d.fetch_add(1, Ordering::Relaxed);
                            return Ok::<_, Infallible>(
                                Response::builder()
                                    .status(StatusCode::OK)
                                    .body(Full::new(Bytes::from_static(br#"{"status":"REVOKED"}"#)))
                                    .unwrap(),
                            );
                        }
                        p.fetch_add(1, Ordering::Relaxed);
                        u.lock().await.push(uri);
                        if f.load(Ordering::Acquire) {
                            Ok(Response::builder()
                                .status(StatusCode::NOT_FOUND)
                                .body(Full::new(Bytes::from_static(
                                    br#"{"error":"User not reachable"}"#,
                                )))
                                .unwrap())
                        } else {
                            Ok(Response::builder()
                                .status(StatusCode::ACCEPTED)
                                .body(Full::new(Bytes::from_static(br#"{"status":"ACCEPTED"}"#)))
                                .unwrap())
                        }
                    }
                });
                let _ = auto::Builder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });

    let wal_dir = unique_wal_dir("revoke_negcap");
    let metrics = Arc::new(EngineMetrics::default());
    let cap_cache = Arc::new(NegativeCapabilityCache::new(60_000, 1024));
    let workers = spawn_workers(
        1,
        &WorkerConfig {
            ring_capacity: 128,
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
            rcs_timeout: Duration::from_millis(120),
            telemetry: None,
            demo_bus: None,
            optouts: None,
            callback_dispatcher: None,
            fallback_dispatcher: None,
            billing: None,
            wal_replay: false,
            capability_cache: Some(Arc::clone(&cap_cache)),
            idempotency: None,
            server_ready: None,
            wal_replay_remaining: None,
            smpp_connected_mask: None,
            tenant_inflight: None,
        },
        Arc::clone(&metrics),
    )
    .unwrap();

    let secret = "hardening-secret";
    let (eng_listener, eng_addr) = bind_listener("127.0.0.1:0".parse().unwrap()).await.unwrap();
    let mut state = EngineState::new(workers, Arc::clone(&metrics), secret.to_string());
    state.capability_cache = cap_cache;
    tokio::spawn(async move {
        let _ = serve(eng_listener, Arc::new(state)).await;
    });

    let mut client = connect_h2(eng_addr).await;

    // 1. Timeout triggers DELETE revoke before SMS fallback
    let req1 = Request::builder()
        .method(Method::POST)
        .uri("/v1/messages")
        .body(Full::new(Bytes::from_static(
            br#"{"id":"rev-1","msisdn":"+5511999990001","text":"hi"}"#,
        )))
        .unwrap();
    assert_eq!(client.send_request(req1).await.unwrap().status(), StatusCode::ACCEPTED);

    tokio::time::timeout(Duration::from_secs(2), async {
        while metrics.rbm_revokes_sent.load(Ordering::Relaxed) == 0
            || metrics.fallback_sms.load(Ordering::Relaxed) == 0
        {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("timed-out RCS should trigger DELETE revoke and SMS fallback");
    assert_eq!(delete_hits.load(Ordering::Relaxed), 1);

    // 2. 404 populates negative capability cache; second send skips RBM POST
    return_404.store(true, Ordering::Release);
    let body_norcs = br#"{"id":"nr-1","msisdn":"+5511999990099","type":"text","text":"hi"}"#;
    let req2 = Request::builder()
        .method(Method::POST)
        .uri("/v1/messages")
        .body(Full::new(Bytes::from_static(body_norcs)))
        .unwrap();
    assert_eq!(client.send_request(req2).await.unwrap().status(), StatusCode::ACCEPTED);
    tokio::time::timeout(Duration::from_secs(2), async {
        while metrics.fallback_sms.load(Ordering::Relaxed) < 2 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    let hits_after_first_404 = post_hits.load(Ordering::Relaxed);

    let req3 = Request::builder()
        .method(Method::POST)
        .uri("/v1/messages")
        .body(Full::new(Bytes::from_static(
            br#"{"id":"nr-2","msisdn":"+5511999990099","type":"text","text":"hi again"}"#,
        )))
        .unwrap();
    assert_eq!(client.send_request(req3).await.unwrap().status(), StatusCode::ACCEPTED);
    tokio::time::timeout(Duration::from_secs(2), async {
        while metrics.neg_cap_cache_hits.load(Ordering::Relaxed) == 0 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(post_hits.load(Ordering::Relaxed), hits_after_first_404);

    // 3. Inbound USER_MESSAGE invalidates the negative cache so next send hits RBM again
    return_404.store(false, Ordering::Release);
    let mo_body = br#"{"eventType":"USER_MESSAGE","msisdn":"+5511999990099","text":"oi"}"#;
    let sig = sign_hmac_sha512_hex(secret.as_bytes(), mo_body);
    let mo_req = Request::builder()
        .method(Method::POST)
        .uri("/v1/webhooks/rbm")
        .header("x-goog-signature", sig)
        .body(Full::new(Bytes::from_static(mo_body)))
        .unwrap();
    assert_eq!(client.send_request(mo_req).await.unwrap().status(), StatusCode::OK);
    tokio::time::sleep(Duration::from_millis(60)).await;

    let req4 = Request::builder()
        .method(Method::POST)
        .uri("/v1/messages")
        .body(Full::new(Bytes::from_static(
            br#"{"id":"nr-3","msisdn":"+5511999990099","type":"text","text":"back!"}"#,
        )))
        .unwrap();
    assert_eq!(client.send_request(req4).await.unwrap().status(), StatusCode::ACCEPTED);
    tokio::time::timeout(Duration::from_secs(2), async {
        while post_hits.load(Ordering::Relaxed) <= hits_after_first_404 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();

    // Verify messageId query param was sent on RBM dispatch
    let uris = captured_uris.lock().await;
    assert!(uris.iter().any(|u| u.contains("?messageId=rev-1")));
    assert!(uris.iter().any(|u| u.contains("?messageId=nr-3")));

    let _ = std::fs::remove_dir_all(&wal_dir);
}

#[tokio::test]
async fn wal_replay_hydrates_idem_key_and_waits_for_server_ready() {
    let wal_dir = unique_wal_dir("wal_v2_ready");
    std::fs::create_dir_all(&wal_dir).unwrap();
    let wal_file = wal_dir.join("worker_0.wal");

    let completed_key = b"idem-completed-before-crash";
    let pending_key = b"idem-pending-before-crash";
    let h_done = RotatingIdempotencyFilter::hash_key(completed_key);
    let h_pend = RotatingIdempotencyFilter::hash_key(pending_key);

    let writer = WalWriter::open(
        &wal_file,
        WalConfig {
            sync_on_flush: false,
            ..Default::default()
        },
    )
    .unwrap();
    writer
        .enqueue_bytes(encode_pending_with_idem(
            "done-1",
            "+5511999990001",
            Some(h_done),
            br#"{"id":"done-1","msisdn":"+5511999990001","text":"a"}"#,
        ))
        .unwrap();
    writer.enqueue_bytes(encode_completed("done-1")).unwrap();
    writer
        .enqueue_bytes(encode_pending_with_idem(
            "pend-1",
            "+5511999990002",
            Some(h_pend),
            br#"{"id":"pend-1","msisdn":"+5511999990002","text":"b"}"#,
        ))
        .unwrap();
    writer.flush().await.unwrap();
    drop(writer);

    let (rbm_listener, rbm_addr) = bind_listener("127.0.0.1:0".parse().unwrap()).await.unwrap();
    let replayed_uris = Arc::new(Mutex::new(Vec::<String>::new()));
    let u_srv = Arc::clone(&replayed_uris);
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = rbm_listener.accept().await else {
                break;
            };
            let u = Arc::clone(&u_srv);
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<Incoming>| {
                    let u = Arc::clone(&u);
                    async move {
                        u.lock().await.push(req.uri().to_string());
                        let _ = req.into_body().collect().await;
                        Ok::<_, Infallible>(
                            Response::builder()
                                .status(StatusCode::ACCEPTED)
                                .body(Full::new(Bytes::from_static(br#"{"status":"ACCEPTED"}"#)))
                                .unwrap(),
                        )
                    }
                });
                let _ = auto::Builder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });

    let idempotency = Arc::new(RotatingIdempotencyFilter::new(
        10_000,
        0.001,
        Duration::from_secs(300),
    ));
    let (server_ready_tx, server_ready_rx) = watch::channel(false);
    let wal_replay_remaining = Arc::new(AtomicU64::new(1));
    let metrics = Arc::new(EngineMetrics::default());

    let workers = spawn_workers(
        1,
        &WorkerConfig {
            ring_capacity: 64,
            wal_dir: wal_dir.clone(),
            wal_config: WalConfig {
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
            idempotency: Some(Arc::clone(&idempotency)),
            server_ready: Some(server_ready_rx),
            wal_replay_remaining: Some(Arc::clone(&wal_replay_remaining)),
            smpp_connected_mask: None,
            tenant_inflight: None,
        },
        Arc::clone(&metrics),
    )
    .unwrap();

    // Must not dispatch before server_ready is signaled
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert_eq!(metrics.wal_replayed.load(Ordering::Relaxed), 0);
    assert_eq!(wal_replay_remaining.load(Ordering::Relaxed), 0);

    // Hydrated idempotency keys block retries even for completed records!
    assert!(!idempotency.check_and_insert(completed_key));
    assert!(!idempotency.check_and_insert(pending_key));

    // Signal server_ready -> pending record dispatches reusing ?messageId=pend-1
    let _ = server_ready_tx.send(true);
    tokio::time::timeout(Duration::from_secs(2), async {
        while replayed_uris.lock().await.is_empty() {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(replayed_uris.lock().await[0], "/v1/phones/+5511999990002/agentMessages?messageId=pend-1");

    drop(workers);

    // Verify level-triggered pre-signaled server_ready never suffers lost wakeup
    let (pre_tx, pre_rx) = watch::channel(true);
    let _ = pre_tx;
    let metrics_pre = Arc::new(EngineMetrics::default());
    let workers_pre = spawn_workers(
        1,
        &WorkerConfig {
            ring_capacity: 64,
            wal_dir: wal_dir.clone(),
            wal_config: WalConfig {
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
            server_ready: Some(pre_rx),
            wal_replay_remaining: None,
            smpp_connected_mask: None,
            tenant_inflight: None,
        },
        Arc::clone(&metrics_pre),
    )
    .unwrap();
    tokio::time::timeout(Duration::from_secs(2), async {
        while metrics_pre.wal_replayed.load(Ordering::Relaxed) == 0 {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .expect("pre-signaled server_ready must never deadlock replay");
    drop(workers_pre);

    let _ = std::fs::remove_dir_all(&wal_dir);
}

#[derive(Debug)]
struct CapturedSubmitSm {
    esm_class: u8,
    data_coding: u8,
    short_message: Vec<u8>,
}

#[tokio::test]
async fn gsm7_and_ucs2_multipart_fallback_via_smpp() {
    let smpp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let smpp_addr = smpp_listener.local_addr().unwrap();
    let captured = Arc::new(Mutex::new(Vec::<CapturedSubmitSm>::new()));
    let cap_srv = Arc::clone(&captured);

    tokio::spawn(async move {
        let Ok((mut stream, _)) = smpp_listener.accept().await else {
            return;
        };
        let mut seq_ok = 0u64;
        while let Ok(pdu) = read_pdu(&mut stream).await {
            match pdu.command_id {
                CMD_BIND_TRANSCEIVER => {
                    let body = encode_bind_transceiver_resp("MOCK-SMSC");
                    let _ = write_pdu(
                        &mut stream,
                        CMD_BIND_TRANSCEIVER_RESP,
                        ESME_ROK,
                        pdu.sequence_number,
                        &body,
                    )
                    .await;
                }
                CMD_SUBMIT_SM => {
                    let mut off = 0;
                    let _ = read_cstr(&pdu.body, &mut off);
                    off += 2;
                    let _ = read_cstr(&pdu.body, &mut off);
                    off += 2;
                    let _ = read_cstr(&pdu.body, &mut off);
                    let esm_class = pdu.body[off];
                    off += 3;
                    let _ = read_cstr(&pdu.body, &mut off);
                    let _ = read_cstr(&pdu.body, &mut off);
                    off += 2;
                    let data_coding = pdu.body[off];
                    off += 2;
                    let len = pdu.body[off] as usize;
                    off += 1;
                    let sm = pdu.body[off..off + len].to_vec();
                    cap_srv.lock().await.push(CapturedSubmitSm {
                        esm_class,
                        data_coding,
                        short_message: sm,
                    });
                    seq_ok += 1;
                    let resp = encode_submit_sm_resp(&format!("sms-{seq_ok}"));
                    let _ = write_pdu(
                        &mut stream,
                        CMD_SUBMIT_SM_RESP,
                        ESME_ROK,
                        pdu.sequence_number,
                        &resp,
                    )
                    .await;
                }
                CMD_ENQUIRE_LINK => {
                    let _ = write_pdu(
                        &mut stream,
                        CMD_ENQUIRE_LINK_RESP,
                        ESME_ROK,
                        pdu.sequence_number,
                        &[],
                    )
                    .await;
                }
                _ => {}
            }
        }
    });

    // RBM mock always returns 404 to force immediate SMS fallback
    let (rbm_listener, rbm_addr) = bind_listener("127.0.0.1:0".parse().unwrap()).await.unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = rbm_listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let svc = service_fn(|req: Request<Incoming>| async move {
                    let _ = req.into_body().collect().await;
                    Ok::<_, Infallible>(
                        Response::builder()
                            .status(StatusCode::NOT_FOUND)
                            .body(Full::new(Bytes::from_static(br#"{"error":"no_rcs"}"#)))
                            .unwrap(),
                    )
                });
                let _ = auto::Builder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });

    let wal_dir = unique_wal_dir("smpp_multi");
    let metrics = Arc::new(EngineMetrics::default());
    let workers = spawn_workers(
        1,
        &WorkerConfig {
            ring_capacity: 64,
            wal_dir: wal_dir.clone(),
            wal_config: WalConfig {
                sync_on_flush: false,
                flush_interval: Duration::from_millis(2),
                ..Default::default()
            },
            rbm_addr,
            rbm_endpoint: None,
            rbm_pool_size: 1,
            oauth: None,
            smpp_addr: Some(smpp_addr),
            rcs_timeout: Duration::from_secs(5),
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
        "smpp-secret".to_string(),
    ));
    tokio::spawn(async move {
        let _ = serve(eng_listener, state).await;
    });

    let mut client = connect_h2(eng_addr).await;

    // 1. Transliterated GSM-7 multipart (180 chars PT-BR) -> 2 parts, data_coding=0x00, esm_class=0x40
    let long_pt = format!("Promoção imperdível! {}", "a".repeat(165));
    let body1 = serde_json::json!({
        "id": "mp-gsm7",
        "msisdn": "+5511999990101",
        "type": "text",
        "text": "rcs",
        "fallback_text": long_pt,
        "transliterate_sms": true
    });
    let req1 = Request::builder()
        .method(Method::POST)
        .uri("/v1/messages")
        .body(Full::new(Bytes::from(serde_json::to_vec(&body1).unwrap())))
        .unwrap();
    assert_eq!(client.send_request(req1).await.unwrap().status(), StatusCode::ACCEPTED);

    // 2. Non-transliterated UCS-2 multipart with emoji -> 2 parts, data_coding=0x08, esm_class=0x40
    let long_ucs2 = format!("{}🚀fim", "b".repeat(66));
    let body2 = serde_json::json!({
        "id": "mp-ucs2",
        "msisdn": "+5511999990102",
        "type": "text",
        "text": "rcs",
        "fallback_text": long_ucs2,
        "transliterate_sms": false
    });
    let req2 = Request::builder()
        .method(Method::POST)
        .uri("/v1/messages")
        .body(Full::new(Bytes::from(serde_json::to_vec(&body2).unwrap())))
        .unwrap();
    assert_eq!(client.send_request(req2).await.unwrap().status(), StatusCode::ACCEPTED);

    tokio::time::timeout(Duration::from_secs(3), async {
        while captured.lock().await.len() < 4 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("expected 4 SMPP submit_sm segments (2 GSM-7 + 2 UCS-2)");

    let pdus = captured.lock().await;
    let gsm_parts: Vec<&CapturedSubmitSm> = pdus.iter().filter(|p| p.data_coding == 0x00).collect();
    let ucs2_parts: Vec<&CapturedSubmitSm> = pdus.iter().filter(|p| p.data_coding == 0x08).collect();
    assert_eq!(gsm_parts.len(), 2);
    assert_eq!(ucs2_parts.len(), 2);
    for p in gsm_parts.iter().chain(ucs2_parts.iter()) {
        assert_eq!(p.esm_class, 0x40);
        assert_eq!(&p.short_message[..3], &[0x05, 0x00, 0x03]);
    }
    // UCS-2 payload after 6-byte UDH must have even length (no split surrogate pair)
    for p in &ucs2_parts {
        assert_eq!((p.short_message.len() - 6) % 2, 0);
    }
    assert_eq!(metrics.sms_multipart_segments.load(Ordering::Relaxed), 4);
    assert_eq!(metrics.sent_sms.load(Ordering::Relaxed), 2);

    let _ = std::fs::remove_dir_all(&wal_dir);
}

#[tokio::test]
async fn credit_lease_enforces_402_and_oidc_ssrf_hmac_and_prometheus() {
    // 1. RSA-2048 keypair for real OIDC RS256 verification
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
                let n = chunk.len();
                chunk.copy_from_slice(&b[..n]);
            }
        }
        fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rsa::rand_core::Error> {
            self.fill_bytes(dest);
            Ok(())
        }
    }
    impl rsa::rand_core::CryptoRng for TestRng {}

    let mut rng = TestRng(0xFEED_FACE_CAFE_BABE);
    let priv_key = RsaPrivateKey::new(&mut rng, 2048).unwrap();
    let pub_key = RsaPublicKey::from(&priv_key);
    let n_b64 = URL_SAFE_NO_PAD.encode(pub_key.n().to_bytes_be());
    let e_b64 = URL_SAFE_NO_PAD.encode(pub_key.e().to_bytes_be());
    let jwks = format!(r#"{{"keys":[{{"kid":"k1","kty":"RSA","n":"{n_b64}","e":"{e_b64}"}}]}}"#);
    let audience = "https://engine.local/v1/webhooks/rbm";
    let oidc = Arc::new(OidcVerifier::new(OidcConfig::for_google(audience)));
    oidc.load_jwks_json(&jwks).unwrap();

    let (rbm_listener, rbm_addr) = bind_listener("127.0.0.1:0".parse().unwrap()).await.unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = rbm_listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let svc = service_fn(|req: Request<Incoming>| async move {
                    let _ = req.into_body().collect().await;
                    Ok::<_, Infallible>(
                        Response::builder()
                            .status(StatusCode::ACCEPTED)
                            .body(Full::new(Bytes::from_static(br#"{"status":"ACCEPTED"}"#)))
                            .unwrap(),
                    )
                });
                let _ = auto::Builder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });

    let wal_dir = unique_wal_dir("lease_oidc_prom");
    let metrics = Arc::new(EngineMetrics::default());
    let workers = spawn_workers(
        1,
        &WorkerConfig {
            ring_capacity: 64,
            wal_dir: wal_dir.clone(),
            wal_config: WalConfig {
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

    let store = InMemoryCreditRefiller::new();
    store.set_balance("default", 3);
    let lease_mgr = CreditLeaseManager::new(store, 2);

    let (eng_listener, eng_addr) = bind_listener("127.0.0.1:0".parse().unwrap()).await.unwrap();
    let wal_rem = Arc::new(AtomicU64::new(1));
    let draining_flag = Arc::new(AtomicBool::new(false));
    let mut state = EngineState::new(workers, Arc::clone(&metrics), "sec".to_string());
    state.credit_leases = Some(lease_mgr);
    state.enforce_credit_lease = true;
    state.oidc_verifier = Some(oidc);
    state.wal_replay_remaining = Arc::clone(&wal_rem);
    state.draining = Arc::clone(&draining_flag);
    let state = Arc::new(state);
    let shutdown_notify = Arc::new(Notify::new());
    let sd_srv = Arc::clone(&shutdown_notify);
    let srv_handle = tokio::spawn(async move {
        let _ = serve_until_asymmetric(
            eng_listener,
            state,
            async move { sd_srv.notified().await },
            Duration::from_secs(3),
        )
        .await;
    });

    let mut client = connect_h2(eng_addr).await;

    // 2. /health/live = 200, /health/ready = 503 while wal_replay_remaining > 0
    assert_eq!(
        client
            .send_request(Request::get("/health/live").body(Full::new(Bytes::new())).unwrap())
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        client
            .send_request(Request::get("/health/ready").body(Full::new(Bytes::new())).unwrap())
            .await
            .unwrap()
            .status(),
        StatusCode::SERVICE_UNAVAILABLE
    );
    wal_rem.store(0, Ordering::Release);
    assert_eq!(
        client
            .send_request(Request::get("/health/ready").body(Full::new(Bytes::new())).unwrap())
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );

    // 3. Credit lease allows 3 messages, rejects 4th with 402 Payment Required
    for i in 0..3 {
        let body = format!(r#"{{"id":"cr-{i}","msisdn":"+551199999020{i}","text":"hi"}}"#);
        let req = Request::post("/v1/messages")
            .body(Full::new(Bytes::from(body)))
            .unwrap();
        assert_eq!(client.send_request(req).await.unwrap().status(), StatusCode::ACCEPTED);
    }
    let req_402 = Request::post("/v1/messages")
        .body(Full::new(Bytes::from_static(
            br#"{"id":"cr-3","msisdn":"+5511999990203","text":"blocked"}"#,
        )))
        .unwrap();
    assert_eq!(
        client.send_request(req_402).await.unwrap().status(),
        StatusCode::PAYMENT_REQUIRED
    );
    assert_eq!(metrics.insufficient_credits.load(Ordering::Relaxed), 1);

    // 4. OIDC webhook auth: missing -> 401, valid RS256 -> 200 (even without x-goog-signature)
    let wh_body = br#"{"messageId":"cr-0","msisdn":"+5511999990200","eventType":"DELIVERED"}"#;
    let wh_unauth = Request::post("/v1/webhooks/rbm")
        .body(Full::new(Bytes::from_static(wh_body)))
        .unwrap();
    assert_eq!(
        client.send_request(wh_unauth).await.unwrap().status(),
        StatusCode::UNAUTHORIZED
    );

    let now_secs = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
    let h_b64 = URL_SAFE_NO_PAD.encode(br#"{"alg":"RS256","kid":"k1"}"#);
    let p_json = serde_json::json!({
        "iss": "https://accounts.google.com",
        "aud": audience,
        "exp": now_secs + 300
    })
    .to_string();
    let p_b64 = URL_SAFE_NO_PAD.encode(p_json.as_bytes());
    let signing_input = format!("{h_b64}.{p_b64}");
    let sig_bytes = priv_key
        .sign(Pkcs1v15Sign::new::<Sha256>(), &Sha256::digest(signing_input.as_bytes()))
        .unwrap();
    let jwt = format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(&sig_bytes));

    let wh_ok = Request::post("/v1/webhooks/rbm")
        .header("authorization", format!("Bearer {jwt}"))
        .body(Full::new(Bytes::from_static(wh_body)))
        .unwrap();
    assert_eq!(client.send_request(wh_ok).await.unwrap().status(), StatusCode::OK);
    assert_eq!(metrics.oidc_auth_ok.load(Ordering::Relaxed), 1);
    assert_eq!(metrics.oidc_auth_failed.load(Ordering::Relaxed), 1);

    // 5. Prometheus format on /metrics/prometheus and /metrics with Accept: text/plain
    let prom_resp = client
        .send_request(Request::get("/metrics/prometheus").body(Full::new(Bytes::new())).unwrap())
        .await
        .unwrap();
    assert_eq!(prom_resp.status(), StatusCode::OK);
    let prom_bytes = prom_resp.into_body().collect().await.unwrap().to_bytes();
    let prom_text = std::str::from_utf8(&prom_bytes).unwrap();
    assert!(prom_text.contains("motor_rcs_telemetry_dropped_total"));
    assert!(prom_text.contains("motor_rcs_client_callbacks_dropped_total"));
    assert!(prom_text.contains("motor_rcs_worker_inflight_max"));
    assert!(prom_text.contains("motor_rcs_insufficient_credits_total 1"));
    assert!(prom_text.contains("motor_rcs_oidc_auth_ok_total 1"));

    let neg_resp = client
        .send_request(
            Request::get("/metrics")
                .header("accept", "text/plain")
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(neg_resp.status(), StatusCode::OK);
    let neg_text = neg_resp.into_body().collect().await.unwrap().to_bytes();
    assert!(std::str::from_utf8(&neg_text).unwrap().contains("# TYPE motor_rcs_accepted_total"));

    // 6. Asymmetric graceful shutdown: ingest returns 503, webhooks remain 200
    shutdown_notify.notify_one();
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(
        client
            .send_request(
                Request::post("/v1/messages")
                    .body(Full::new(Bytes::from_static(
                        br#"{"msisdn":"+5511999990299","text":"during drain"}"#
                    )))
                    .unwrap()
            )
            .await
            .unwrap()
            .status(),
        StatusCode::SERVICE_UNAVAILABLE
    );
    let wh_during_drain = Request::post("/v1/webhooks/rbm")
        .header("authorization", format!("Bearer {jwt}"))
        .body(Full::new(Bytes::from_static(
            br#"{"messageId":"cr-1","msisdn":"+5511999990201","eventType":"DELIVERED"}"#,
        )))
        .unwrap();
    assert_eq!(
        client.send_request(wh_during_drain).await.unwrap().status(),
        StatusCode::OK
    );

    // 7. Outbound callback SSRF strict check + HMAC-SHA256 verification helper
    let strict_cb = ClientCallbackDispatcher::start_with_config(1, Some(b"k".to_vec()), false);
    assert!(strict_cb.enqueue(ClientCallbackJob {
        target: WebhookTarget {
            url: "http://169.254.169.254/latest/meta-data/".to_string(),
            headers: Default::default(),
        },
        callback_type: "event",
        message_id: "ssrf-1".to_string(),
        msisdn: "+5511999990001".to_string(),
        event_name: "SENT".to_string(),
        ext_id: None,
        error_code: None,
        error_message: None,
        data: None,
        timestamp_ms: 1,
    }));
    tokio::time::timeout(Duration::from_secs(2), async {
        while strict_cb.failed.load(Ordering::Relaxed) == 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    let sample_sig = engine_core::callback_dispatcher::sign_outbound_callback(b"k", 123, b"{}");
    assert!(verify_outbound_callback_signature(b"k", 123, b"{}", &sample_sig));

    let _ = tokio::time::timeout(Duration::from_secs(5), srv_handle).await;
    let _ = std::fs::remove_dir_all(&wal_dir);
}

#[tokio::test]
async fn smpp_retries_throttled_correlates_dlr_and_enforces_multi_worker_readiness_bitmask() {
    use smpp_client::pdu::{
        encode_bind_transceiver_resp, encode_deliver_sm, encode_submit_sm_resp, read_pdu,
        write_pdu, CMD_BIND_TRANSCEIVER, CMD_BIND_TRANSCEIVER_RESP, CMD_DELIVER_SM,
        CMD_SUBMIT_SM, CMD_SUBMIT_SM_RESP, ESME_ROK, ESME_RTHROTTLED,
    };
    use std::sync::atomic::AtomicUsize;

    // Mock SMPP SMSC:
    // - 1st submit_sm gets ESME_RTHROTTLED (0x58) -> worker must retry!
    // - 2nd submit_sm gets ESME_ROK + id "smsc-ok-1" -> sends DELIVRD DLR
    // - 3rd submit_sm gets ESME_ROK + id "smsc-fail-2" -> sends UNDELIV err:027 DLR
    let smpp_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let smpp_addr = smpp_listener.local_addr().unwrap();
    let submit_count = Arc::new(AtomicUsize::new(0));
    let sub_srv = Arc::clone(&submit_count);

    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = smpp_listener.accept().await else {
                break;
            };
            let sc = Arc::clone(&sub_srv);
            tokio::spawn(async move {
                loop {
                    let Ok(pdu) = read_pdu(&mut sock).await else {
                        break;
                    };
                    match pdu.command_id {
                        CMD_BIND_TRANSCEIVER => {
                            let body = encode_bind_transceiver_resp("smsc-test");
                            let _ = write_pdu(
                                &mut sock,
                                CMD_BIND_TRANSCEIVER_RESP,
                                ESME_ROK,
                                pdu.sequence_number,
                                &body,
                            )
                            .await;
                        }
                        CMD_SUBMIT_SM => {
                            let n = sc.fetch_add(1, Ordering::SeqCst) + 1;
                            if n == 1 {
                                let _ = write_pdu(
                                    &mut sock,
                                    CMD_SUBMIT_SM_RESP,
                                    ESME_RTHROTTLED,
                                    pdu.sequence_number,
                                    b"\0",
                                )
                                .await;
                            } else if n == 2 {
                                let body = encode_submit_sm_resp("smsc-ok-1");
                                let _ = write_pdu(
                                    &mut sock,
                                    CMD_SUBMIT_SM_RESP,
                                    ESME_ROK,
                                    pdu.sequence_number,
                                    &body,
                                )
                                .await;
                                let dlr = encode_deliver_sm(
                                    "5511999990301",
                                    "MotorRCS",
                                    b"id:smsc-ok-1 sub:001 dlvrd:001 stat:DELIVRD err:000 text:ok",
                                );
                                let _ = write_pdu(&mut sock, CMD_DELIVER_SM, ESME_ROK, 100, &dlr).await;
                            } else {
                                let body = encode_submit_sm_resp("smsc-fail-2");
                                let _ = write_pdu(
                                    &mut sock,
                                    CMD_SUBMIT_SM_RESP,
                                    ESME_ROK,
                                    pdu.sequence_number,
                                    &body,
                                )
                                .await;
                                let dlr = encode_deliver_sm(
                                    "5511999990302",
                                    "MotorRCS",
                                    b"id:smsc-fail-2 sub:001 dlvrd:000 stat:UNDELIV err:027 text:",
                                );
                                let _ = write_pdu(&mut sock, CMD_DELIVER_SM, ESME_ROK, 101, &dlr).await;
                            }
                        }
                        _ => {}
                    }
                }
            });
        }
    });

    // Mock RBM always returns 404 NoRcs so every message enters SMPP fallback
    let (rbm_listener, rbm_addr) = bind_listener("127.0.0.1:0".parse().unwrap()).await.unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = rbm_listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let svc = service_fn(|req: Request<Incoming>| async move {
                    let _ = req.into_body().collect().await;
                    Ok::<_, Infallible>(
                        Response::builder()
                            .status(StatusCode::NOT_FOUND)
                            .body(Full::new(Bytes::from_static(br#"{"error":"no_rcs"}"#)))
                            .unwrap(),
                    )
                });
                let _ = auto::Builder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });

    let wal_dir = unique_wal_dir("smpp_retry_dlr_mask");
    let metrics = Arc::new(EngineMetrics::default());
    let smpp_mask = Arc::new(AtomicU64::new(0));
    let workers = spawn_workers(
        2,
        &WorkerConfig {
            ring_capacity: 64,
            wal_dir: wal_dir.clone(),
            wal_config: WalConfig {
                sync_on_flush: false,
                flush_interval: Duration::from_millis(2),
                ..Default::default()
            },
            rbm_addr,
            rbm_endpoint: None,
            rbm_pool_size: 1,
            oauth: None,
            smpp_addr: Some(smpp_addr),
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
            smpp_connected_mask: Some(Arc::clone(&smpp_mask)),
            tenant_inflight: None,
        },
        Arc::clone(&metrics),
    )
    .unwrap();

    // Wait for BOTH worker bits (0b11 == 3) to bind
    tokio::time::timeout(Duration::from_secs(3), async {
        while (smpp_mask.load(Ordering::Acquire) & 0b11) != 0b11 {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .expect("both workers must set their SMPP bitmask bits");

    let (eng_listener, eng_addr) = bind_listener("127.0.0.1:0".parse().unwrap()).await.unwrap();
    let mut state = EngineState::new(workers, Arc::clone(&metrics), "sec".into());
    state.smpp_required = true;
    state.smpp_connected_mask = Arc::clone(&smpp_mask);
    let state = Arc::new(state);
    tokio::spawn(async move {
        let _ = serve(eng_listener, state).await;
    });

    let mut client = connect_h2(eng_addr).await;

    // Ready when both shards are bound
    let ready1 = client
        .send_request(Request::get("/health/ready").body(Full::new(Bytes::new())).unwrap())
        .await
        .unwrap();
    assert_eq!(ready1.status(), StatusCode::OK);

    // Send 2 messages -> 1st gets throttled then retries to DELIVRD; 2nd gets UNDELIV DLR
    for (id, msisdn) in [("s1", "+5511999990301"), ("s2", "+5511999990302")] {
        let req = Request::post("/v1/messages")
            .body(Full::new(Bytes::from(format!(
                r#"{{"id":"{id}","msisdn":"{msisdn}","text":"fallback durability"}}"#
            ))))
            .unwrap();
        assert_eq!(client.send_request(req).await.unwrap().status(), StatusCode::ACCEPTED);
    }

    tokio::time::timeout(Duration::from_secs(3), async {
        while metrics.sent_sms.load(Ordering::Relaxed) < 2
            || metrics.delivered_sms.load(Ordering::Relaxed) < 1
            || metrics.sms_failed.load(Ordering::Relaxed) < 1
        {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("expected 2 sent_sms (with retry), 1 delivered_sms (DELIVRD), 1 sms_failed (UNDELIV)");

    assert!(submit_count.load(Ordering::SeqCst) >= 3);

    // Simulating 1 shard losing SMPP bind must make /health/ready return 503
    smpp_mask.fetch_and(!0b10, Ordering::Release);
    let ready2 = client
        .send_request(Request::get("/health/ready").body(Full::new(Bytes::new())).unwrap())
        .await
        .unwrap();
    assert_eq!(ready2.status(), StatusCode::SERVICE_UNAVAILABLE);

    let _ = std::fs::remove_dir_all(&wal_dir);
}
